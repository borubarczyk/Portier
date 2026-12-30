package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type unifiConfig struct {
	URL      string `json:"url"`
	Key      string `json:"key"`
	Insecure bool   `json:"insecure"`
}

type unifiClient struct {
	cfg  unifiConfig
	http *http.Client
	mu   sync.Mutex
	ups  map[string]upSeen
}

func newUnifi(c unifiConfig) *unifiClient {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if c.Insecure { // konsola ma zwykle własny certyfikat
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &unifiClient{cfg: c, ups: map[string]upSeen{}, http: &http.Client{Timeout: 15 * time.Second, Transport: tr,
		// klucz idzie we własnym nagłówku, więc nie może powędrować za przekierowaniem
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (u *unifiClient) get(ctx context.Context, path string, out any) error {
	rq, err := http.NewRequestWithContext(ctx, "GET", u.cfg.URL+"/proxy/network/integration/v1"+path, nil)
	if err != nil {
		return errors.New("niepoprawny adres UniFi")
	}
	rq.Header.Set("X-API-KEY", u.cfg.Key)
	rq.Header.Set("Accept", "application/json")
	rs, err := u.http.Do(rq)
	var cert *tls.CertificateVerificationError
	if errors.As(err, &cert) {
		return errors.New("konsola ma własny certyfikat, zaznacz zgodę na niego")
	}
	if err != nil {
		return netReason("UniFi", err)
	}
	defer rs.Body.Close()
	switch {
	case rs.StatusCode == 401 || rs.StatusCode == 403:
		return errors.New("UniFi odrzuciło klucz API.\nUtwórz nowy według instrukcji wyżej i wklej go w całości. Klucz z unifi.ui.com (Site Manager) tu nie zadziała")
	case rs.StatusCode == 404:
		return errors.New("nie ma tu API UniFi Network (sprawdź adres konsoli i wersję UniFi)")
	case rs.StatusCode >= 300 && rs.StatusCode < 400:
		return errors.New("ten adres przekierowuje gdzie indziej, podaj adres konsoli z https://")
	case rs.StatusCode != 200:
		return fmt.Errorf("UniFi odpowiedziało %s", rs.Status)
	}
	if json.NewDecoder(io.LimitReader(rs.Body, 16<<20)).Decode(out) != nil {
		return errors.New("to nie wygląda na konsolę UniFi")
	}
	return nil
}

type unifiNode struct {
	ID    string
	MAC   string
	Name  string
	IP    string
	Model string
	State string
	Up    string // identyfikator urządzenia UniFi, przez które idzie ruch
	Dev   bool   // sprzęt UniFi, a nie klient
}

type unifiMap struct {
	At    int64
	Nodes []unifiNode
}

func (u *unifiClient) uplink(ctx context.Context, site, id string) string {
	u.mu.Lock()
	x, ok := u.ups[id]
	u.mu.Unlock()
	if ok && time.Since(x.at) < 10*time.Minute {
		return x.id
	}
	var d struct {
		Uplink struct {
			ID string `json:"deviceId"`
		} `json:"uplink"`
	}
	if u.get(ctx, "/sites/"+url.PathEscape(site)+"/devices/"+url.PathEscape(id), &d) != nil {
		return x.id // mapa może poczekać, lista urządzeń jest ważniejsza
	}
	u.mu.Lock()
	u.ups[id] = upSeen{d.Uplink.ID, time.Now()}
	u.mu.Unlock()
	return d.Uplink.ID
}

type upSeen struct {
	id string
	at time.Time
}

type unifiSites struct {
	Data []struct {
		ID string `json:"id"`
	} `json:"data"`
}

// round pobiera urządzenia i zwraca, ile z nich ma nazwę.
func (u *unifiClient) round(ctx context.Context, st *Store) (int, error) {
	type client struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Model  string `json:"model"`
		State  string `json:"state"`
		Uplink string `json:"uplinkDeviceId"`
		IP     string `json:"ipAddress"`
		MAC    string `json:"macAddress"`
		Type   string `json:"type"`
		Acc    struct {
			Type string `json:"type"`
		} `json:"access"`
	}
	var sites unifiSites
	if err := u.get(ctx, "/sites", &sites); err != nil {
		return 0, err
	}
	n := 0
	var seen []Neigh
	var wan []string
	topo := &unifiMap{At: time.Now().UnixMilli()}
	for _, s := range sites.Data {
		for _, kind := range []string{"clients", "devices"} {
			for off := 0; ; {
				var pg struct {
					Total int      `json:"totalCount"`
					Data  []client `json:"data"`
				}
				if err := u.get(ctx, fmt.Sprintf("/sites/%s/%s?offset=%d&limit=200", url.PathEscape(s.ID), kind, off), &pg); err != nil {
					return n, err
				}
				for _, c := range pg.Data {
					if mac := cleanMAC(c.MAC); mac != "" {
						n := unifiNode{ID: c.ID, MAC: mac, Name: clip(c.Name, 80), IP: cleanIP(c.IP), Model: clip(c.Model, 80), State: clip(c.State, 40), Up: c.Uplink, Dev: kind == "devices"}
						if n.Dev && n.Up == "" { // urządzenia podają to dopiero w szczegółach
							n.Up = u.uplink(ctx, s.ID, c.ID)
						}
						topo.Nodes = append(topo.Nodes, n)
					}
					if kind == "devices" { // brama podaje tu adres od dostawcy
						wan = append(wan, c.IP)
					}
					if c.IP != "" && c.Name != "" {
						st.book.SetAuto(c.IP, c.Name)
						n++
					}
					if c.MAC != "" {
						seen = append(seen, Neigh{MAC: c.MAC, IP: c.IP, Name: c.Name, Guest: c.Acc.Type == "GUEST", How: map[string]string{"WIRELESS": "Wi-Fi", "WIRED": "kabel"}[c.Type]})
					}
				}
				off += len(pg.Data)
				if len(pg.Data) == 0 || off >= pg.Total {
					break
				}
			}
		}
	}
	st.seeOrLog(seen, "UniFi", time.Now())
	st.topo.Store(topo)
	if err := st.setWAN(wan, time.Now()); err != nil {
		log.Println("adres łącza:", err)
	}
	return n, nil
}

// Unifi odpytuje konsolę; ustawienia można zmienić w trakcie pracy.
// Zapisane w panelu mają pierwszeństwo przed .env.
type Unifi struct {
	mu    sync.Mutex
	ctx   context.Context
	st    *Store
	cfg   unifiConfig
	from  string // panel | env | ""
	stop  context.CancelFunc
	done  chan struct{}
	stMu  sync.Mutex
	state string
	ok    bool
}

const unifiKey = "cfg|unifi"

func unifiEnv() (unifiConfig, error) {
	c := unifiConfig{Key: env("UNIFI_KEY", ""), Insecure: env("UNIFI_INSECURE", "") == "1"}
	raw := env("UNIFI_URL", "")
	if raw == "" || c.Key == "" {
		return unifiConfig{}, nil
	}
	var err error
	c.URL, err = cleanUnifiURL(raw)
	return c, err
}

// cleanUnifiURL przyjmuje też adres skopiowany z przeglądarki, z całą ścieżką.
func cleanUnifiURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("podaj adres konsoli UniFi, np. https://192.168.1.1")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

func NewUnifi(ctx context.Context, st *Store) (*Unifi, error) {
	u := &Unifi{ctx: ctx, st: st}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u, u.load()
}

// load ustala obowiązujące ustawienia i uruchamia odpytywanie.
func (u *Unifi) load() error {
	u.halt()
	u.cfg, u.from = unifiConfig{}, ""
	if v := u.st.getKV(unifiKey); v != "" {
		if err := json.Unmarshal([]byte(v), &u.cfg); err != nil {
			return err
		}
		u.from = "panel"
	} else {
		c, err := unifiEnv()
		if err != nil {
			return fmt.Errorf("UNIFI_URL: %w", err)
		}
		if u.cfg = c; c.URL != "" {
			u.from = "env"
		}
	}
	if u.from == "" {
		return u.st.setWAN(nil, time.Now())
	}
	ctx, stop := context.WithCancel(u.ctx)
	done := make(chan struct{})
	u.stop, u.done = stop, done
	u.setState("Łączę", false)
	cl := newUnifi(u.cfg)
	go func() {
		defer close(done)
		u.run(ctx, cl)
	}()
	return nil
}

func (u *Unifi) halt() {
	if u.stop == nil {
		return
	}
	u.stop()
	<-u.done
	u.stop = nil
	u.st.mu.Lock()
	delete(u.st.agents, "UniFi")
	u.st.mu.Unlock()
}

func (u *Unifi) setState(s string, ok bool) {
	u.stMu.Lock()
	u.state, u.ok = s, ok
	u.stMu.Unlock()
}

func (u *Unifi) run(ctx context.Context, cl *unifiClient) {
	last := ""
	for {
		n, err := cl.round(ctx, u.st)
		if ctx.Err() != nil {
			return
		}
		msg := "Działa, urządzenia z nazwą: " + fmt.Sprint(n)
		if err != nil {
			msg = titleCase(err.Error())
		} else {
			u.st.mu.Lock()
			u.st.agents["UniFi"] = &AgentStat{Name: "UniFi", OS: "api", Last: time.Now().UnixMilli()}
			u.st.mu.Unlock()
		}
		u.setState(msg, err == nil)
		if msg != last {
			log.Println("UniFi:", msg)
			last = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (u *Unifi) Info() map[string]any {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stMu.Lock()
	defer u.stMu.Unlock()
	state := u.state
	if u.from == "" {
		state = ""
	}
	return map[string]any{"url": u.cfg.URL, "insecure": u.cfg.Insecure, "from": u.from, "state": state, "ok": u.ok && u.from != ""}
}

// Save sprawdza klucz na konsoli i dopiero wtedy zapisuje.
func (u *Unifi) Save(ctx context.Context, c unifiConfig) error {
	var err error
	if c.URL, err = cleanUnifiURL(c.URL); err != nil {
		return err
	}
	c.Key = strings.TrimSpace(c.Key)
	u.mu.Lock()
	defer u.mu.Unlock()
	if c.Key == "" {
		if u.cfg.URL != c.URL { // zapisanego klucza nie wysyłamy pod inny adres
			return errors.New("wpisz klucz API")
		}
		c.Key = u.cfg.Key
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var sites unifiSites
	if err := newUnifi(c).get(ctx, "/sites", &sites); err != nil {
		return err
	}
	if len(sites.Data) == 0 {
		return errors.New("klucz działa, ale nie widzi żadnej lokalizacji (site) UniFi")
	}
	if u.from == "" {
		// UniFi pokaże naraz wszystkich domowników, więc znów dobę uczymy się po cichu
		if err := u.st.setKV("devices_since", fmt.Sprint(time.Now().UnixMilli())); err != nil {
			return err
		}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := u.st.setKV(unifiKey, string(b)); err != nil {
		return err
	}
	return u.load()
}

func (u *Unifi) Delete() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, err := u.st.db.Exec(`DELETE FROM kv WHERE k=?`, unifiKey); err != nil {
		return err
	}
	return u.load()
}
