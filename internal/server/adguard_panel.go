package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Serwery AdGuard dodane w panelu. Hasło musi leżeć w bazie jawnie, bo AdGuard
// wymaga go przy każdym zapytaniu; panel nigdy go nie odsyła.
const adguardSchema = `CREATE TABLE IF NOT EXISTS adguards(url TEXT PRIMARY KEY, name TEXT, user TEXT, pass TEXT, insecure INTEGER, kind TEXT DEFAULT '');`

type agConfig struct {
	URL      string `json:"url"`
	Name     string `json:"name"`
	User     string `json:"user"`
	Password string `json:"password,omitempty"`
	Insecure bool   `json:"insecure"`
	Kind     string `json:"kind"` // pihole albo pusty (AdGuard); rozpoznajemy sami
	Env      bool   `json:"env"`  // z pliku .env, w panelu tylko do odczytu
	OK       bool   `json:"ok"`
	State    string `json:"state"`
}

type agRunning struct {
	cfg  agConfig
	ag   *AdGuard
	stop context.CancelFunc
	done chan struct{}
}

// AdGuards uruchamia i zatrzymuje połączenia bez restartu serwera.
type AdGuards struct {
	mu  sync.Mutex
	ctx context.Context
	st  *Store
	run map[string]*agRunning
}

func NewAdGuards(ctx context.Context, st *Store) *AdGuards {
	return &AdGuards{ctx: ctx, st: st, run: map[string]*agRunning{}}
}

// cleanAdGuardURL przyjmuje także adres skopiowany z przeglądarki, także z Pi-hole.
func cleanAdGuardURL(raw string) (string, *url.Userinfo, error) {
	bad := errors.New("podaj adres AdGuarda lub Pi-hole, np. http://192.168.1.5:3000")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil, bad
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", nil, bad
	}
	p := strings.TrimSuffix(strings.TrimSuffix(u.Path, "/login.html"), "/index.html")
	if i := strings.Index(p+"/", "/admin/"); i >= 0 { // panel Pi-hole
		p = p[:i]
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + strings.TrimRight(p, "/"), u.User, nil
}

func newAdGuard(c agConfig) *AdGuard {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if c.Insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	label := c.Name
	if label == "" {
		_, label, _ = strings.Cut(c.URL, "://")
	}
	a := &AdGuard{base: c.URL, name: "AdGuard " + label, user: c.User, pass: c.Password, http: &http.Client{Timeout: 15 * time.Second, Transport: tr}}
	if c.Kind == kindPihole {
		a.name, a.pi = "Pi-hole "+label, &piSession{}
	}
	return a
}

func (m *AdGuards) start(c agConfig) {
	ctx, stop := context.WithCancel(m.ctx)
	r := &agRunning{cfg: c, ag: newAdGuard(c), stop: stop, done: make(chan struct{})}
	m.run[c.URL] = r
	go func() {
		defer close(r.done)
		r.ag.run(ctx, m.st)
	}()
}

func (m *AdGuards) halt(url string) {
	r := m.run[url]
	if r == nil {
		return
	}
	r.stop()
	<-r.done
	delete(m.run, url)
	m.st.mu.Lock()
	delete(m.st.sources, r.ag.name)
	delete(m.st.agents, r.ag.name)
	m.st.mu.Unlock()
}

// Load startuje serwery z .env i te zapisane w panelu.
func (m *AdGuards) Load() error {
	env, err := adguardEnv()
	if err != nil {
		return err
	}
	rows, err := m.st.db.Query(`SELECT url,name,user,pass,insecure,COALESCE(kind,'') FROM adguards`)
	if err != nil {
		return err
	}
	defer rows.Close()
	all := env
	for rows.Next() {
		var c agConfig
		if err := rows.Scan(&c.URL, &c.Name, &c.User, &c.Password, &c.Insecure, &c.Kind); err != nil {
			return err
		}
		all = append(all, c)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range all {
		if m.run[c.URL] == nil { // wpis z .env ma pierwszeństwo
			m.start(c)
		}
	}
	return nil
}

func (m *AdGuards) List() []agConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []agConfig{}
	for _, r := range m.run {
		c := r.cfg
		c.Password = ""
		c.State = "Łączę"
		m.st.mu.Lock()
		if s := m.st.sources[r.ag.name]; s != nil {
			c.State = s.Sample
			if s.Sample == "" {
				c.OK, c.State = true, "Działa"
			}
		}
		m.st.mu.Unlock()
		out = append(out, c)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].URL < out[b].URL })
	return out
}

// Save najpierw sprawdza połączenie, a zapisuje dopiero działające dane.
func (m *AdGuards) Save(ctx context.Context, c agConfig) (warning string, err error) {
	base, ui, err := cleanAdGuardURL(c.URL)
	if err != nil {
		return "", err
	}
	c.URL, c.Name, c.User, c.Env = base, clip(strings.TrimSpace(c.Name), 40), strings.TrimSpace(c.User), false
	if ui != nil {
		c.User = ui.Username()
		if p, ok := ui.Password(); ok {
			c.Password = p
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.run[c.URL]
	if old != nil && old.cfg.Env {
		return "", errors.New("ten AdGuard jest ustawiony w pliku .env, zmień go tam")
	}
	if c.Password == "" && old != nil { // puste pole przy edycji: hasło bez zmian
		c.Password = old.cfg.Password
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c.Kind = ""
	if pi, err := newAdGuard(c).isPihole(ctx); err != nil {
		return "", err
	} else if pi {
		c.Kind = kindPihole
	}
	ag := newAdGuard(c)
	for u, r := range m.run {
		if u != c.URL && strings.EqualFold(r.ag.name, ag.name) {
			return "", errors.New("inny serwer ma już tę nazwę")
		}
	}
	if ag.pi != nil {
		if warning, err = ag.piCheck(ctx); err != nil {
			return "", err
		}
		return warning, m.keep(c)
	}
	var log struct {
		Data []agEntry `json:"data"`
	}
	if err := ag.get(ctx, "querylog?limit=1", &log); err != nil {
		return "", err
	}
	if log.Data == nil { // np. zupełnie inna usługa, która odpowiada JSON-em
		return "", errors.New("pod tym adresem nie ma AdGuard Home")
	}
	var conf struct {
		Enabled   *bool `json:"enabled"`
		Anonymize bool  `json:"anonymize_client_ip"`
	}
	if ag.get(ctx, "querylog/config", &conf) == nil { // starsze wersje tego nie mają
		if conf.Enabled != nil && !*conf.Enabled {
			warning = "W AdGuardzie wyłączony jest dziennik zapytań. Włącz go w ustawieniach ogólnych, inaczej nie będzie skąd brać danych."
		} else if conf.Anonymize {
			warning = "AdGuard ukrywa adresy urządzeń (anonimizacja), więc nie będzie widać, kto o co pytał."
		}
	}
	return warning, m.keep(c)
}

// keep zapisuje sprawdzony serwer i uruchamia go z nowymi danymi.
func (m *AdGuards) keep(c agConfig) error {
	if _, err := m.st.db.Exec(`INSERT INTO adguards(url,name,user,pass,insecure,kind) VALUES(?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET name=excluded.name,user=excluded.user,pass=excluded.pass,insecure=excluded.insecure,kind=excluded.kind`, c.URL, c.Name, c.User, c.Password, c.Insecure, c.Kind); err != nil {
		return err
	}
	m.halt(c.URL)
	m.start(c)
	return nil
}

func (m *AdGuards) Delete(url string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.run[url]; r != nil && r.cfg.Env {
		return errors.New("ten AdGuard jest ustawiony w pliku .env, usuń go tam")
	}
	if _, err := m.st.db.Exec(`DELETE FROM adguards WHERE url=?`, url); err != nil {
		return err
	}
	m.halt(url)
	return nil
}
