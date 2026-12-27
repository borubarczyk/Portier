package server

import (
	"bytes"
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

type ntfyConfig struct {
	URL    string `json:"url"`
	Token  string `json:"token"`
	Report string `json:"report"` // GG:MM albo off
}

// Ntfy wysyła ważne alarmy i raport na telefon. Ustawienia z panelu mają
// pierwszeństwo przed .env i działają od razu.
type Ntfy struct {
	mu   sync.Mutex
	st   *Store
	cfg  ntfyConfig
	from string // panel | env | ""
	http *http.Client
	ch   chan *Alert
}

const ntfyKey = "cfg|ntfy"

func NewNtfy(st *Store) (*Ntfy, error) {
	n := &Ntfy{st: st, ch: make(chan *Alert, 50), http: &http.Client{Timeout: 10 * time.Second,
		// po przekierowaniu POST zmienia się w GET i wiadomość znika bez błędu
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if err := n.load(); err != nil {
		return nil, err
	}
	go func() {
		for a := range n.ch {
			prio := 3
			if a.Sev >= 3 {
				prio = 5
			}
			if err := n.Push("Portier: "+a.Title, a.Text, prio); err != nil {
				log.Println("ntfy:", err)
			}
		}
	}()
	return n, nil
}

func cleanReport(v string) (string, error) {
	if v = strings.TrimSpace(v); v == "off" {
		return v, nil
	}
	t, err := time.Parse("15:04", v)
	if err != nil {
		return "", errors.New("podaj godzinę raportu, np. 08:00")
	}
	return t.Format("15:04"), nil
}

func cleanNtfyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || strings.Trim(u.Path, "/") == "" {
		return "", errors.New("podaj adres razem z tematem, np. https://ntfy.example.com/portier")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.Path, "/"), nil
}

func (n *Ntfy) load() error {
	c, from := ntfyConfig{}, ""
	if v := n.st.getKV(ntfyKey); v != "" {
		if err := json.Unmarshal([]byte(v), &c); err != nil {
			return err
		}
		from = "panel"
	} else {
		var err error
		if c.Report, err = cleanReport(env("PORTIER_REPORT", "08:00")); err != nil {
			return fmt.Errorf("PORTIER_REPORT: %w", err)
		}
		if raw := env("NTFY_URL", ""); raw != "" {
			if c.URL, err = cleanNtfyURL(raw); err != nil {
				return fmt.Errorf("NTFY_URL: %w", err)
			}
			c.Token, from = env("NTFY_TOKEN", ""), "env"
		}
	}
	n.mu.Lock()
	n.cfg, n.from = c, from
	n.mu.Unlock()
	return nil
}

func (n *Ntfy) config() (ntfyConfig, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cfg, n.from
}

func (n *Ntfy) Push(title, text string, prio int) error {
	c, _ := n.config()
	if c.URL == "" {
		return errors.New("ntfy nie jest jeszcze podłączone")
	}
	return n.push(c, title, text, prio)
}

func (n *Ntfy) push(c ntfyConfig, title, text string, prio int) error {
	title, text = tr(title), tr(text)
	return n.send(c, url.Values{"title": {title}, "priority": {fmt.Sprint(prio)}}, []byte(text))
}

// PushFile wysyła plik jako załącznik. Treść idzie wtedy w parametrze.
func (n *Ntfy) PushFile(title, text, name string, data []byte) error {
	c, _ := n.config()
	if c.URL == "" {
		return errors.New("ntfy nie jest jeszcze podłączone")
	}
	return n.send(c, url.Values{"title": {tr(title)}, "message": {tr(text)}, "filename": {name}}, data)
}

// send: opis w parametrach, bo nagłówki HTTP nie przenoszą polskich znaków.
func (n *Ntfy) send(c ntfyConfig, add url.Values, body []byte) error {
	rq, err := http.NewRequest("POST", c.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("niepoprawny adres ntfy")
	}
	q := rq.URL.Query()
	for k, v := range add {
		q[k] = v
	}
	rq.URL.RawQuery = q.Encode()
	if c.Token != "" {
		rq.Header.Set("Authorization", "Bearer "+c.Token)
	}
	rs, err := n.http.Do(rq)
	if err != nil {
		return netReason("ntfy", err)
	}
	defer rs.Body.Close()
	switch {
	case rs.StatusCode == 401 || rs.StatusCode == 403:
		return errors.New("ntfy odmówiło: potrzebny token z prawem zapisu do tego tematu")
	case rs.StatusCode >= 300 && rs.StatusCode < 400:
		return errors.New("ten adres przekierowuje gdzie indziej, spróbuj z https://")
	case rs.StatusCode == 404 || rs.StatusCode == 405:
		return errors.New("to nie wygląda na serwer ntfy")
	case rs.StatusCode != 200:
		return fmt.Errorf("ntfy odpowiedziało %s", rs.Status)
	}
	var ok struct {
		ID string `json:"id"`
	}
	if json.NewDecoder(io.LimitReader(rs.Body, 1<<20)).Decode(&ok) != nil || ok.ID == "" {
		return errors.New("to nie wygląda na serwer ntfy")
	}
	return nil
}

func (n *Ntfy) Send(al []*Alert) {
	if c, _ := n.config(); c.URL == "" {
		return
	}
	for _, a := range al {
		if a.Sev < 2 || time.Now().UnixMilli()-a.Ts > 3600000 { // historia z pierwszego uruchomienia nie dzwoni
			continue
		}
		select {
		case n.ch <- a:
		default:
		}
	}
}

func (n *Ntfy) Info() map[string]any {
	c, from := n.config()
	return map[string]any{"url": c.URL, "report": c.Report, "token": c.Token != "", "from": from}
}

// Save wysyła próbne powiadomienie i zapisuje tylko, gdy ntfy je przyjęło.
func (n *Ntfy) Save(c ntfyConfig, dropToken bool) error {
	var err error
	if c.URL, err = cleanNtfyURL(c.URL); err != nil {
		return err
	}
	if c.Report, err = cleanReport(c.Report); err != nil {
		return err
	}
	c.Token = strings.TrimSpace(c.Token)
	if old, _ := n.config(); c.Token == "" && !dropToken && old.Token != "" {
		if old.URL != c.URL { // zapisanego tokenu nie wysyłamy pod inny adres
			return errors.New("adres się zmienił, wpisz token jeszcze raz albo zaznacz, że go nie ma")
		}
		c.Token = old.Token
	}
	if err := n.push(c, "Portier podłączony", "Tu będą przychodzić alarmy i raport dzienny.", 3); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := n.st.setKV(ntfyKey, string(b)); err != nil {
		return err
	}
	return n.load()
}

func (n *Ntfy) Delete() error {
	if _, err := n.st.db.Exec(`DELETE FROM kv WHERE k=?`, ntfyKey); err != nil {
		return err
	}
	return n.load()
}
