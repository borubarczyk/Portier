package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Blokowanie adresów przez lokalne API CrowdSec (LAPI). Portier tylko dopisuje
// i usuwa decyzje, a ruch zatrzymuje bouncer. Dodanie decyzji wymaga konta
// maszyny (login i hasło); klucz bouncera pozwala wyłącznie czytać.

type csConfig struct {
	URL      string `json:"url"`
	Login    string `json:"login"`
	Password string `json:"password"`
}

const (
	csKey    = "cfg|crowdsec"
	csReason = "Portier: blokada z panelu"
	// Decyzje z innym pochodzeniem CrowdSec domyślnie zgłasza do swojej centrali.
	// Te z „cscli” zostają na miejscu, dopóki ktoś sam nie włączy ich udostępniania.
	csOrigin    = "cscli"
	csMaxList   = 500
	csMaxBody   = 32 << 20
	csPerMinute = 10
)

const csSchema = `
CREATE TABLE IF NOT EXISTS block_log(id INTEGER PRIMARY KEY, ts INTEGER, who TEXT, action TEXT, target TEXT, until INTEGER, note TEXT);
CREATE TABLE IF NOT EXISTS own_addrs(k TEXT, ip TEXT, last INTEGER, PRIMARY KEY(k,ip));
`

type csDecision struct {
	ID        int64  `json:"id,omitempty"`
	Duration  string `json:"duration"`
	Origin    string `json:"origin"`
	Scenario  string `json:"scenario"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Type      string `json:"type"`
	Simulated bool   `json:"simulated,omitempty"`
}

type csAlert struct {
	ID        int64        `json:"id"`
	CreatedAt string       `json:"created_at"`
	Decisions []csDecision `json:"decisions"`
}

// csBlock to jedna trwająca blokada w postaci dla panelu.
type csBlock struct {
	IDs    []int64 `json:"ids"`
	Target string  `json:"target"` // adres albo sieć
	Range  bool    `json:"range"`
	Type   string  `json:"type"`
	Origin string  `json:"origin"`
	Why    string  `json:"why"`
	Who    string  `json:"who"` // konto z Portiera
	Since  int64   `json:"since"`
	Until  int64   `json:"until"`
	prefix netip.Prefix
}

type csLog struct {
	Ts     int64  `json:"ts"`
	Who    string `json:"who"`
	Action string `json:"action"` // block | unblock
	Target string `json:"target"`
	Until  int64  `json:"until"`
	Note   string `json:"note"`
}

/* ---------- klient LAPI ---------- */

type csClient struct {
	cfg   csConfig
	http  *http.Client
	mu    sync.Mutex
	token string
	exp   time.Time
}

func newCSClient(c csConfig) *csClient {
	return &csClient{cfg: c, http: &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

var (
	errCSNotFound = errors.New("CrowdSec nie zna tego polecenia, prawdopodobnie jest zbyt stary")
	errCSDown     = errors.New("CrowdSec nie odpowiada pod tym adresem")
	errCSCut      = errors.New("CrowdSec przerwał odpowiedź")
	errCSOther    = errors.New("pod tym adresem działa coś innego niż API CrowdSec")
)

func (c *csClient) raw(ctx context.Context, method, path, token string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	rq, err := http.NewRequestWithContext(ctx, method, c.cfg.URL+path, body)
	if err != nil {
		return 0, errors.New("niepoprawny adres CrowdSec")
	}
	// LAPI odrzuca logowanie, gdy w nazwie programu nie ma dokładnie jednego ukośnika
	rq.Header.Set("User-Agent", "portier/1")
	rq.Header.Set("Content-Type", "application/json")
	if token != "" {
		rq.Header.Set("Authorization", "Bearer "+token)
	}
	rs, err := c.http.Do(rq)
	var cert *tls.CertificateVerificationError
	switch {
	case errors.As(err, &cert):
		return 0, errors.New("CrowdSec ma własny certyfikat, któremu Portier nie ufa; w sieci Dockera użyj http://")
	case err != nil:
		return 0, errCSDown
	}
	defer rs.Body.Close()
	b, err := io.ReadAll(io.LimitReader(rs.Body, csMaxBody+1))
	if err != nil {
		return 0, errCSCut
	}
	if len(b) > csMaxBody {
		return 0, errors.New("CrowdSec odesłał zbyt długą listę")
	}
	if rs.StatusCode/100 != 2 {
		return rs.StatusCode, nil
	}
	if out != nil && json.Unmarshal(b, out) != nil {
		return 0, errCSOther
	}
	return rs.StatusCode, nil
}

func (c *csClient) login(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.exp) {
		return c.token, nil
	}
	var t struct {
		Token  string    `json:"token"`
		Expire time.Time `json:"expire"`
	}
	st, err := c.raw(ctx, "POST", "/v1/watchers/login", "", map[string]any{"machine_id": c.cfg.Login, "password": c.cfg.Password, "scenarios": []string{}}, &t)
	switch {
	case err != nil:
		return "", err
	case st == 401 || st == 403:
		return "", errors.New("CrowdSec odrzucił nazwę lub hasło. Uruchom polecenie z instrukcji i zapisz jeszcze raz")
	case st/100 != 2 || t.Token == "":
		return "", errCSOther
	}
	c.token, c.exp = t.Token, time.Now().Add(30*time.Minute)
	return c.token, nil
}

func (c *csClient) call(ctx context.Context, method, path string, in, out any) error {
	for try := 0; ; try++ {
		tok, err := c.login(ctx)
		if err != nil {
			return err
		}
		st, err := c.raw(ctx, method, path, tok, in, out)
		switch {
		case err != nil:
			return err
		case st/100 == 2:
			return nil
		case st == 401 && try == 0: // po restarcie CrowdSec stare tokeny tracą ważność
			c.mu.Lock()
			c.token = ""
			c.mu.Unlock()
			continue
		case st == 401 || st == 403:
			return errors.New("CrowdSec odmówił dostępu")
		case st == 404:
			return errCSNotFound
		}
		return fmt.Errorf("CrowdSec odpowiedział błędem %d", st)
	}
}

// isLAPI poznaje API CrowdSec, zanim wyślemy tam hasło.
func (c *csClient) isLAPI(ctx context.Context) error {
	st, err := c.raw(ctx, "GET", "/v1/decisions", "", nil, nil)
	if err != nil {
		return err
	}
	if st != 401 && st != 403 {
		return errCSOther
	}
	var h struct{ Status string }
	if st, err = c.raw(ctx, "GET", "/health", "", nil, &h); err != nil {
		return err
	}
	if st/100 == 2 && h.Status != "up" {
		return errCSOther
	}
	return nil
}

func (c *csClient) alerts(ctx context.Context, q url.Values) ([]csAlert, error) {
	q.Set("has_active_decision", "true")
	q.Set("simulated", "false")
	var l []csAlert
	return l, c.call(ctx, "GET", "/v1/alerts?"+q.Encode(), nil, &l)
}

func (c *csClient) add(ctx context.Context, p netip.Prefix, d time.Duration) error {
	scope, now := "Range", time.Now().UTC().Format(time.RFC3339)
	if p.IsSingleIP() {
		scope = "Ip"
	}
	v := prefixText(p)
	return c.call(ctx, "POST", "/v1/alerts", []map[string]any{{"capacity": 0, "leakspeed": "0", "events": []any{}, "events_count": 1, "message": csReason, "scenario": csReason, "scenario_hash": "", "scenario_version": "",
		"simulated": false, "remediation": true, "start_at": now, "stop_at": now, "source": map[string]string{"scope": scope, "value": v},
		"decisions": []csDecision{{Duration: d.String(), Origin: csOrigin, Scenario: csReason, Scope: scope, Value: v, Type: "ban"}}}}, nil)
}

func (c *csClient) allowlisted(ctx context.Context, ip string) (bool, error) {
	var r struct {
		Allowlisted bool `json:"allowlisted"`
	}
	err := c.call(ctx, "GET", "/v1/allowlists/check/"+url.PathEscape(ip), nil, &r)
	if errors.Is(err, errCSNotFound) { // starsze wersje nie mają takich list
		return false, nil
	}
	return r.Allowlisted, err
}

func prefixText(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func toPrefix(v string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(v); err == nil {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(v)
	return p.Masked(), err == nil
}

func covers(out, in netip.Prefix) bool { return out.Bits() <= in.Bits() && out.Contains(in.Addr()) }

// blocksOf wybiera z alertów trwające decyzje dotyczące adresów i sieci.
func blocksOf(l []csAlert, now time.Time) []csBlock {
	out := []csBlock{}
	for _, a := range l {
		since, _ := time.Parse(time.RFC3339, a.CreatedAt)
		for _, d := range a.Decisions {
			left, err := time.ParseDuration(d.Duration)
			p, ok := toPrefix(d.Value)
			if err != nil || left <= 0 || d.Simulated || !ok || !(strings.EqualFold(d.Scope, "ip") || strings.EqualFold(d.Scope, "range")) {
				continue
			}
			out = append(out, csBlock{IDs: []int64{d.ID}, Target: prefixText(p), Range: !p.IsSingleIP(), Type: clip(d.Type, 40), Origin: clip(d.Origin, 40), Why: clip(d.Scenario, 200), Since: since.UnixMilli(), Until: now.Add(left).UnixMilli(), prefix: p})
		}
	}
	return out
}

// covering zwraca wszystkie decyzje obejmujące adres. Wspólna lista CrowdSec to
// jeden alert z dziesiątkami tysięcy decyzji, więc pobieramy ją tylko wtedy,
// gdy tani pierwszy odczyt mówi, że ten adres na niej jest.
func (c *csClient) covering(ctx context.Context, p netip.Prefix) ([]csBlock, error) {
	q := func(k, v string) url.Values {
		return url.Values{"range": {p.String()}, k: {v}, "limit": {"50"}}
	}
	l, err := c.alerts(ctx, q("include_capi", "false"))
	if err != nil {
		return nil, err
	}
	heads, err := c.alerts(ctx, q("with_decisions", "false"))
	if err != nil {
		return nil, err
	}
	for _, h := range heads {
		if slices.ContainsFunc(l, func(a csAlert) bool { return a.ID == h.ID }) {
			continue
		}
		var a csAlert
		if err := c.call(ctx, "GET", fmt.Sprintf("/v1/alerts/%d", h.ID), nil, &a); err != nil {
			return nil, err
		}
		l = append(l, a)
	}
	return slices.DeleteFunc(blocksOf(l, time.Now()), func(b csBlock) bool { return !covers(b.prefix, p) }), nil
}

/* ---------- ustawienia i stan ---------- */

type CrowdSec struct {
	st   *Store
	mu   sync.Mutex
	cl   *csClient // nil, gdy niepodłączony
	demo bool

	opMu   sync.Mutex // blokady idą pojedynczo, żeby limit i ślad się zgadzały
	listMu sync.Mutex
	list   []csBlock
	more   bool
	listAt time.Time
	err    error
}

func NewCrowdSec(st *Store) (*CrowdSec, error) {
	c := &CrowdSec{st: st}
	if v := st.getKV(csKey); v != "" {
		var x csConfig
		if err := json.Unmarshal([]byte(v), &x); err != nil {
			return nil, err
		}
		c.cl = newCSClient(x)
	}
	return c, nil
}

func (c *CrowdSec) client() *csClient {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cl
}

func (c *CrowdSec) set(cl *csClient) {
	c.mu.Lock()
	c.cl = cl
	c.mu.Unlock()
	c.forget()
}

func (c *CrowdSec) forget() {
	c.listMu.Lock()
	c.listAt = time.Time{}
	c.listMu.Unlock()
}

// blocks zwraca trwające blokady bez wspólnych list. Wynik, także błąd, jest
// pamiętany przez chwilę, żeby niedziałający CrowdSec nie spowalniał panelu.
func (c *CrowdSec) blocks(ctx context.Context) ([]csBlock, bool, error) {
	c.listMu.Lock()
	defer c.listMu.Unlock()
	cl := c.client()
	if cl == nil {
		return []csBlock{}, false, nil
	}
	if time.Since(c.listAt) < 20*time.Second {
		return c.list, c.more, c.err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second)
	defer cancel()
	l, err := cl.alerts(ctx, url.Values{"include_capi": {"false"}, "limit": {fmt.Sprint(csMaxList)}})
	c.list, c.more, c.err, c.listAt = []csBlock{}, len(l) >= csMaxList, err, time.Now()
	at := map[string]int{}
	for _, b := range blocksOf(l, time.Now()) {
		if i, ok := at[b.Target]; ok { // kilka decyzji o tym samym adresie to dla człowieka jedna blokada
			x := &c.list[i]
			x.IDs = append(x.IDs, b.IDs...)
			if b.Until > x.Until {
				x.Until, x.Why, x.Origin, x.Type, x.Since = b.Until, b.Why, b.Origin, b.Type, b.Since
			}
			continue
		}
		if len(c.list) >= csMaxList {
			c.more = true
			break
		}
		at[b.Target] = len(c.list)
		c.list = append(c.list, b)
	}
	return c.list, c.more, c.err
}

func (c *CrowdSec) Info(ctx context.Context) map[string]any {
	out := map[string]any{"url": "", "from": "", "login": ""}
	if cl := c.client(); cl != nil {
		out["url"], out["login"], out["from"] = cl.cfg.URL, cl.cfg.Login, "panel"
		l, _, err := c.blocks(ctx)
		out["ok"], out["state"] = err == nil, fmt.Sprintf("Działa, blokady: %d", len(l))
		if err != nil {
			out["state"] = titleCase(err.Error())
		}
		out["bouncer"] = c.bouncer()
	}
	return out
}

// bouncer mówi, czy coś odbiera decyzje. LAPI nie zdradza tego kontu maszyny,
// ale każde odpytanie widać w logach kontenera CrowdSec.
func (c *CrowdSec) bouncer() map[string]any {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	name, last, logs := "", int64(0), false
	for n, t := range c.st.parser.bouncers {
		if t > last {
			name, last = n, t
		}
	}
	for _, s := range c.st.sources {
		logs = logs || strings.HasPrefix(s.Format, "CrowdSec")
	}
	return map[string]any{"name": name, "last": last, "logs": logs || last > 0}
}

var reBouncer = regexp.MustCompile(`"(?:GET|HEAD) /v1/decisions\S* HTTP/[\d.]+ (?:200|304) .*?((?i:[a-z0-9_.-]{0,60}bouncer[a-z0-9_.-]{0,40}))/`)

// noteBouncer rozpoznaje w logu LAPI udane odpytanie przez bouncer.
func (p *Parser) noteBouncer(line string, ts int64) bool {
	m := reBouncer.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	if p.bouncers == nil || len(p.bouncers) > 50 {
		p.bouncers = map[string]int64{}
	}
	p.bouncers[m[1]] = max(p.bouncers[m[1]], ts)
	return true
}

func cleanCSURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("podaj adres API CrowdSec, np. http://crowdsec:8080")
	}
	if u.Port() == "" && u.Scheme == "http" {
		u.Host += ":8080"
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

// find szuka LAPI pod typową nazwą kontenera i na maszynach z agentem.
func (c *CrowdSec) find(ctx context.Context) string {
	try := []string{"http://crowdsec:8080", "http://host.docker.internal:8080"}
	c.st.mu.Lock()
	for _, m := range c.st.agentIPs {
		for ip := range m {
			if a, err := netip.ParseAddr(ip); err == nil && a.IsPrivate() && len(try) < 40 {
				try = append(try, "http://"+netip.AddrPortFrom(a, 8080).String())
			}
		}
	}
	c.st.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	hit := make([]bool, len(try))
	var wg sync.WaitGroup
	for i, u := range try {
		wg.Go(func() { hit[i] = newCSClient(csConfig{URL: u}).isLAPI(ctx) == nil })
	}
	wg.Wait()
	if i := slices.Index(hit, true); i >= 0 {
		return try[i]
	}
	return ""
}

// Save sprawdza konto w CrowdSec i dopiero wtedy zapisuje.
func (c *CrowdSec) Save(ctx context.Context, x csConfig) error {
	if c.demo {
		return errors.New("w trybie demo tego nie zmienisz")
	}
	x.Login, x.Password = strings.TrimSpace(x.Login), strings.TrimSpace(x.Password)
	if x.Login == "" {
		return errors.New("podaj nazwę maszyny z polecenia, np. portier")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var err error
	if strings.TrimSpace(x.URL) == "" {
		if x.URL = c.find(ctx); x.URL == "" {
			return errors.New("nie znalazłem CrowdSec w sieci. Rozwiń „Portier nie widzi CrowdSec” i zrób, co tam opisano")
		}
	} else if x.URL, err = cleanCSURL(x.URL); err != nil {
		return err
	}
	if x.Password == "" {
		old := c.client()
		if old == nil || old.cfg.URL != x.URL || old.cfg.Login != x.Login { // zapisanego hasła nie wysyłamy gdzie indziej
			return errors.New("wpisz hasło")
		}
		x.Password = old.cfg.Password
	}
	cl := newCSClient(x)
	if err := cl.isLAPI(ctx); err != nil {
		if errors.Is(err, errCSDown) {
			return errors.New("CrowdSec nie odpowiada pod adresem " + x.URL + ". Jeśli działa w innej sieci Dockera albo na innym serwerze, rozwiń „Portier nie widzi CrowdSec”")
		}
		return err
	}
	if _, err := cl.alerts(ctx, url.Values{"include_capi": {"false"}, "limit": {"1"}}); err != nil {
		return err
	}
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	if err := c.st.setKV(csKey, string(b)); err != nil {
		return err
	}
	c.set(cl)
	return nil
}

func (c *CrowdSec) Delete() error {
	if c.demo {
		return errors.New("w trybie demo tego nie zmienisz")
	}
	if _, err := c.st.db.Exec(`DELETE FROM kv WHERE k=?`, csKey); err != nil {
		return err
	}
	c.set(nil)
	return nil
}

/* ---------- ślad ---------- */

func (c *CrowdSec) history(limit int) ([]csLog, error) {
	rows, err := c.st.db.Query(`SELECT ts,who,action,target,until,note FROM block_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []csLog{}
	for rows.Next() {
		var x csLog
		if err := rows.Scan(&x.Ts, &x.Who, &x.Action, &x.Target, &x.Until, &x.Note); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// recorded zapisuje ślad przed zmianą, a gdy CrowdSec ją odrzuci, wycofuje go.
// Dzięki temu nie ma zmiany bez śladu, nawet gdy program padnie w połowie.
func (c *CrowdSec) recorded(x csLog, do func() error) error {
	r, err := c.st.db.Exec(`INSERT INTO block_log(ts,who,action,target,until,note) VALUES(?,?,?,?,?,?)`, x.Ts, x.Who, x.Action, x.Target, x.Until, x.Note)
	if err != nil {
		return err
	}
	err = do()
	c.forget()
	if err == nil {
		return nil
	}
	id, e := r.LastInsertId()
	if e == nil {
		q := `DELETE FROM block_log WHERE id=?`
		if errors.Is(err, errCSDown) || errors.Is(err, errCSCut) { // zmiana mogła dojść, zostaje więc w śladzie
			q = `UPDATE block_log SET note='CrowdSec nie potwierdził tej zmiany' WHERE id=?`
		}
		_, e = c.st.db.Exec(q, id)
	}
	if e != nil {
		log.Println("ślad blokad:", e)
	}
	return err
}

// block dopisuje decyzję. Adres musi wcześniej przejść przez canBlock.
func (c *CrowdSec) block(ctx context.Context, p netip.Prefix, ip string, days int, who string) error {
	if days != 1 && days != 7 && days != 30 {
		return errors.New("wybierz 1, 7 albo 30 dni")
	}
	cl := c.client()
	if cl == nil {
		return errors.New("najpierw podłącz CrowdSec w Ustawieniach")
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	now := time.Now()
	var n int
	if err := c.st.db.QueryRow(`SELECT COUNT(*) FROM block_log WHERE action='block' AND ts>?`, now.Add(-time.Minute).UnixMilli()).Scan(&n); err != nil {
		return err
	}
	if n >= csPerMinute {
		return fmt.Errorf("limit to %d blokad na minutę, odczekaj chwilę", csPerMinute)
	}
	if ok, err := cl.allowlisted(ctx, ip); err != nil {
		return err
	} else if ok {
		return errors.New("ten adres jest na liście wyjątków CrowdSec (allowlist), więc go nie blokuję")
	}
	d := time.Duration(days) * 24 * time.Hour
	return c.recorded(csLog{Ts: now.UnixMilli(), Who: who, Action: "block", Target: prefixText(p), Until: now.Add(d).UnixMilli()}, func() error { return cl.add(ctx, p, d) })
}

// unblock usuwa wskazane decyzje, ale tylko te, które naprawdę obejmują ten adres.
func (c *CrowdSec) unblock(ctx context.Context, p netip.Prefix, ids []int64, who string) error {
	cl := c.client()
	if cl == nil {
		return errors.New("CrowdSec nie jest podłączony")
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	l, err := cl.covering(ctx, p)
	if err != nil {
		return err
	}
	n := 0
	for _, b := range l {
		if !slices.Contains(ids, b.IDs[0]) {
			continue
		}
		x := csLog{Ts: time.Now().UnixMilli(), Who: who, Action: "unblock", Target: b.Target, Note: b.Why}
		if err := c.recorded(x, func() error { return cl.call(ctx, "DELETE", fmt.Sprintf("/v1/decisions/%d", b.IDs[0]), nil, nil) }); err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		c.forget()
		return errors.New("tej blokady już nie ma")
	}
	return nil
}

/* ---------- API ---------- */

func (s *Server) blockRoutes(admin func(string, func(*http.Request, *Session) (any, error))) {
	admin("POST /api/config/crowdsec", func(r *http.Request, _ *Session) (any, error) {
		var c csConfig
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		return "ok", s.cs.Save(r.Context(), c)
	})
	admin("DELETE /api/config/crowdsec", func(*http.Request, *Session) (any, error) { return "ok", s.cs.Delete() })
	admin("GET /api/blocks", func(r *http.Request, _ *Session) (any, error) { return s.blockList(r) })
	admin("GET /api/block", func(r *http.Request, _ *Session) (any, error) { return s.blockInfo(r) })
	admin("POST /api/block", func(r *http.Request, x *Session) (any, error) {
		var in struct {
			IP   string
			Days int
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		p, err := s.canBlock(r, in.IP)
		if err != nil {
			return nil, err
		}
		// zamknięcie karty nie może przerwać zmiany w połowie
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
		defer cancel()
		return "ok", s.cs.block(ctx, p, cleanIP(in.IP), in.Days, x.Name)
	})
	admin("DELETE /api/block", func(r *http.Request, x *Session) (any, error) {
		var in struct {
			Target string
			IDs    []int64
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		p, ok := toPrefix(in.Target)
		if !ok {
			return nil, errors.New("to nie jest adres ani sieć")
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
		defer cancel()
		return "ok", s.cs.unblock(ctx, p, in.IDs, x.Name)
	})
}

// blockList: trwające blokady, ślad zmian i znaczniki dla listy adresów.
func (s *Server) blockList(r *http.Request) (any, error) {
	l, more, err := s.cs.blocks(r.Context())
	hist, lerr := s.cs.history(2000)
	if lerr != nil {
		return nil, lerr
	}
	l = slices.Clone(l)
	single, marks := map[string]int64{}, map[string]int64{}
	var nets []csBlock
	for i := range l {
		l[i].Who = whoBlocked(l[i], hist)
		if l[i].Type != "ban" {
			continue
		}
		if l[i].Range {
			nets = append(nets, l[i])
		} else {
			single[l[i].Target] = l[i].Until
		}
	}
	if len(l) > 0 {
		s.st.mu.Lock()
		ips := make([]string, 0, len(s.st.ips))
		for ip := range s.st.ips {
			ips = append(ips, ip)
		}
		s.st.mu.Unlock()
		for _, ip := range ips {
			u := single[ip]
			if len(nets) > 0 {
				if a, err := netip.ParseAddr(ip); err == nil {
					for _, b := range nets {
						if b.prefix.Contains(a) {
							u = max(u, b.Until)
						}
					}
				}
			}
			if u > 0 {
				marks[ip] = u
			}
		}
	}
	out := map[string]any{"on": s.cs.client() != nil, "blocks": l, "more": more, "marks": marks, "log": hist[:min(len(hist), 50)], "bouncer": s.cs.bouncer()}
	if err != nil {
		out["error"] = titleCase(err.Error())
	}
	return out, nil
}

func whoBlocked(b csBlock, hist []csLog) string {
	if b.Why == csReason {
		for _, x := range hist {
			if x.Action == "block" && x.Target == b.Target {
				return x.Who
			}
		}
	}
	return ""
}

// blockInfo: wszystko, co panel musi wiedzieć przed zablokowaniem jednego adresu.
func (s *Server) blockInfo(r *http.Request) (any, error) {
	ip := cleanIP(r.URL.Query().Get("ip"))
	a, ok := toPrefix(ip)
	if !ok {
		return nil, errors.New("to nie jest adres IP")
	}
	hist, err := s.cs.history(2000)
	if err != nil {
		return nil, err
	}
	hist = slices.DeleteFunc(hist, func(x csLog) bool { p, ok := toPrefix(x.Target); return !ok || !covers(p, a) })
	cl := s.cs.client()
	out := map[string]any{"on": cl != nil, "log": hist[:min(len(hist), 50)]}
	if cl == nil {
		return out, nil
	}
	p, err := s.canBlock(r, ip)
	if err != nil {
		out["deny"] = titleCase(err.Error())
	} else {
		out["target"] = prefixText(p)
	}
	me := []string{}
	for _, x := range requestAddrs(r) {
		me = append(me, x.String())
	}
	out["me"], out["bouncer"] = me, s.cs.bouncer()
	var user string
	if s.st.db.QueryRow(`SELECT user FROM events WHERE ip=? AND kind='login' AND outcome='ok' ORDER BY ts DESC LIMIT 1`, ip).Scan(&user) == nil {
		out["login"] = orHost(user, "nieznane")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	l, err := cl.covering(ctx, a)
	if err != nil {
		out["error"] = titleCase(err.Error())
		return out, nil
	}
	for i := range l {
		l[i].Who = whoBlocked(l[i], hist)
	}
	out["blocks"] = l
	return out, nil
}
