package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// gość wysyła żądania z dowolnego adresu i z dowolnymi nagłówkami.
type guest struct {
	t      *testing.T
	h      http.Handler
	addr   string
	head   map[string]string
	cookie string
}

func (g *guest) do(method, path, body string) *httptest.ResponseRecorder {
	g.t.Helper()
	r := httptest.NewRequest(method, "http://portier.example.com"+path, strings.NewReader(body))
	r.RemoteAddr = g.addr + ":40000"
	if strings.Contains(g.addr, ":") {
		r.RemoteAddr = "[" + g.addr + "]:40000"
	}
	for k, v := range g.head {
		r.Header.Set(k, v)
	}
	if g.cookie != "" {
		r.Header.Set("Cookie", "portier="+g.cookie)
	}
	w := httptest.NewRecorder()
	g.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == "portier" {
			g.cookie = c.Value
		}
	}
	return w
}

func (g *guest) want(code int, method, path, body string) *httptest.ResponseRecorder {
	g.t.Helper()
	w := g.do(method, path, body)
	if w.Code != code {
		g.t.Fatalf("%s %s z %s: %d zamiast %d: %s", method, path, g.addr, w.Code, code, w.Body)
	}
	return w
}

func (g *guest) save(code int, c SecurityCfg) string {
	g.t.Helper()
	b, _ := json.Marshal(c)
	return g.want(code, "POST", "/api/security", string(b)).Body.String()
}

const signIn = `{"user":"admin","password":"haslo-startowe"}`

func shielded(t *testing.T) (*Server, http.Handler) {
	t.Setenv("PORTIER_PASSWORD", "haslo-startowe")
	srv, _ := panel(t)
	srv.auth.mfa = false
	return srv, srv.routes()
}

func viaProxy(ip string) map[string]string {
	return map[string]string{"X-Forwarded-For": ip, "X-Forwarded-Proto": "https", "Origin": "https://portier.example.com", "Sec-Fetch-Site": "same-origin"}
}

func (s *Security) forget() { s.mu.Lock(); s.at = time.Time{}; s.mu.Unlock() }

func TestRequireHTTPS(t *testing.T) {
	srv, h := shielded(t)
	a := &guest{t: t, h: h, addr: "192.168.1.20"}
	a.want(200, "POST", "/api/login", signIn)

	// po HTTP nie da się włączyć, także z podrobionym nagłówkiem
	a.save(400, SecurityCfg{HTTPS: true, Idle: 720})
	a.head = map[string]string{"X-Forwarded-Proto": "https"}
	a.save(400, SecurityCfg{HTTPS: true, Idle: 720})
	// proxy mówi https, ale przeglądarka widzi http
	a.head = map[string]string{"X-Forwarded-Proto": "https", "Origin": "http://portier.example.com"}
	a.save(400, SecurityCfg{HTTPS: true, Idle: 720, Proxies: []string{"192.168.1.20"}})

	p := &guest{t: t, h: h, addr: "192.168.1.7", head: viaProxy("203.0.113.5")}
	if w := p.want(200, "POST", "/api/login", signIn); !strings.Contains(w.Header().Get("Set-Cookie"), "Secure") {
		t.Fatal(w.Header())
	}
	p.head["Origin"] = "https://portier.example.com:8443"
	p.save(200, SecurityCfg{HTTPS: true, Idle: 720, Proxies: []string{"192.168.1.7"}})
	if w := p.want(200, "GET", "/api/state", ""); w.Header().Get("Strict-Transport-Security") != hstsValue {
		t.Fatal(w.Header())
	}

	// wprost po HTTP: przekierowanie zawsze na zapisany adres
	a.head = map[string]string{"Host": "zly.example"}
	for path, to := range map[string]string{"/": "https://portier.example.com:8443/", "/app.js?x=1": "https://portier.example.com:8443/app.js?x=1", "//zly.example/a": "https://portier.example.com:8443/zly.example/a"} {
		if w := a.want(307, "GET", path, ""); w.Header().Get("Location") != to || w.Header().Get("Strict-Transport-Security") != "" {
			t.Fatal(w.Header())
		}
	}
	a.want(403, "GET", "/api/state", "")
	a.want(403, "POST", "/api/login", signIn)
	// obcy udaje proxy: żadnego wejścia ani pętli przekierowań
	a.head = map[string]string{"X-Forwarded-Proto": "https"}
	if w := a.want(403, "GET", "/", ""); !strings.Contains(w.Body.String(), "reset-ochrona") {
		t.Fatal(w.Body)
	}
	// ciasteczko, które kiedyś szło po HTTP, nie działa nawet po HTTPS
	stolen := &guest{t: t, h: h, addr: "192.168.1.7", head: viaProxy("203.0.113.9"), cookie: a.cookie}
	stolen.want(401, "GET", "/api/state", "")

	// agenci, instalator i kafelek działają po HTTP jak dotąd
	m := &guest{t: t, h: h, addr: "192.168.1.30", head: map[string]string{"Authorization": "Bearer tajny"}}
	m.want(204, "POST", "/api/ingest", `{"agent":"serwer-www","os":"linux"}`)
	m.want(200, "GET", "/healthz", "")
	m.want(200, "GET", "/dl/install.sh", "")
	m.want(401, "GET", "/api/status", "")
	for _, x := range []string{"/dl/../api/state", "/dl/%2e%2e/api/me", "/dl/../", "/healthz/../api/state"} {
		if w := m.do("GET", x, ""); w.Code == 200 {
			t.Fatal(x, w.Body)
		}
	}
	if l := srv.securityView(httptest.NewRequest("GET", "/", nil)).(map[string]any)["plain"].([]string); len(l) != 1 || l[0] != "serwer-www" {
		t.Fatal(l)
	}

	// admin nie może usunąć proxy, przez które wchodzi
	p.save(400, SecurityCfg{HTTPS: true, Idle: 720})
	// wyłączenie działa
	p.save(200, SecurityCfg{Idle: 720, Proxies: []string{"192.168.1.7"}})
	a.head = nil
	a.want(200, "GET", "/", "")
}

func TestOnlyFromNets(t *testing.T) {
	_, h := shielded(t)
	a := &guest{t: t, h: h, addr: "192.168.1.20"}
	a.want(200, "POST", "/api/login", signIn)
	if x := a.save(400, SecurityCfg{Idle: 720, Nets: []string{"10.0.0.0/8"}}); !strings.Contains(x, "192.168.1.20") {
		t.Fatal(x)
	}
	a.save(400, SecurityCfg{Idle: 720, Nets: []string{"bzdura"}})
	a.save(200, SecurityCfg{Idle: 720, Nets: []string{"192.168.1.0/24", "2001:db8::/64"}})
	a.want(200, "GET", "/api/state", "")
	(&guest{t: t, h: h, addr: "2001:db8::5"}).want(200, "GET", "/", "")
	(&guest{t: t, h: h, addr: "::ffff:192.168.1.9"}).want(200, "GET", "/", "")

	for _, x := range []map[string]string{nil, {"X-Forwarded-For": "192.168.1.20"}, {"X-Real-Ip": "192.168.1.20", "Forwarded": "for=192.168.1.20"}} {
		out := &guest{t: t, h: h, addr: "203.0.113.9", head: x}
		out.want(403, "GET", "/", "")
		out.want(403, "POST", "/api/login", signIn)
		out.want(403, "GET", "/api/options", "")
		out.want(200, "GET", "/healthz", "")
	}
	m := &guest{t: t, h: h, addr: "203.0.113.9", head: map[string]string{"Authorization": "Bearer tajny"}}
	m.want(204, "POST", "/api/ingest", `{"agent":"vps","os":"linux"}`)

	// za proxy: najpierw trzeba mu zaufać, potem liczy się adres gościa
	a.save(200, SecurityCfg{Idle: 720})
	p := &guest{t: t, h: h, addr: "192.168.1.7", head: viaProxy("192.168.1.20")}
	p.want(200, "POST", "/api/login", signIn)
	p.save(400, SecurityCfg{Idle: 720, Nets: []string{"192.168.1.0/24"}})
	p.save(200, SecurityCfg{Idle: 720, Nets: []string{"192.168.1.0/24"}, Proxies: []string{"192.168.1.7"}})
	// gość z internetu dopisuje na początku zmyślony adres domowy
	out := &guest{t: t, h: h, addr: "192.168.1.7", head: map[string]string{"X-Forwarded-For": "192.168.1.20, 203.0.113.9"}}
	if w := out.want(403, "GET", "/", ""); !strings.Contains(w.Body.String(), "203.0.113.9") {
		t.Fatal(w.Body)
	}
	p.save(400, SecurityCfg{Idle: 720, Proxies: []string{"192.0.0.0/8"}})
}

func TestOrigin(t *testing.T) {
	old := isGateway
	defer func() { isGateway = old }()
	isGateway = func(a netip.Addr) bool { return a.String() == "172.18.0.1" }
	c := &SecurityCfg{Idle: 0, Proxies: []string{"172.18.0.0/16", "192.0.2.1"}}
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ peer, xff, xfp, ip, https string }{
		{"172.18.0.3", "203.0.113.5", "https", "203.0.113.5", "tak"},
		{"172.18.0.3", "10.0.0.1, 203.0.113.5, 192.0.2.1", "http, https", "203.0.113.5", "tak"},
		{"172.18.0.3", "203.0.113.5", "https, http", "203.0.113.5", ""},
		{"172.18.0.3", "10.0.0.1, bzdura", "https", "172.18.0.3", "tak"},
		{"172.18.0.3", "[2001:db8::1]:443", "", "2001:db8::1", ""},
		{"172.18.0.3", "", "", "172.18.0.3", ""},
		{"172.18.0.1", "10.0.0.1", "https", "172.18.0.1", ""}, // bramka Dockera to nie proxy
		{"198.51.100.4", "10.0.0.1", "https", "198.51.100.4", ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = x.peer + ":1"
		r.Header.Set("X-Forwarded-For", x.xff)
		r.Header.Set("X-Forwarded-Proto", x.xfp)
		if o := c.from(r); o.ip.String() != x.ip || o.https != (x.https == "tak") {
			t.Errorf("%+v: %+v", x, o)
		}
	}
}

func TestIdleAndSessions(t *testing.T) {
	srv, h := shielded(t)
	db := srv.st.db
	a := &guest{t: t, h: h, addr: "192.168.1.20", head: map[string]string{"User-Agent": "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0"}}
	b := &guest{t: t, h: h, addr: "192.168.1.21"}
	a.want(200, "POST", "/api/login", signIn)
	b.want(200, "POST", "/api/login", signIn)
	back := func(g *guest, d time.Duration) {
		if _, err := db.Exec(`UPDATE session_info SET seen=? WHERE id=?`, time.Now().Add(-d).UnixMilli(), sessionKey(g.cookie)); err != nil {
			t.Fatal(err)
		}
	}
	back(b, 11*time.Hour)
	b.want(200, "GET", "/api/state", "") // samo odświeżanie nie przedłuża
	back(b, 13*time.Hour)
	b.want(401, "GET", "/api/state", "")
	b.want(401, "GET", "/api/stream", "")
	b.head = map[string]string{humanHeader: "1"} // wygasłej sesji nie da się ożywić
	b.want(401, "GET", "/api/me", "")
	back(a, 11*time.Hour)
	a.head[humanHeader] = "1"
	a.want(200, "GET", "/api/me", "")
	delete(a.head, humanHeader)
	var seen int64
	db.QueryRow(`SELECT seen FROM session_info WHERE id=?`, sessionKey(a.cookie)).Scan(&seen)
	if time.Now().UnixMilli()-seen > 5000 {
		t.Fatal("działanie człowieka nie przedłużyło sesji")
	}

	b.want(200, "POST", "/api/login", signIn)
	var l []sessionRow
	x := a.want(200, "GET", "/api/sessions", "").Body.String()
	json.Unmarshal([]byte(x), &l)
	if len(l) != 2 || strings.Contains(x, a.cookie) || strings.Contains(x, sessionKey(a.cookie)) {
		t.Fatal(x)
	}
	for _, s := range l {
		if s.Current != (s.IP == "192.168.1.20") || s.Current && s.Device != "Firefox, Windows" {
			t.Fatalf("%+v", s)
		}
		if !s.Current {
			a.want(200, "DELETE", "/api/sessions?id="+s.ID, "")
		}
	}
	b.want(401, "GET", "/api/me", "")
	a.want(400, "DELETE", "/api/sessions?id=%25", "")
	b.want(200, "POST", "/api/login", signIn)
	a.want(200, "DELETE", "/api/sessions?id=inne", "")
	b.want(401, "GET", "/api/me", "")
	a.want(200, "GET", "/api/me", "")

	// nowe logowanie w tej samej przeglądarce zamyka poprzednią sesję
	old := a.cookie
	a.want(200, "POST", "/api/login", signIn)
	(&guest{t: t, h: h, addr: "192.168.1.20", cookie: old}).want(401, "GET", "/api/me", "")

	// sesja sprzed aktualizacji nie ma opisu, a mimo to działa dalej
	db.Exec(`DELETE FROM session_info`)
	if _, err := NewAuth(db, false); err != nil {
		t.Fatal(err)
	}
	a.want(200, "GET", "/api/me", "")
}

func TestGuessing(t *testing.T) {
	srv, h := shielded(t)
	owner := &guest{t: t, h: h, addr: "192.168.1.20"}
	owner.want(200, "POST", "/api/login", signIn)
	// seria wysłana naraz nie może ominąć limitu
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := map[int]int{}
	for range 40 {
		wg.Go(func() {
			c := (&guest{t: t, h: h, addr: "2001:db8::" + randHex(2)}).do("POST", "/api/login", `{"user":"admin","password":"zle"}`).Code
			mu.Lock()
			n[c]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if n[403] != 10 || n[429] != 30 {
		t.Fatal(n)
	}
	// obcy zablokował konto dla siebie, ale nie dla właściciela
	(&guest{t: t, h: h, addr: "203.0.113.8"}).want(429, "POST", "/api/login", signIn)
	owner.want(200, "POST", "/api/login", signIn)
	owner.want(200, "POST", "/api/password", `{"old":"haslo-startowe","new":"haslo-startowe"}`)

	if _, err := srv.st.db.Exec(`UPDATE users SET totp='JBSWY3DPEHPK3PXP',totp_on=1`); err != nil {
		t.Fatal(err)
	}
	last := 0
	for range 11 {
		srv.auth.mu.Lock()
		delete(srv.auth.fails, "ip:192.168.1.20") // jakby mijały minuty
		srv.auth.mu.Unlock()
		last = owner.do("POST", "/api/login", `{"user":"admin","password":"haslo-startowe","code":"abcdef"}`).Code
	}
	if last != 429 {
		t.Fatal(last)
	}
}

func TestAudit(t *testing.T) {
	srv, h := shielded(t)
	a := &guest{t: t, h: h, addr: "192.168.1.20"}
	a.do("POST", "/api/login", `{"user":"admin","password":"zle-haslo-x"}`)
	a.want(200, "POST", "/api/login", signIn)
	a.want(200, "POST", "/api/users", `{"name":"ola","password":"dlugie-haslo-oli","role":"podglad"}`)
	a.want(200, "POST", "/api/tokens", `{"name":"serwer-2"}`)
	a.want(200, "PUT", "/api/addresses", `{"ip":"192.168.1.0/24","name":"Dom","trusted":true}`)
	a.want(400, "DELETE", "/api/addresses?ip=bzdura", "")
	x := a.want(200, "GET", "/api/audit", "").Body.String()
	for _, w := range []string{"Zły login", "Logowanie", "Dodano konto ola (podglad)", "Nowy token maszyny serwer-2", "Opisano adres 192.168.1.0/24 (Dom)", "192.168.1.20"} {
		if !strings.Contains(x, w) {
			t.Errorf("brak „%s”: %s", w, x)
		}
	}
	for _, w := range []string{"haslo", "pt_", "bzdura"} {
		if strings.Contains(x, w) {
			t.Errorf("w dzienniku jest „%s”", w)
		}
	}
	if noSecrets("http://ola:tajne@192.0.2.5:3000/x?k=1") != "http://192.0.2.5:3000/x" {
		t.Fatal()
	}
	if describe("POST /api/nowosc", httptest.NewRequest("POST", "/", nil)) == "" {
		t.Fatal("nieznana zmiana nie trafiłaby do dziennika")
	}
	v := &guest{t: t, h: h, addr: "192.168.1.22"}
	v.want(200, "POST", "/api/login", `{"user":"ola","password":"dlugie-haslo-oli"}`)
	for _, p := range []string{"/api/audit", "/api/sessions", "/api/security", "/api/start", "/api/hints"} {
		v.want(403, "GET", p, "")
	}
	v.want(403, "DELETE", "/api/sessions?id=inne", "")
	v.want(403, "POST", "/api/security", "{}")

	// zalew odmów nie wypycha śladów po zmianach
	for range 700 {
		srv.auth.audit("nikt", "203.0.113.9", auditRefuse, "Zły login lub hasło")
	}
	if err := srv.st.Flush(24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	var refused, rest int
	srv.st.db.QueryRow(`SELECT SUM(kind='odmowa'),SUM(kind!='odmowa') FROM audit`).Scan(&refused, &rest)
	if refused != 500 || rest < 5 {
		t.Fatal(refused, rest)
	}
}

func TestResetProtection(t *testing.T) {
	srv, h := shielded(t)
	t.Setenv("PORTIER_DATA", filepath.Dir(dbPath(t, srv.st)))
	if err := srv.st.setKV(securityKey, `{"https":true,"url":"https://portier.example.com","idle":60,"nets":["10.0.0.0/8"],"proxies":["10.0.0.2"]}`); err != nil {
		t.Fatal(err)
	}
	srv.auth.sec.forget()
	g := &guest{t: t, h: h, addr: "192.168.1.20"}
	g.want(403, "GET", "/", "")
	// polecenie otwiera portier.db, a test ma plik o innej nazwie
	if _, err := srv.st.db.Exec(`VACUUM INTO ?`, filepath.Join(env("PORTIER_DATA", ""), "portier.db")); err != nil {
		t.Fatal(err)
	}
	if err := ResetProtection(); err != nil {
		t.Fatal(err)
	}
	db, err := openData()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := (&Security{db: db}).read()
	if err != nil || c.HTTPS || len(c.Nets) != 0 || c.Idle != 60 || len(c.Proxies) != 1 {
		t.Fatalf("%v %+v", err, c)
	}
	// uszkodzony wpis nie otwiera panelu, obowiązują ostatnie dobre ustawienia
	srv.st.setKV(securityKey, "{")
	srv.auth.sec.forget()
	g.want(403, "GET", "/", "")
}

func TestHints(t *testing.T) {
	srv, _ := shielded(t)
	r := httptest.NewRequest("GET", "http://portier.example.com/", nil)
	r.RemoteAddr = "203.0.113.5:1"
	if x := srv.hints(r).(map[string]string); x["unifi"] != "https://192.168.1.1" || x["adguard"] != "" || x["ntfy"] != "" || x["lan"] != "" {
		t.Fatal(x)
	}
	send := func(p *Payload) {
		if err := srv.st.Ingest(p); err != nil {
			t.Fatal(err)
		}
	}
	send(&Payload{Agent: "serwer-dom", OS: "linux", IPs: []string{"192.168.50.5", "10.8.0.2", "172.20.0.1"}, HasConn: true,
		Conns:   []Conn{{Dir: "in", Container: "adguardhome", IP: "192.168.50.20", Port: 53, Open: 1}, {Dir: "in", Container: "adguardhome", IP: "192.168.50.20", Port: 8083, Open: 1}},
		Batches: []Batch{{Source: "container", Name: "Kontener ntfy", Lines: []Line{{S: "start 192.0.2.1"}}}}})
	if x := srv.hints(r).(map[string]string); x["unifi"] != "https://192.168.50.1" || x["adguard"] != "http://192.168.50.5:8083" || x["ntfy"] != "https://ntfy.example.com/portier" || x["lan"] != "192.168.50.0/24" {
		t.Fatal(x)
	}
	v := srv.startView().(map[string]any)
	if v["left"].(int) != len(startSteps)-2 { // agent już działa, a krok o logach UniFi pokazujemy dopiero z UniFi
		t.Fatal(v)
	}
	if err := srv.saveStart(httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"unifi","skip":true}`))); err != nil || srv.startView().(map[string]any)["left"].(int) != len(startSteps)-3 {
		t.Fatal(err)
	}
	if err := srv.saveStart(httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"agent","skip":true}`))); err != nil || len(srv.startState().Skip) != 1 {
		t.Fatal("punktu o agencie nie da się pominąć")
	}
}

func TestAuditReadable(t *testing.T) {
	if g := newIdle("bezczynność 12h0m0s; bezczynność 15m0s; bezczynność 24h0m0s"); g != "bezczynność 12 godzin; bezczynność 15 minut; bezczynność doba" {
		t.Fatal(g)
	}
	r := httptest.NewRequest("POST", "/api/port", strings.NewReader(`{"agent":"serwer-win","proto":"tcp","port":3389,"expected":true}`))
	if g := describe("POST /api/port", r); g != "Oznaczono „tak ma być”: port 3389 na maszynie serwer-win" {
		t.Fatal(g)
	}
}
