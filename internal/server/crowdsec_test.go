package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type csRig struct {
	t    *testing.T
	s    *Server
	h    http.Handler
	fake *csFake
	lapi *httptest.Server
}

func newCSRig(t *testing.T) *csRig {
	st := testStore(t)
	a, err := NewAuth(st.db, false)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := NewCrowdSec(st)
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewNtfy(st)
	if err != nil {
		t.Fatal(err)
	}
	g := &csRig{t: t, s: &Server{st: st, book: st.book, auth: a, cs: cs, ntfy: n, token: "tok", clients: map[chan []byte]bool{}}, fake: &csFake{pass: "dobre"}}
	g.h = g.s.routes()
	g.lapi = httptest.NewServer(g.fake)
	t.Cleanup(g.lapi.Close)
	for id, role := range map[string]string{"a": roleAdmin, "b": roleAdmin, "v": roleView} {
		if _, err := st.db.Exec(`INSERT INTO sessions VALUES(?,?,?,0,0,?)`, sessionKey(id), "konto-"+id, role, time.Now().Add(time.Hour).UnixMilli()); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`INSERT INTO session_info VALUES(?,0,?,'','',0)`, sessionKey(id), time.Now().UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

// do wysyła żądanie jako sesja id, przez proxy podające adres gościa.
func (g *csRig) do(id, guest, method, path, body string) (int, string) {
	g.t.Helper()
	r := httptest.NewRequest(method, "http://portier.example.com"+path, strings.NewReader(body))
	r.RemoteAddr = "172.18.0.5:4000"
	r.AddCookie(&http.Cookie{Name: "portier", Value: id})
	if guest != "" {
		r.Header.Set("X-Forwarded-For", guest)
	}
	w := httptest.NewRecorder()
	g.h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Body)
	return w.Code, string(b)
}

func (g *csRig) connect() {
	g.t.Helper()
	if c, b := g.do("a", "203.0.113.200", "POST", "/api/config/crowdsec", `{"url":"`+g.lapi.URL+`","login":"portier","password":"dobre"}`); c != 200 {
		g.t.Fatal(c, b)
	}
}

func (g *csRig) block(ip string) (int, string) {
	g.t.Helper()
	return g.do("a", "203.0.113.200", "POST", "/api/block", `{"ip":"`+ip+`","days":7}`)
}

func TestCrowdSecConfig(t *testing.T) {
	g := newCSRig(t)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer other.Close()
	for body, want := range map[string]string{
		`{"url":"` + g.lapi.URL + `","login":"portier","password":"zle"}`:   "odrzucił nazwę lub hasło",
		`{"url":"` + g.lapi.URL + `","login":"portier"}`:                    "wpisz hasło",
		`{"url":"http://127.0.0.1:1","login":"portier","password":"dobre"}`: "nie odpowiada",
		`{"url":"` + other.URL + `","login":"portier","password":"dobre"}`:  "coś innego",
		`{"url":"ftp://x","login":"portier","password":"dobre"}`:            "podaj adres",
		`{"url":"` + g.lapi.URL + `","login":"","password":"dobre"}`:        "nazwę maszyny",
	} {
		if c, b := g.do("a", "", "POST", "/api/config/crowdsec", body); c != 400 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", body, c, b)
		}
	}
	if c, _ := g.block("203.0.113.9"); c != 400 {
		t.Fatal("zablokowano bez CrowdSec")
	}
	g.connect()
	if c, b := g.do("a", "", "GET", "/api/config", ""); c != 200 || strings.Contains(b, "dobre") || !strings.Contains(b, "Działa, blokady: 0") {
		t.Fatal(c, b)
	}
	// ten sam adres bez hasła zostawia dotychczasowe, inny go nie dostanie
	if c, b := g.do("a", "", "POST", "/api/config/crowdsec", `{"url":"`+g.lapi.URL+`","login":"portier"}`); c != 200 {
		t.Fatal(c, b)
	}
	if c, b := g.do("a", "", "POST", "/api/config/crowdsec", `{"url":"`+other.URL+`","login":"portier"}`); c != 400 || !strings.Contains(b, "wpisz hasło") {
		t.Fatal(c, b)
	}
	if again, err := NewCrowdSec(g.s.st); err != nil || again.client() == nil {
		t.Fatal("ustawienia nie przetrwały restartu", err)
	}
	// podgląd niczego nie widzi ani nie zmienia
	for _, x := range [][2]string{{"GET", "/api/blocks"}, {"GET", "/api/block?ip=203.0.113.9"}, {"POST", "/api/block"}, {"DELETE", "/api/block"}, {"POST", "/api/config/crowdsec"}, {"DELETE", "/api/config/crowdsec"}} {
		if c, _ := g.do("v", "", x[0], x[1], "{}"); c != 403 {
			t.Error(x, c)
		}
	}
}

func TestCrowdSecBlock(t *testing.T) {
	g := newCSRig(t)
	g.connect()
	if c, b := g.block("203.0.113.9"); c != 200 {
		t.Fatal(c, b)
	}
	d := g.fake.alerts[0].Decisions[0]
	if d.Value != "203.0.113.9" || d.Scope != "Ip" || d.Type != "ban" || d.Duration != "168h0m0s" || d.Origin != "cscli" {
		t.Fatalf("%+v", d)
	}
	if c, b := g.block("2001:db8:1:2:3::4"); c != 200 || g.fake.alerts[1].Decisions[0].Value != "2001:db8:1:2::/64" || g.fake.alerts[1].Decisions[0].Scope != "Range" {
		t.Fatal(c, b)
	}
	if c, _ := g.do("a", "", "POST", "/api/block", `{"ip":"203.0.113.10","days":400}`); c != 400 {
		t.Fatal("przyjęto dowolny czas")
	}
	if c, b := g.block("192.0.2.15"); c != 400 || !strings.Contains(b, "wyjątków") {
		t.Fatal(c, b)
	}
	// decyzje samego CrowdSec i wspólnej listy
	g.fake.put(csDecision{Duration: "4h", Origin: "crowdsec", Scenario: "crowdsecurity/ssh-bf", Scope: "Range", Value: "203.0.113.0/24", Type: "ban"}, 0)
	g.fake.put(csDecision{Duration: "90h", Origin: "CAPI", Scenario: "http:scan", Scope: "Ip", Value: "203.0.113.9", Type: "ban"}, 0)
	g.fake.put(csDecision{Duration: "90h", Origin: "crowdsec", Scenario: "x", Scope: "Ip", Value: "198.51.100.1", Type: "ban"}, 0)
	var info struct {
		Blocks []csBlock
		Log    []csLog
		Target string
	}
	read := func(ip string) {
		t.Helper()
		info.Blocks, info.Log = nil, nil
		c, b := g.do("a", "203.0.113.200", "GET", "/api/block?ip="+ip, "")
		if c != 200 || json.Unmarshal([]byte(b), &info) != nil {
			t.Fatal(c, b)
		}
	}
	read("203.0.113.9")
	if len(info.Blocks) != 3 || info.Blocks[0].Who != "konto-a" || len(info.Log) != 1 || info.Log[0].Who != "konto-a" || info.Log[0].Until == 0 {
		t.Fatalf("%+v", info)
	}
	send(t, g.s.st, "Failed password for root from 203.0.113.50 port 5 ssh2")
	if c, b := g.do("a", "", "GET", "/api/blocks", ""); c != 200 || strings.Contains(b, "CAPI") || !strings.Contains(b, `"203.0.113.50":`) {
		t.Fatal(c, b)
	}
	// cudzej decyzji nie da się usunąć, podając jej numer przy innym adresie
	if c, _ := g.do("a", "", "DELETE", "/api/block", `{"target":"203.0.113.9","ids":[5]}`); c != 400 {
		t.Fatal("usunięto decyzję innego adresu")
	}
	if c, b := g.do("a", "", "DELETE", "/api/block", `{"target":"203.0.113.9","ids":[1,3,4]}`); c != 200 {
		t.Fatal(c, b)
	}
	if read("203.0.113.9"); len(info.Blocks) != 0 || len(info.Log) != 4 || info.Log[0].Action != "unblock" {
		t.Fatalf("%+v", info)
	}
	// ślad zostaje w kopii ustawień, a sprzątanie go nie rusza
	if err := g.s.st.Flush(time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if l, err := g.s.cs.history(100); err != nil || len(l) != 5 {
		t.Fatal(err, l)
	}
	// odrzucona przez CrowdSec blokada nie zostawia śladu, a wygasły token odnawia się sam
	g.s.cs.client().token = "stary"
	if c, b := g.block("203.0.113.11"); c != 200 {
		t.Fatal(c, b)
	}
	g.lapi.Close()
	if c, b := g.block("203.0.113.12"); c != 400 || !strings.Contains(b, "nie odpowiada") {
		t.Fatal(c, b)
	}
	if l, _ := g.s.cs.history(100); len(l) != 6 {
		t.Fatal(l)
	}
}

func TestCrowdSecLimit(t *testing.T) {
	g := newCSRig(t)
	g.connect()
	for i := range csPerMinute + 1 {
		c, b := g.block(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}).String())
		if (c == 200) != (i < csPerMinute) {
			t.Fatal(i, c, b)
		}
	}
}

func TestCrowdSecNeverLocksOut(t *testing.T) {
	g := newCSRig(t)
	g.connect()
	for _, a := range []Address{{IP: "198.51.100.0/24", Name: "Biuro", Trusted: true}, {IP: "198.51.100.66", Rating: "attack"}, {IP: "2001:db8:5::7", Name: "Ania", Trusted: true}} {
		if err := g.s.book.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.s.st.Ingest(&Payload{Agent: "serwer-www", IPs: []string{"203.0.113.77", "2001:db8:6::1"}}); err != nil {
		t.Fatal(err)
	}
	// agent łączący się spoza domu, przez proxy
	r := httptest.NewRequest("POST", "/api/ingest", strings.NewReader(`{"agent":"serwer-dom"}`))
	r.Header.Set("Authorization", "Bearer tok")
	r.Header.Set("X-Real-IP", "203.0.113.78")
	g.h.ServeHTTP(httptest.NewRecorder(), r)
	g.do("v", "192.0.2.50, 172.18.0.9", "GET", "/api/state", "") // inna sesja
	g.do("zla-sesja", "192.0.2.51", "GET", "/api/state", "")     // obcy nie zapewni sobie ochrony
	g.do("b", "[2001:db8:7::1]:4431", "GET", "/api/state", "")   // IPv6 z portem
	line := `[` + time.Now().Format("02/Jan/2006:15:04:05 -0700") + `] - 200 200 - GET https portier.example.com "/api/state" [Client 192.0.2.60] [Length 1] [Gzip -] [Sent-to x] "M" "-"`
	if err := g.s.st.Ingest(&Payload{Agent: "npm", Batches: []Batch{{Source: "file", Name: "npm", Lines: []Line{{S: line}}}}}); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"10.0.0.1": "lokalnej", "192.168.1.1": "lokalnej", "127.0.0.1": "lokalnej", "::1": "lokalnej", "100.64.3.1": "lokalnej", "169.254.1.1": "lokalnej", "fe80::1": "lokalnej", "fd00::1": "lokalnej", "::ffff:10.0.0.1": "lokalnej", "::ffff:203.0.113.200": "teraz",
		"0.0.0.0": "pojedynczy", "0.1.2.3": "zwykły", "224.0.0.1": "zwykły", "255.255.255.255": "zwykły", "64:ff9b::c000:201": "zwykły", "ff02::1": "zwykły",
		"203.0.113.0/24": "pojedynczy", "203.0.113.9/32": "pojedynczy", "serwer.example.com": "pojedynczy", "": "pojedynczy",
		"203.0.113.200": "łączysz się teraz", "198.51.100.4": "jako znany", "2001:db8:5::ffff": "Ania", "203.0.113.77": "maszyny serwer-www", "2001:db8:6::99": "serwer-www", "203.0.113.78": "maszyna serwer-dom",
		"192.0.2.50": "konto konto-v", "2001:db8:7::2": "konto konto-b", "192.0.2.60": "logów proxy",
	} {
		if c, b := g.block(ip); c != 400 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", ip, c, b)
		}
	}
	if len(g.fake.alerts) != 0 {
		t.Fatalf("%+v", g.fake.alerts)
	}
	for _, ip := range []string{"198.51.100.66", "192.0.2.51"} {
		if c, b := g.block(ip); c != 200 {
			t.Error(ip, c, b)
		}
	}
	// po wylogowaniu adres przejętej sesji można już zablokować
	if _, err := g.s.st.db.Exec(`DELETE FROM sessions WHERE name='konto-v'`); err != nil {
		t.Fatal(err)
	}
	if c, b := g.block("192.0.2.50"); c != 200 {
		t.Fatal(c, b)
	}
	// proxy, które ukrywa gościa
	r = httptest.NewRequest("POST", "/api/block", strings.NewReader(`{"ip":"192.0.2.99","days":1}`))
	r.RemoteAddr = "172.18.0.5:1"
	r.Header.Set("X-Forwarded-Proto", "https")
	if _, err := g.s.canBlock(r, "192.0.2.99"); err == nil || !strings.Contains(err.Error(), "X-Forwarded-For") {
		t.Fatal(err)
	}
}

func TestCrowdSecBouncerInLogs(t *testing.T) {
	g := newCSRig(t)
	b := Batch{Source: "container", Name: "Kontener crowdsec"}
	add := func(l string) {
		b.Lines = []Line{{S: `time="2026-12-27T17:09:03+01:00" level=info msg="172.18.0.1 - [Sun, 27 Dec 2026 17:09:03 CET] \"GET ` + l}}
		if err := g.s.st.Ingest(&Payload{Agent: "srv", Batches: []Batch{b}}); err != nil {
			t.Fatal(err)
		}
	}
	add(`/v1/decisions/stream?startup=true HTTP/1.1 403 43ms \"zly-bouncer/v1\" \""`)
	if x := g.s.cs.bouncer(); x["name"] != "" || x["logs"] != true {
		t.Fatal(x)
	}
	add(`/v1/decisions?ip=203.0.113.9 HTTP/1.1 200 43ms \"Crowdsec-Bouncer-Traefik-Plugin/1.X.X\" \""`)
	if x := g.s.cs.bouncer(); x["name"] != "Crowdsec-Bouncer-Traefik-Plugin" {
		t.Fatal(x)
	}
}

func TestCrowdSecHostileReply(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.Write([]byte(`{"token":"x"}`))
			return
		}
		w.Write([]byte(`[{"decisions":[{"value":"nie adres","scope":"Ip","duration":"1h"},{"value":"203.0.113.9","scope":"Ip","duration":"abc"},{"value":"203.0.113.9","scope":"Country","duration":"1h"},{"value":"203.0.113.9","scope":"ip","duration":"-1h"}]},{}]`))
	}))
	defer h.Close()
	c := newCSClient(csConfig{URL: h.URL, Login: "portier", Password: "x"})
	l, err := c.alerts(context.Background(), map[string][]string{})
	if err != nil || len(blocksOf(l, time.Now())) != 0 {
		t.Fatal(err, l)
	}
}
