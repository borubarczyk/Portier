package server

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

const dropSample = `{"cidr":"198.51.100.0/24","sblid":"SBL000001","rir":"apnic"}
{"cidr":"2001:db8:5::/48","sblid":"SBL000002","rir":"ripencc"}
{"type":"metadata","timestamp":1798360000,"size":2,"records":2,"copyright":"(c) 2026 The Spamhaus Project SLU","terms":"https://www.spamhaus.org/drop/terms/"}
`

func TestThreatParse(t *testing.T) {
	s, err := parseThreats([][]byte{[]byte(dropSample), []byte("# opis\n203.0.113.7\t5\n192.0.2.0/25 ; SBL1\n10.0.0.0/8\n203.0.113.9/0\n")})
	if err != nil || len(s.m) != 4 || !strings.Contains(s.credit, "Spamhaus") {
		t.Fatalf("%v %+v", err, s)
	}
	for ip, want := range map[string]bool{"198.51.100.200": true, "203.0.113.7": true, "203.0.113.8": false, "192.0.2.127": true, "192.0.2.128": false, "2001:db8:5::1": true, "2001:db8:6::1": false, "10.1.1.1": false} {
		if s.has(netip.MustParseAddr(ip)) != want {
			t.Error(ip, !want)
		}
	}
	for _, p := range []string{"0.0.0.0/0", "192.0.0.0/7", "192.168.0.0/16", "192.168.1.5/32", "172.0.0.0/8", "224.0.0.1/32", "2000::/3", "fd00::/16", "::1/128", "127.0.0.1/32"} {
		if plausible(netip.MustParsePrefix(p)) {
			t.Error("przeszło", p)
		}
	}
	wide := ""
	for i := 20; i < 60; i++ {
		wide += fmt.Sprintf("%d.0.0.0/8\n", i)
	}
	for _, x := range []string{"", "<html>\n<body>\nprzerwa\n", wide, strings.Repeat("x", 100000)} {
		if _, err := parseThreats([][]byte{[]byte(x)}); err == nil {
			t.Errorf("przyjęto %.20q", x)
		}
	}
}

func testThreats(t *testing.T, s *Store, txt map[string]string) {
	s.lists = OpenThreats(t.TempDir(), s)
	for id, x := range txt {
		set, err := parseThreats([][]byte{[]byte(x)})
		if err != nil {
			t.Fatal(err)
		}
		s.lists.state[id].set = set
	}
}

func TestThreatFetch(t *testing.T) {
	body, code, hits, agent := "203.0.113.7\n203.0.113.8\n", 200, 0, ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		agent = r.UserAgent() + r.URL.RawQuery
		if r.Header.Get("If-None-Match") == `"`+fmt.Sprint(len(body))+`"` {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", `"`+fmt.Sprint(len(body))+`"`)
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	s := testStore(t)
	dir := t.TempDir()
	open := func() *Threats {
		x := OpenThreats(dir, s)
		x.client.Transport = srv.Client().Transport
		x.lists = []threatList{{id: "ipsum", name: "IPsum", urls: []string{srv.URL + "/a"}}}
		return x
	}
	x := open()
	x.refresh(context.Background(), false)
	if v := x.view(nil)[0]; v.Entries != 2 || v.Err != "" || v.Fetched == 0 || agent != "portier" {
		t.Fatalf("%+v %q", v, agent)
	}
	x.refresh(context.Background(), true) // pobrana przed chwilą, więc nie pytamy znowu
	if hits != 1 {
		t.Fatal(hits)
	}
	due := func() { x.state["ipsum"].Next = 0 }
	due()
	x.refresh(context.Background(), false)
	if v := x.view(nil)[0]; hits != 2 || v.Entries != 2 || v.Err != "" {
		t.Fatalf("304: %d %+v", hits, v)
	}
	// awaria, śmieci i zatruta lista zostawiają poprzednią wersję
	for _, c := range []struct {
		code int
		body string
	}{{500, "x"}, {200, "<html>przerwa</html>"}, {200, strings.Repeat("20.0.0.0/8\n", 3) + "0.0.0.0/0\n10.0.0.0/8\n" + func() (o string) {
		for i := 30; i < 60; i++ {
			o += fmt.Sprintf("%d.0.0.0/8\n", i)
		}
		return
	}()}, {200, strings.Repeat("203.0.113.7\n", 1+threatMax/12)}} {
		code, body = c.code, c.body
		due()
		x.refresh(context.Background(), false)
		if v := x.view(nil)[0]; v.Entries != 2 || v.Err == "" || len(x.hits("203.0.113.7")) != 1 {
			t.Fatalf("%.30q: %+v", c.body, v)
		}
	}
	// po restarcie lista jest od razu, a wyłączenie działa i zostaje
	x = open()
	if len(x.hits("203.0.113.8")) != 1 {
		t.Fatal("lista nie wróciła z dysku")
	}
	if err := x.Switch("ipsum", false); err != nil {
		t.Fatal(err)
	}
	if x = open(); len(x.hits("203.0.113.8")) != 0 || x.Switch("inna", true) == nil {
		t.Fatal("wyłączona lista dalej działa")
	}
	// uszkodzony plik: pobierz od nowa, bez warunkowego zapytania
	if err := os.WriteFile(x.file("ipsum", 0), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if x = open(); x.state["ipsum"].Tags != nil || x.state["ipsum"].Next != 0 {
		t.Fatalf("%+v", x.state["ipsum"])
	}
	if _, err := x.get(context.Background(), "http://example.com/a", &threatETag{}); err == nil {
		t.Fatal("pobrano bez HTTPS")
	}
	r := httptest.NewRequest("GET", "http://example.com/a", nil)
	if x.client.CheckRedirect(r, nil) == nil {
		t.Fatal("przekierowanie na HTTP")
	}
}

func TestThreatScore(t *testing.T) {
	s := testStore(t)
	testThreats(t, s, map[string]string{"ipsum": "203.0.113.9\n203.0.113.20\n203.0.113.21", "spamhaus": "203.0.113.0/27", "tor": "198.51.100.7"})
	send(t, s, "Accepted password for bob from 203.0.113.9 port 5 ssh2", "Accepted password for bob from 198.51.100.7 port 5 ssh2")
	sum := func(ip string) (n float64) {
		for _, p := range s.why(ip) {
			n += p.Points
		}
		return
	}
	v := s.IP("203.0.113.9") // na obu listach naraz, a i tak tylko podejrzany
	if v.Verdict != "watch" || math.Abs(sum(v.IP)-float64(v.Score)) > .5 || len(v.Lists) != 2 {
		t.Fatalf("%+v %v", v, s.why(v.IP))
	}
	if v = s.IP("198.51.100.7"); v.Verdict != "normal" || v.Score != 0 || len(v.Lists) != 1 {
		t.Fatalf("Tor: %+v", v)
	}
	if v = s.IP("203.0.113.21"); v.Verdict != "watch" || sum(v.IP) != float64(v.Score) { // jeszcze nic nie zrobił
		t.Fatalf("%+v", v)
	}
	for ip, a := range map[string]Address{"203.0.113.20": {Name: "Dom", Trusted: true}, "203.0.113.21": {Rating: "normal"}} {
		a.IP = ip
		if err := s.book.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if s.IP("203.0.113.20").Verdict != "known" || s.IP("203.0.113.21").Verdict != "normal" {
		t.Fatal("lista zmieniła ocenę człowieka")
	}
	al, _ := s.Alerts()
	if len(al) != 2 || !strings.Contains(al[0].Text+al[1].Text, "na liście: IPsum, Spamhaus DROP") {
		t.Fatalf("%+v", al)
	}
	for q, want := range map[string]int{"f=list:tor": 1, "f=list:ipsum": 1, "f=-list:tor": 1} {
		f, err := s.newFilter(httptest.NewRequest("GET", "/?h=24&"+q, nil))
		if err != nil {
			t.Fatal(err)
		}
		if l, err := f.list(); err != nil || len(l) != want {
			t.Fatalf("%s: %v %v", q, l, err)
		}
	}
	f, _ := s.newFilter(httptest.NewRequest("GET", "/?h=24", nil))
	if l, err := f.facets("list", ""); err != nil || len(l) != 3 {
		t.Fatalf("%v %v", l, err)
	}
}

func TestThreatOutbound(t *testing.T) {
	out := func(proc, ip string) Conn { return Conn{Dir: "out", Proc: proc, IP: ip, Port: 443, Open: 1} }
	for _, c := range []struct {
		name  string
		conns []Conn
		want  int
	}{
		{"zwykły program", []Conn{out("sh", "203.0.113.9")}, 1},
		{"nieznany program", []Conn{out("", "203.0.113.9")}, 1},
		{"torrent", []Conn{out("qbittorrent", "203.0.113.9"), {Dir: "in", Proc: "transmission-da", IP: "203.0.113.10", Port: 51413, Open: 1}}, 0},
		{"torrent i nieznany program", []Conn{out("qbittorrent", "192.0.2.5"), out("", "203.0.113.9"), out("PID 77", "203.0.113.10")}, 0},
		{"Tor", []Conn{out("sh", "198.51.100.7")}, 0},
	} {
		s := testStore(t)
		testThreats(t, s, map[string]string{"ipsum": "203.0.113.9\n203.0.113.10", "tor": "198.51.100.7"})
		if err := s.Ingest(&Payload{Agent: "srv", HasConn: true, Conns: c.conns}); err != nil {
			t.Fatal(err)
		}
		if a, _ := s.Alerts(); len(a) != c.want || (len(a) > 0 && (a[0].Sev != 2 || strings.Contains(a[0].Text, "napastnik"))) {
			t.Errorf("%s: %+v", c.name, a)
		}
	}
}

// Prawdziwa lista z GitHuba: PORTIER_TEST_NET=1 go test -run ThreatLive
func TestThreatLive(t *testing.T) {
	if os.Getenv("PORTIER_TEST_NET") == "" {
		t.Skip("wymaga internetu")
	}
	s := testStore(t)
	x := OpenThreats(t.TempDir(), s)
	x.refresh(context.Background(), false)
	for _, v := range x.view(nil) {
		t.Logf("%s: %d wpisów, %q, błąd %q", v.Name, v.Entries, v.Credit, v.Err)
	}
	if x.view(nil)[0].Entries < 1000 {
		t.Fatal("IPsum nie działa")
	}
	x.state["ipsum"].Next = 0
	t0 := time.Now()
	x.refresh(context.Background(), false)
	t.Log("drugi raz (ETag):", x.view([]string{"ipsum"})[0].Err, time.Since(t0))
}
