package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsServer to mały prawdziwy serwer DNS, który zna podane nazwy.
func dnsServer(t *testing.T, names map[string]string) (string, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var n atomic.Int64
	go func() {
		b := make([]byte, 1500)
		for {
			l, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			n.Add(1)
			var m dnsmessage.Message
			if m.Unpack(b[:l]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			m.Response, m.Additionals = true, nil
			if name := names[strings.TrimSuffix(q.Name.String(), ".in-addr.arpa.")]; name != "" {
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}, Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(name)}}}
			} else {
				m.RCode = dnsmessage.RCodeNameError
			}
			if out, err := m.Pack(); err == nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().String(), &n
}

func TestNamesFromDNS(t *testing.T) {
	s := testStore(t)
	d := NewRDNS(s)
	ad, _ := dnsServer(t, map[string]string{"57.1.168.192": "KSIEGOWOSC-PC.firma.example.com."})
	ag, agAsked := dnsServer(t, map[string]string{"57.1.168.192": "inna.example.com.", "58.1.168.192": "drukarka.example.com."})
	ctx := t.Context()
	for _, bad := range []string{"8.8.8.8", "serwer.example.com", ""} {
		if _, err := d.Add(ctx, bad); err == nil {
			t.Errorf("%q: przyjęty", bad)
		}
	}
	dead, _ := net.ListenPacket("udp", "127.0.0.1:0")
	gone := dead.LocalAddr().String()
	dead.Close()
	if _, err := d.Add(ctx, gone); err == nil || !strings.Contains(err.Error(), "nie odpowiada") {
		t.Fatal(err)
	}
	s.book.SuggestAuto("192.168.1.57", "z-adguarda")
	s.book.SetAuto("192.168.1.59", "Serwer")
	now := time.Now()
	s.mu.Lock()
	for _, ip := range []string{"192.168.1.57", "192.168.1.58", "192.168.1.59", "203.0.113.9"} {
		s.info(ip, now.UnixMilli())
	}
	s.mu.Unlock()
	if w, err := d.Add(ctx, ag); err != nil || w != "" {
		t.Fatal(w, err)
	}
	if w, err := d.Add(ctx, ad); err != nil || w != "" {
		t.Fatal(w, err)
	}
	if _, err := d.Add(ctx, ad); err == nil {
		t.Fatal("ten sam serwer drugi raz")
	}
	if err := d.Change(ad, true); err != nil || d.servers[0].Addr != ad {
		t.Fatal(err, d.servers)
	}
	d.round(ctx, now)
	for ip, want := range map[string]string{"192.168.1.57": "ksiegowosc-pc", "192.168.1.58": "drukarka", "192.168.1.59": "Serwer"} {
		if n, _, _ := s.book.Find(ip); n != want {
			t.Errorf("%s: %q, ma być %q", ip, n, want)
		}
	}
	if x := d.name("192.168.1.57"); x["name"] != "ksiegowosc-pc.firma.example.com" || x["server"] != ad {
		t.Fatal(x)
	}
	if _, ok := d.names["203.0.113.9"]; ok {
		t.Fatal("o obcy adres nie wolno pytać samemu")
	}
	before := agAsked.Load()
	if d.round(ctx, now.Add(time.Minute)); agAsked.Load() != before {
		t.Fatal("pyta ponownie przed czasem")
	}
	if l, err := d.Ask(ctx, "192.168.1.58"); err != nil || len(l) != 2 || l[0].Err != errNoName.Error() || l[1].Name != "drukarka.example.com" {
		t.Fatalf("%v %+v", err, l)
	}
	if d2 := NewRDNS(s); len(d2.servers) != 2 || d2.servers[0].Addr != ad {
		t.Fatalf("po restarcie: %+v", d2.servers)
	}
	if err := d.Change(ad, false); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := s.book.Find("192.168.1.57"); n == "ksiegowosc-pc" {
		t.Fatal("nazwa z usuniętego serwera została")
	}
}

func TestPihole(t *testing.T) {
	s := testStore(t)
	t0 := time.Now().Add(-time.Minute)
	var logins, open atomic.Int64
	drop := atomic.Bool{}
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/auth":
			w.WriteHeader(401)
			io.WriteString(w, `{"session":{"valid":false,"totp":false,"sid":null}}`)
		case "POST /api/auth":
			var in struct{ Password string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Password != "dobre" {
				w.WriteHeader(401)
				io.WriteString(w, `{"session":{"valid":false,"totp":false,"sid":null,"message":"password incorrect"}}`)
				return
			}
			open.Add(1)
			fmt.Fprintf(w, `{"session":{"valid":true,"sid":"s%d"}}`, logins.Add(1))
		case "DELETE /api/auth":
			open.Add(-1)
			w.WriteHeader(204)
		case "GET /api/queries":
			if r.Header.Get("X-FTL-SID") == "" || drop.CompareAndSwap(true, false) {
				w.WriteHeader(401)
				return
			}
			at := func(d time.Duration) float64 { return float64(t0.Add(d).UnixMicro()) / 1e6 }
			fmt.Fprintf(w, `{"cursor":3,"queries":[{"time":%f,"domain":"reklamy.example.com","status":"GRAVITY","client":{"ip":"192.168.1.5","name":"tv.lan"}},{"time":%f,"domain":"a.example.com","status":"FORWARDED","client":{"ip":"192.168.1.5","name":null}},{"time":%f,"domain":"x.example.com","status":"CACHE","client":{"ip":"127.0.0.1"}}]}`, at(2*time.Second), at(time.Second), at(0))
		case "GET /api/config":
			io.WriteString(w, `{"config":{"misc":{"privacylevel":1},"dns":{"queryLogging":true}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer h.Close()
	ctx := t.Context()
	m := NewAdGuards(ctx, s)
	if _, err := m.Save(ctx, agConfig{URL: h.URL + "/admin/login", Password: "zle"}); err == nil || !strings.Contains(err.Error(), "złe hasło") || adGuardPause(err) < 15*time.Minute {
		t.Fatal(err)
	}
	w, err := m.Save(ctx, agConfig{URL: h.URL + "/admin/", Password: "dobre", Name: "dom"})
	if err != nil || !strings.Contains(w, "Privacy") {
		t.Fatal(w, err)
	}
	sum := func() (n, blocked int) {
		_ = s.db.QueryRow(`SELECT COALESCE(SUM(n),0),COALESCE(SUM(blocked),0) FROM dns`).Scan(&n, &blocked)
		return
	}
	for range 50 {
		if n, _ := sum(); n > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n, b := sum(); n != 2 || b != 1 {
		t.Fatal(n, b)
	}
	if n, _, _ := s.book.Find("192.168.1.5"); n != "tv.lan" {
		t.Fatal(n)
	}
	if l := m.List(); len(l) != 1 || l[0].Kind != kindPihole || !l[0].OK || l[0].Password != "" {
		t.Fatalf("%+v", l)
	}
	ag := m.run[h.URL].ag
	m.mu.Lock()
	m.halt(h.URL)
	m.mu.Unlock()
	if open.Load() != 0 {
		t.Fatal("zostawione sesje:", open.Load())
	}
	ag.last = t0 // wygasła sesja: loguje się ponownie, a tych samych zapytań nie zwraca dwa razy
	if l, err := ag.fetch(ctx); err != nil || len(l) != 2 {
		t.Fatal(err, l)
	}
	drop.Store(true)
	if l, err := ag.fetch(ctx); err != nil || len(l) != 0 {
		t.Fatal(err, l)
	}
}

// Na życzenie: prawdziwy Pi-hole pod adresem z PORTIER_PIHOLE, hasło dobre-haslo.
func TestRealPihole(t *testing.T) {
	u := os.Getenv("PORTIER_PIHOLE")
	if u == "" {
		t.Skip("brak PORTIER_PIHOLE")
	}
	s := testStore(t)
	m := NewAdGuards(t.Context(), s)
	w, err := m.Save(t.Context(), agConfig{URL: u, Password: "dobre-haslo"})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	rows, err := s.db.Query(`SELECT client,domain,n,blocked FROM dns ORDER BY domain`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var c, d string
		var n, b int
		_ = rows.Scan(&c, &d, &n, &b)
		t.Log(c, d, n, b)
	}
	t.Logf("%q %+v", w, m.List())
}
