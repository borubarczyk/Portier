package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const cefHead = `Dec 30 07:59:47 Brama CEF:0|Ubiquiti|UniFi Network|11.2.51|`

func TestUnifiCEF(t *testing.T) {
	for _, c := range []struct{ name, line, want string }{
		// układ prawdziwego wpisu z UniFi 11.2.51
		{"wejście", `544|Network Accessed|4|UNIFIcategory=Audit UNIFIhost=Dom 😊 UNIFIaccessMethod=web UNIFIadmin=Jan Test src=203.0.113.9 UNIFIutcTime=2026-12-30T06:59:47.433Z msg=Jan Test accessed UniFi Network using the web. Source IP: 203.0.113.9`,
			"login unifi 203.0.113.9 Jan Test ok  UniFi Network 0"},
		{"zapora", `203|Blocked by Firewall|4|UNIFIcategory=Security UNIFIsubCategory=Firewall UNIFIhost=Dom proto=TCP src=203.0.113.9 spt=58878 dst=192.168.1.31 dpt=3389 act=blocked UNIFIpolicyName=Block All msg=203.0.113.9 was blocked`,
			"net zapora 203.0.113.9  fail fw_block 192.168.1.31 3389"},
		{"zatrzymane zagrożenie", `201|Threat Detected and Blocked|7|UNIFIcategory=Security UNIFIsubCategory=Intrusion Prevention proto=UDP src=203.0.113.9 spt=5 dst=192.168.1.31 dpt=53 act=blocked msg=Skan`,
			"net unifi 203.0.113.9  fail threat 192.168.1.31 53"},
		{"tylko wykryte", `200|Threat Detected|7|UNIFIsubCategory=Intrusion Detection proto=TCP src=192.168.1.40 dst=203.0.113.9 dpt=443 act=allowed msg=Trojan`,
			"net unifi 192.168.1.40   threat 203.0.113.9 443"},
		{"vpn", `300|VPN Client Connected|2|UNIFIcategory=Monitoring UNIFIsubCategory=VPN UNIFIvpnType=WireGuard src=203.0.113.9 msg=telefon_ani connected to Dom VPN`,
			"login vpn 203.0.113.9 telefon_ani ok  UniFi Network 0"},
		{"koniec vpn", `301|VPN Client Disconnected|2|UNIFIsubCategory=VPN UNIFIclientAlias=telefon_ani src=203.0.113.9 msg=koniec`,
			"logout vpn 203.0.113.9 telefon_ani   UniFi Network 0"},
		{"nie zagrożenie", `400|WiFi Clips Connected|1|UNIFIhost=Dom src=192.168.1.40 msg=x`,
			"net unifi 192.168.1.40    UniFi Network 0"},
	} {
		e, f := parse1(NewParser(), "syslog", cefHead+c.line)
		if e == nil || f != "CEF: UniFi Network" {
			t.Fatal(c.name, f)
		}
		if got := fmt.Sprintf("%s %s %s %s %s %s %s %d", e.Kind, e.Service, e.IP, e.User, e.Outcome, e.Tag, e.Target, e.Status); got != c.want {
			t.Errorf("%s:\n%q\n%q", c.name, got, c.want)
		}
	}
}

func syslogIn(t *testing.T, st *Store, lines ...string) {
	t.Helper()
	b := Batch{Source: "syslog", Name: "Syslog z 192.168.1.1"}
	for _, l := range lines {
		b.Lines = append(b.Lines, Line{S: l, T: time.Now().UnixMilli()})
	}
	if err := st.Ingest(&Payload{Agent: "192.168.1.1", OS: "syslog", Batches: []Batch{b}}); err != nil {
		t.Fatal(err)
	}
}

func titles(t *testing.T, st *Store) string {
	t.Helper()
	l, err := st.Alerts()
	if err != nil {
		t.Fatal(err)
	}
	s := ""
	for _, a := range l {
		s += a.Title + ";"
	}
	return s
}

func TestThreatAlarms(t *testing.T) {
	st := testStore(t)
	blocked := func(src string) string {
		return cefHead + `201|Threat Detected and Blocked|7|proto=TCP src=` + src + ` dst=192.168.1.31 dpt=80 act=blocked msg=Skan`
	}
	var many []string
	for i := range 60 {
		many = append(many, blocked(fmt.Sprintf("203.0.113.%d", i+1)))
	}
	syslogIn(t, st, many...)
	if x := titles(t, st); x != "" {
		t.Fatal("zatrzymane zagrożenia tylko liczymy:", x)
	}
	d, err := (&Server{st: st, book: st.book}).stateSince(0)
	if err != nil || !strings.Contains(d["sub"].(string), "Zapora zatrzymała 60 prób z 60 adresów.") {
		t.Fatal(err, d["sub"])
	}
	syslogIn(t, st, blocked("192.168.1.40"))
	if x := titles(t, st); !strings.Contains(x, "Zapora zatrzymała zagrożenie z Twojej sieci;") {
		t.Fatal(x)
	}
	syslogIn(t, st, cefHead+`200|Threat Detected|7|src=198.51.100.7 dst=192.168.1.31 dpt=80 act=allowed msg=Skan`)
	if x := titles(t, st); !strings.Contains(x, "UniFi wykryło zagrożenie;") {
		t.Fatal(x)
	}
	syslogIn(t, st, `Dec 30 08:17:00 srv sshd[12]: Accepted publickey for adam from 198.51.100.9 port 5022 ssh2`, blocked("198.51.100.9"))
	if x := titles(t, st); !strings.Contains(x, "Atakuje adres, który wcześniej się zalogował;") {
		t.Fatal(x)
	}
}

func TestOwnRequests(t *testing.T) {
	st := testStore(t)
	line := func(host, method, path string, code int) string {
		return fmt.Sprintf(`[30/Dec/2026:08:17:00 +0100] - %d %d - %s https %s "%s" [Client 192.168.1.20] [Length 12] [Gzip -] [Sent-to 192.168.1.5] "Go-http-client" "-"`, code, code, method, host, path)
	}
	send := func() {
		t.Helper()
		b := Batch{Source: "file", Name: "Logi npm"}
		for _, s := range []string{
			line("panel.example.com", "POST", "/api/ingest", 204), line("panel.example.com", "GET", "/healthz", 200), line("panel.example.com", "GET", "/api/status", 200),
			line("panel.example.com", "POST", "/api/ingest", 401), line("panel.example.com", "GET", "/api/state", 200), line("inna.example.com", "GET", "/api/status", 200),
		} {
			b.Lines = append(b.Lines, Line{S: s})
		}
		if err := st.Ingest(&Payload{Agent: "www", OS: "linux", Batches: []Batch{b}}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(want int) {
		t.Helper()
		n := 0
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&n); err != nil || n != want {
			t.Fatal(err, n, want)
		}
	}
	send()
	count(6) // nazwy panelu jeszcze nie znamy
	st.noteSelf("panel.example.com:443", "192.168.1.5:8099", "")
	if len(st.self) != 1 {
		t.Fatal(st.self)
	}
	for range 2 {
		if err := st.cleanSelf(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	count(3) // zostaje odmowa, zwykły ruch do panelu i cudza strona
	send()
	count(6)
	l, err := st.Events("1=1", 10)
	if err != nil {
		t.Fatal(err)
	}
	self := 0
	for _, e := range l {
		if e.Self {
			if self++; e.Path != "/api/state" {
				t.Fatal(e.Path)
			}
		}
	}
	if self != 2 {
		t.Fatal(self)
	}
	st.self = nil
	if st.loadSelf(); !st.self["panel.example.com"] {
		t.Fatal("po restarcie nazwa ma zostać")
	}
}

func TestUnifiLogsStep(t *testing.T) {
	st := testStore(t)
	srv := &Server{st: st, book: st.book, unifi: &Unifi{st: st, from: "panel", ok: true}}
	step := func(x *Server) (bool, string) {
		for _, p := range startSteps {
			if p.ID == "unifilog" && p.show(x) {
				return p.check(x)
			}
		}
		return false, "ukryty"
	}
	if ok, why := step(&Server{st: st, book: st.book}); ok || why != "ukryty" {
		t.Fatal("bez UniFi ten krok nie ma sensu", why)
	}
	if ok, why := step(srv); ok || !strings.Contains(why, "nie przysyła logów") {
		t.Fatal(ok, why)
	}
	syslogIn(t, st, `<4>Dec 27 08:17:00 UDM kernel: zwykły wpis`)
	if ok, _ := step(srv); ok {
		t.Fatal("zwykły syslog to jeszcze nie logi SIEM")
	}
	syslogIn(t, st, cefHead+`400|WiFi Client Connected|1|src=192.168.1.40 msg=x`)
	if ok, why := step(srv); !ok || srv.blind(time.Now()) != "" {
		t.Fatal(ok, why)
	}
	if x := srv.blind(time.Now().Add(4 * 24 * time.Hour)); !strings.Contains(x, "od ") {
		t.Fatal(x)
	}
}

func TestOwnWAN(t *testing.T) {
	st := testStore(t)
	srv := &Server{st: st, book: st.book}
	login := func(ip string) string {
		return cefHead + `544|Network Accessed|4|UNIFIadmin=Jan src=` + ip + ` msg=Jan accessed UniFi Network`
	}
	now := time.Now()
	syslogIn(t, st, login("198.51.99.7"))
	if x := titles(t, st); x != "Logowanie z nowego miejsca;" {
		t.Fatal(x)
	}
	if err := st.setWAN([]string{"198.51.99.7", "192.168.1.1", ""}, now); err != nil {
		t.Fatal(err)
	}
	if x := titles(t, st); x != "" {
		t.Fatal("alarm o własnym adresie ma zniknąć", x)
	}
	if _, err := srv.canBlock(httptest.NewRequest("POST", "/", nil), "198.51.99.7"); err == nil {
		t.Fatal("własnego adresu nie wolno zablokować")
	}
	st.book.setOwn(nil)
	if st.loadSelf(); !st.book.Own("198.51.99.7") {
		t.Fatal("po restarcie adres ma zostać")
	}
	// dostawca zmienił adres: nowy jest nasz, stary już nie
	if err := st.setWAN([]string{"198.51.99.8"}, now); err != nil {
		t.Fatal(err)
	}
	syslogIn(t, st, login("198.51.99.8"))
	if x := titles(t, st); x != "Logowanie z nowego miejsca;" || st.book.Own("198.51.99.7") {
		t.Fatal(x)
	}
	if l, _ := st.Alerts(); l[0].IP != "198.51.99.7" {
		t.Fatal(l)
	}
	// stary wpis bez potwierdzenia wygasa
	st.book.setOwn(map[string]int64{"198.51.99.8": now.Add(-25 * time.Hour).UnixMilli()})
	if st.book.Own("198.51.99.8") {
		t.Fatal("adres bez potwierdzenia ma wygasnąć")
	}
}
