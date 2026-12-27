package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func lst(port int, proc string, addrs ...string) Listen {
	return Listen{Proto: "tcp", Port: port, Proc: proc, Addrs: addrs}
}

func onePort(t *testing.T, s *Store, port int) *PortRow {
	t.Helper()
	l, _, err := s.Ports(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range l {
		if x.Port == port {
			return x
		}
	}
	t.Fatalf("brak portu %d", port)
	return nil
}

func TestPortsRiskAndReach(t *testing.T) {
	s := testStore(t)
	db := Listen{Proto: "tcp", Port: 15432, Proc: "postgres", Container: "db", Inner: 5432, Addrs: []string{"0.0.0.0"}}
	p := &Payload{Agent: "srv", OS: "linux", IPs: []string{"192.168.1.5", "2001:db8:1:1::5"}, HasPorts: true, HasConn: true,
		Ports: []Listen{db, lst(22, "sshd", "0.0.0.0", "::"), lst(6379, "redis-server", "127.0.0.1", "::1"), lst(5900, "qbittorrent", "0.0.0.0"), lst(445, "smbd", "0.0.0.0"), lst(9999, "cos", "192.168.1.5"),
			lst(8443, "nginx", "0.0.0.0"), lst(8099, "portier", "0.0.0.0"), lst(7946, "dockerd", "::"),
			{Proto: "tcp", Port: 8081, Proc: "nginx", Container: "www", Inner: 80, Addrs: []string{"0.0.0.0"}}, {Proto: "tcp", Port: 8082, Proc: "nginx", Container: "www", Inner: 80, Addrs: []string{"0.0.0.0"}},
			lst(0, "zły", "0.0.0.0"), lst(70000, "zły", "0.0.0.0"), lst(77, "zły", "<script>")},
		Conns: []Conn{{Dir: "in", Proc: "sshd", IP: "203.0.113.9", Port: 22, Open: 1}, {Dir: "in", Proc: "postgres", Container: "db", IP: "192.168.1.9", Port: 5432, Open: 1},
			{Dir: "in", Proc: "nginx", IP: "2001:db8:1:1::77", Port: 8443, Open: 1}, {Dir: "in", Proc: "nginx", Container: "www", IP: "203.0.113.9", Port: 80, Open: 1},
			{Dir: "out", Proc: "x", IP: "203.0.113.9", Port: 9999, Open: 1}}}
	if err := s.Ingest(p); err != nil {
		t.Fatal(err)
	}
	s.portsOrLog(p, time.Now())
	for port, want := range map[int]string{15432: "high lan Baza danych", 22: "mid net SSH", 6379: "low local Baza danych", 5900: "low lan Torrent", 445: "mid lan Udziały plików (SMB)",
		9999: "low lan Nierozpoznana usługa", 8443: "low lan Strony WWW", 8099: "low lan Portier", 7946: "low lan Nierozpoznana usługa", 8081: "low lan Strony WWW"} {
		x := onePort(t, s, port)
		if got := x.Risk + " " + x.Reach + " " + x.Label; got != want || x.Why == "" || x.Todo == "" {
			t.Errorf("%d: jest %q, ma być %q (%s %s)", port, got, want, x.Why, x.Todo)
		}
	}
	if l, _, _ := s.Ports(time.Now()); len(l) != 11 || l[0].Port != 15432 {
		t.Fatalf("złe wpisy odpadają, a najgroźniejszy jest na górze: %d %+v", len(l), l[0])
	}
	if x := onePort(t, s, 22); x.SeenIP != "203.0.113.9" || x.SeenIPs != 1 {
		t.Fatalf("%+v", x)
	}
	if x := onePort(t, s, 8081); len(x.Notes) != 1 || !strings.Contains(x.Notes[0], "8082") {
		t.Fatalf("nie wiadomo, przez który port ktoś wszedł: %+v", x.Notes)
	}
	if x := onePort(t, s, 15432); !strings.Contains(x.Todo, "127.0.0.1:15432:5432") {
		t.Fatal(x.Todo)
	}
	// publiczny adres na karcie podnosi ryzyko, ale nie udaje dowodu
	p.IPs = []string{"198.51.100.7"}
	if err := s.Ingest(p); err != nil {
		t.Fatal(err)
	}
	if x := onePort(t, s, 445); x.Risk != "high" || x.Reach != "lan" || !x.Public {
		t.Fatalf("%+v", x)
	}
	if x := onePort(t, s, 9999); x.Public {
		t.Fatal("port słucha tylko na adresie lokalnym")
	}
}

func TestPortsAlertOnce(t *testing.T) {
	s := testStore(t)
	t0 := time.Now().Add(-72 * time.Hour)
	see := func(d time.Duration, l ...Listen) {
		t.Helper()
		if err := s.seePorts(&Payload{Agent: "srv", HasPorts: true, Ports: l}, t0.Add(d)); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		a, err := s.Alerts()
		if err != nil {
			t.Fatal(err)
		}
		return len(a)
	}
	ssh, vnc, db, tel := lst(22, "sshd", "0.0.0.0"), lst(5900, "x11vnc", "0.0.0.0"), lst(3306, "mysqld", "0.0.0.0"), lst(23, "telnetd", "0.0.0.0")
	see(0, ssh, vnc)
	see(20*time.Hour, ssh)      // VNC zniknął
	see(30*time.Hour, ssh, vnc) // i wrócił po nauce, ale już go znamy
	if n := count(); n != 0 {
		t.Fatal("nauka bez alarmów", n)
	}
	if x := onePort(t, s, 5900); x.First != t0.UnixMilli() || x.Since != t0.Add(30*time.Hour).UnixMilli() || x.Gone != 0 {
		t.Fatalf("%+v", x)
	}
	see(31*time.Hour, ssh, vnc, lst(3306, "mysqld", "127.0.0.1"))
	if n := count(); n != 0 {
		t.Fatal("port lokalny nie alarmuje", n)
	}
	see(32*time.Hour, ssh, vnc, db) // wyszedł poza maszynę
	see(33*time.Hour, ssh, vnc)
	see(34*time.Hour, ssh, vnc, db)
	if n := count(); n != 1 {
		t.Fatal("jeden alarm na port", n)
	}
	// o tym samym mówi już alarm o usłudze otwartej na internet
	s.raise(&Alert{Ts: 1, Key: ownAlert + "exposed|srv|telnet|23", Sev: 2, Title: "x"})
	see(35*time.Hour, ssh, vnc, db, tel)
	if n := count(); n != 2 {
		t.Fatal("bez duplikatu", n)
	}
	id := portID{"srv", "tcp", 3306}
	if err := s.expectPort(id, true, "admin", time.Now()); err != nil {
		t.Fatal(err)
	}
	if x := onePort(t, s, 3306); count() != 1 || x.OkBy != "admin" {
		t.Fatalf("oznaczenie zamyka alarm: %+v", x)
	}
	if err := s.expectPort(id, false, "admin", time.Now()); err != nil || onePort(t, s, 3306).OkBy != "" {
		t.Fatal("cofnięcie", err)
	}
	if err := s.expectPort(portID{"srv", "tcp", 1}, true, "admin", time.Now()); err == nil {
		t.Fatal("nieznany port")
	}
	var many []Listen
	for i := range 8 {
		many = append(many, lst(7000+i, "mongod", "0.0.0.0"))
	}
	see(36*time.Hour, append(many, ssh, vnc, db, tel)...)
	if n := count(); n != 2 {
		t.Fatal("osiem naraz to jeden zbiorczy alarm", n)
	}
	// oznaczony port przetrwa porządki, zwykły zniknięty nie
	if err := s.expectPort(id, true, "admin", time.Now()); err != nil {
		t.Fatal(err)
	}
	see(37 * time.Hour)
	if err := s.Flush(24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.scanPorts("1"); len(l) != 1 || l[0].Port != 3306 {
		t.Fatalf("%+v", l)
	}
	if err := s.forgetAgent("srv"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.scanPorts("1"); len(l) != 0 {
		t.Fatal("usunięta maszyna zabiera swoje porty")
	}
}

func TestPortAgents(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	for n, p := range map[string]*Payload{"stary": {}, "nowy": {HasPorts: true, Ports: []Listen{lst(22, "sshd", "::")}}, "blad": {PortsErr: "brak dostępu do /proc"}} {
		p.Agent, p.OS = n, "linux"
		if err := s.Ingest(p); err != nil {
			t.Fatal(err)
		}
		s.portsOrLog(p, now)
	}
	a, err := s.portAgents(now)
	if err != nil || a["stary"].State != "old" || a["nowy"].State != "ok" || a["blad"].State != "error" || a["nowy"].Learning == 0 {
		t.Fatalf("%v %+v %+v %+v", err, a["stary"], a["nowy"], a["blad"])
	}
	if a, _ = s.portAgents(now.Add(time.Hour)); a["nowy"].State != "silent" {
		t.Fatalf("%+v", a["nowy"])
	}
	srv := &Server{st: s, book: s.book}
	for q, want := range map[string]int{"": 1, "f=agent:nowy": 1, "f=agent:stary": 0, "q=sshd": 1, "q=nginx": 0, "f=verdict:attack": 1} {
		v, err := srv.portList(httptest.NewRequest("GET", "/api/ports?"+q, nil))
		if err != nil {
			t.Fatal(err)
		}
		if n := len(v.(map[string]any)["ports"].([]*PortRow)); n != want {
			t.Errorf("%q: %d, ma być %d", q, n, want)
		}
	}
	v, err := srv.portOne(httptest.NewRequest("GET", "/api/port?agent=nowy&proto=tcp&port=22", nil))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(v); !strings.Contains(string(b), `"conns":[]`) {
		t.Fatal(string(b))
	}
}

func TestPortAlertLink(t *testing.T) {
	want := portID{"maszyna|dziwna", "udp", 161}
	if got := portOfAlert(portKey(want)); got == nil || *got != want {
		t.Fatalf("%+v", got)
	}
	if portOfAlert("own|port|x") != nil || portOfAlert("own|ports|a|1") != nil || portOfAlert("guess|a|b|c") != nil {
		t.Fatal("to nie są alarmy o porcie")
	}
}

func TestPortPermissions(t *testing.T) {
	_, h := panel(t)
	b := newBrowser(t, h.URL)
	if c, _ := b.do("GET", "/api/ports", ""); c != 401 {
		t.Fatal(c)
	}
	if c, _ := b.do("POST", "/api/port", `{}`); c != 401 {
		t.Fatal(c)
	}
}
