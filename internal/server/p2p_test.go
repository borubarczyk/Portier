package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"portier/internal/proto"
	"testing"
	"time"
)

func TestP2PSummary(t *testing.T) {
	st := testStore(t)
	srv := &Server{st: st, book: st.book}
	peer := func(i int) string { return fmt.Sprintf("203.0.113.%d", i) }
	send := func(n int, big int64) {
		t.Helper()
		p := &Payload{Agent: "srv", OS: "linux", IPs: []string{"192.168.1.5"}, HasConn: true}
		p.Conns = append(p.Conns, Conn{Dir: "in", Proc: "sshd", IP: "203.0.113.200", Port: 22, Open: 1})
		p.Net = &NetSample{Iface: "x", Secs: 3}
		for i := range n {
			p.Conns = append(p.Conns, Conn{Dir: "out", Proc: "qbittorrent", IP: peer(i + 1), Port: 6881, Open: 1})
			f := NetFlow{In: "192.168.1.5", Out: peer(i + 1), Port: 6881, Proto: "TCP", Up: 1000}
			if i == 0 {
				f.Up = big
			}
			p.Net.Flows = append(p.Net.Flows, f)
		}
		if err := st.Ingest(p); err != nil {
			t.Fatal(err)
		}
	}
	save := func() {
		t.Helper()
		st.mu.Lock()
		defer st.mu.Unlock()
		if err := st.saveConns(true); err != nil {
			t.Fatal(err)
		}
	}
	rows := func(where string, want int) {
		t.Helper()
		n := 0
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM conns WHERE ` + where).Scan(&n); err != nil || n != want {
			t.Fatal(where, n, want, err)
		}
	}
	group := func() (g *p2pGroup, rows int) {
		t.Helper()
		v, err := srv.connList(httptest.NewRequest("GET", "/api/conns?h=6&group=srv%7Cqbittorrent", nil))
		if err != nil {
			t.Fatal(err)
		}
		l := v.(map[string]any)["groups"].([]*p2pGroup)
		if len(l) != 1 {
			t.Fatal(l)
		}
		return l[0], len(v.(map[string]any)["rows"].([]*ConnRow))
	}
	send(50, 30_000_000)
	check := func(when string, up int64) {
		t.Helper()
		if g, n := group(); g.IPs != 50 || g.Live != 50 || g.Ended != 0 || g.Up != up || n != 50 {
			t.Fatalf("%s: %+v, wierszy %d", when, g, n)
		}
	}
	check("przed zapisem", 30_049_000)
	save()
	check("po zapisie", 30_049_000)
	rows("class='p2p'", 1) // tylko ten duży
	rows("class='ssh'", 1)
	send(50, 1000)
	save()
	check("drugi raz", 30_099_000)
	rows("class='p2p'", 1)
	// program małego rozmówcy znamy z pamięci, a dużego z bazy
	for _, ip := range []string{peer(1), peer(9)} {
		_, p, err := st.flowProgs("192.168.1.5", ip, 0, flowSum{}, 0)
		if err != nil || len(p) == 0 || p[0].Who != "qbittorrent" || p[0].How != "conn" {
			t.Fatal(ip, err, p)
		}
	}
}

func TestP2PFold(t *testing.T) {
	st := testStore(t)
	now := time.Now().UnixMilli()
	put := func(ip, class string, up, ended int64) {
		if _, err := st.db.Exec(`INSERT INTO conns(agent,dir,proc,container,ip,port,class,lan,first,last,ended,n,peak,down,up,lost) VALUES('srv','out','qbittorrent','',?,6881,?,0,?,?,?,2,1,-1,?,0)`, ip, class, now, now, ended, up); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 30 {
		put(fmt.Sprintf("203.0.113.%d", i+1), "p2p", 1000, now)
	}
	put("203.0.113.100", "p2p", 50_000_000, now)
	put("203.0.113.101", "ssh", 10, now)
	st.p2pTop = 32
	put("203.0.113.102", "p2p", 25_000_000, now) // zapisany już przez nową wersję
	for range 2 {
		if err := st.foldP2P(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	var left, peers, n int
	var up int64
	if err := st.db.QueryRow(`SELECT (SELECT COUNT(*) FROM conns),peers,n,up FROM p2phour`).Scan(&left, &peers, &n, &up); err != nil || left != 3 || peers != 31 || n != 62 || up != 50_030_000 {
		t.Fatal(err, left, peers, n, up)
	}
}

func TestSides(t *testing.T) {
	st := testStore(t)
	srv := &Server{st: st, book: st.book}
	c := func(dir, ip string, port int) Conn { return Conn{Dir: dir, Proc: "x", IP: ip, Port: port, Open: 1} }
	if err := st.Ingest(&Payload{Agent: "srv", HasConn: true, Conns: []Conn{c("in", "203.0.113.1", 22), c("out", "203.0.113.2", 443), c("in", "203.0.113.3", 22), c("out", "203.0.113.3", 443)}}); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		got := map[string]string{}
		for _, i := range st.IPs(time.Now().Add(-time.Hour).UnixMilli()) {
			got[i.IP] = fmt.Sprint(i.In, i.Out)
		}
		if got["203.0.113.1"] != "true false" || got["203.0.113.2"] != "false true" || got["203.0.113.3"] != "true true" {
			t.Fatal(got)
		}
	}
	check()
	d, err := srv.stateSince(0)
	if err != nil || d["counts"].(map[string]int)["normal"] != 2 {
		t.Fatal(err, d["counts"], d["sub"])
	}
	// baza ze starszej wersji nie zna jeszcze stron
	for _, i := range st.ips {
		i.LastIn, i.LastOut = 0, 0
	}
	if _, err := st.db.Exec(`DELETE FROM kv WHERE k=?`, sidesKey); err != nil {
		t.Fatal(err)
	}
	if err := st.loadSides(); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestSourcesNoIP(t *testing.T) {
	st := testStore(t)
	if err := st.Ingest(&Payload{Agent: "srv", Quiet: []proto.Quiet{{Name: "Kontener keycloak", N: 5563}}, Batches: []Batch{{Source: "container", Name: "Kontener crowdsec", Lines: []Line{
		{S: `time="2026-12-30T08:00:00+01:00" level=info msg="172.18.0.5 - [Wed, 30 Dec 2026 08:00:00 CET] \"GET /v1/decisions/stream HTTP/1.1 200 1.2ms \"Go-http-client/1.1\" \""`},
		{S: `time="2026-12-30T08:00:00+01:00" level=info msg="127.0.0.1 - [Wed, 30 Dec 2026 08:00:00 CET] \"GET /v1/heartbeat HTTP/1.1 200 1.2ms \"crowdsec/1.6\" \""`}}}}}); err != nil {
		t.Fatal(err)
	}
	l, _ := st.sourceViews()
	for _, v := range l {
		switch v.Name {
		case "Kontener keycloak":
			if v.State != "noip" || v.Read != 5563 || v.Hint == "" || v.Skip {
				t.Fatalf("%+v", v)
			}
		case "Kontener crowdsec":
			if v.State != "ok" || v.Skip || v.Known != 2 {
				t.Fatalf("%+v", v)
			}
		}
	}
	if len(l) != 2 {
		t.Fatal(len(l))
	}
}

func TestPortsAdvice(t *testing.T) {
	for _, c := range []struct {
		p                 PortRow
		class, risk, todo string
	}{
		{PortRow{portID: portID{Proto: "tcp", Port: 389}, Proc: "lsass", Reach: "lan"}, "dc", "low", "Nic nie trzeba robić, dopóki port nie jest przekierowany w routerze."},
		{PortRow{portID: portID{Proto: "tcp", Port: 389}, Proc: "lsass", Reach: "net"}, "dc", "high", "Usuń przekierowanie portu 389 w routerze i łącz się przez VPN."},
		{PortRow{portID: portID{Proto: "tcp", Port: 6162}, Proc: "VeeamTransportSvc", Reach: "lan"}, "veeam", "low", ""},
		{PortRow{portID: portID{Proto: "udp", Port: 123}, Proc: "svchost", Reach: "lan"}, "ntp", "low", "Nic nie trzeba robić, jeśli z tego korzystasz."},
		{PortRow{portID: portID{Proto: "tcp", Port: 2375}, Container: "docker-socket-proxy", Inner: 2375, Reach: "lan"}, "docker", "high", "Usuń mapowanie portu 2375 w docker-compose.yml. Jeśli korzysta z niego inna maszyna, ogranicz je do adresu w sieci lokalnej i wpuść w zaporze tylko tę maszynę."},
		{PortRow{portID: portID{Proto: "tcp", Port: 2375}, Proc: "dockerd", Reach: "lan"}, "docker", "high", "Usuń adres tcp:// z ustawień Dockera i łącz się przez SSH."},
	} {
		c.p.classify()
		c.p.judge()
		if c.p.Class != c.class || c.p.Risk != c.risk || c.todo != "" && c.p.Todo != c.todo {
			t.Errorf("%d %s: %s %s %q", c.p.Port, c.p.who(), c.p.Class, c.p.Risk, c.p.Todo)
		}
	}
}

func TestAdguardsFound(t *testing.T) {
	st := testStore(t)
	srv := &Server{st: st, book: st.book}
	if err := st.Ingest(&Payload{Agent: "srv", IPs: []string{"192.168.1.5"}}); err != nil {
		t.Fatal(err)
	}
	any := []string{"0.0.0.0"}
	st.portsOrLog(&Payload{Agent: "srv", HasPorts: true, Ports: []Listen{{Proto: "tcp", Port: 53, Inner: 53, Container: "adguard", Addrs: any}, {Proto: "tcp", Port: 3002, Inner: 3000, Container: "adguard", Addrs: any}, {Proto: "tcp", Port: 22, Proc: "sshd", Addrs: any}}}, time.Now())
	l, err := srv.adguardsFound()
	if err != nil || len(l) != 1 || l[0].URL != "http://192.168.1.5:3002" || l[0].Agent != "srv" {
		t.Fatal(err, l)
	}
	srv.adguards = NewAdGuards(context.Background(), st)
	srv.adguards.run["http://192.168.1.5:3002"] = &agRunning{cfg: agConfig{URL: "http://192.168.1.5:3002"}, ag: &AdGuard{}}
	if l, err = srv.adguardsFound(); err != nil || len(l) != 0 {
		t.Fatal(err, l)
	}
}

func TestOwnPanelLogin(t *testing.T) {
	st := testStore(t)
	if _, err := st.db.Exec(auditSchema); err != nil {
		t.Fatal(err)
	}
	st.noteSelf("panel.example.com")
	now := time.Now()
	login := func(ip string) *Event {
		t.Helper()
		line := fmt.Sprintf(`[%s] - 200 200 - POST https panel.example.com "/api/login" [Client %s] [Length 12] [Gzip -] [Sent-to x] "M" "-"`, now.Format("02/Jan/2006:15:04:05 -0700"), ip)
		if err := st.Ingest(&Payload{Agent: "www", Batches: []Batch{{Source: "file", Name: "npm", Lines: []Line{{S: line}}}}}); err != nil {
			t.Fatal(err)
		}
		l, err := st.Events("ip=?", 1, ip)
		if err != nil || len(l) != 1 {
			t.Fatal(err, l)
		}
		return l[0]
	}
	if _, err := st.db.Exec(`INSERT INTO audit(ts,who,ip,kind,text) VALUES(?,'ania','203.0.113.5',?,'x')`, now.UnixMilli(), auditIn); err != nil {
		t.Fatal(err)
	}
	if e := login("203.0.113.5"); e.Outcome != "ok" || e.User != "ania" {
		t.Fatalf("%+v", e)
	}
	if e := login("203.0.113.6"); e.Outcome != "" || e.Text != "Poprawne hasło do panelu Portiera, wejście jeszcze niepotwierdzone" {
		t.Fatalf("%+v", e)
	}
}

func TestDNSBlank(t *testing.T) {
	st := testStore(t)
	d := &RDNS{st: st, names: map[string]rdnsName{}, servers: []rdnsServer{{Addr: "192.168.1.10"}}}
	d.ask = func(context.Context, string, string) (string, error) { return "", errNoName }
	for i := range 4 {
		if x := d.view()["servers"].([]rdnsServer)[0]; x.Blank != (i == 3) {
			t.Fatal(i, x)
		}
		d.lookup(context.Background(), "192.168.1.20")
	}
}
