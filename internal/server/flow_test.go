package server

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestFlowExplained(t *testing.T) {
	st := testStore(t)
	srv := &Server{st: st, book: st.book}
	now := time.Now()
	listen := []Listen{{Proto: "udp", Port: 51413, Addrs: []string{"0.0.0.0"}, Proc: "qbittorrent"}, {Proto: "tcp", Port: 51413, Addrs: []string{"0.0.0.0"}, Proc: "qbittorrent"}}
	if err := st.Ingest(&Payload{Agent: "win", OS: "windows", IPs: []string{"192.168.1.50"}, HasConn: true,
		Conns: []Conn{{Dir: "out", Proc: "chrome", IP: "203.0.113.9", Port: 443, Open: 1}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.seePorts(&Payload{Agent: "win", HasPorts: true, Ports: listen}, now); err != nil {
		t.Fatal(err)
	}
	n := &NetFlowIn{exp: map[string]*exporter{}}
	n.packet("192.168.1.1", ipfix(true,
		nfRec("192.168.1.50", "203.0.113.9", 50000, 443, 5000, 1000, "0.0.0.0"),
		nfRec("203.0.113.9", "192.168.1.50", 443, 50000, 90000, 1000, "0.0.0.0"),
		// druga strona ma niższy port, więc wygląda na serwer, ale nasz port zdradza program
		nfRec("192.168.1.50", "198.51.100.7", 51413, 20000, 300<<20, 1000, "0.0.0.0"),
		nfRec("192.168.1.77", "198.51.100.8", 40000, 9999, 5000, 1000, "0.0.0.0")), now)
	n.flush(st, now)
	get := func(a, b string) map[string]any {
		t.Helper()
		v, err := srv.flow(httptest.NewRequest("GET", "/api/flow?h=1&agent=192.168.1.1+(NetFlow)&a="+a+"&b="+b, nil))
		if err != nil {
			t.Fatal(err)
		}
		return v.(map[string]any)
	}
	d := get("203.0.113.9", "192.168.1.50") // kolejność nie ma znaczenia
	p, s := d["progs"].([]flowProg), d["sum"].(flowSum)
	if d["in"] != "192.168.1.50" || len(p) != 1 || p[0].Who != "chrome" || p[0].How != "conn" || d["level"] != "ok" || s.Down <= s.Up {
		t.Fatalf("%+v", d)
	}
	d = get("192.168.1.50", "198.51.100.7")
	p, s = d["progs"].([]flowProg), d["sum"].(flowSum)
	if len(p) != 1 || p[0].Who != "qbittorrent" || p[0].How != "port" || d["title"] != "Wymiana plików przez torrent" || s.Up <= s.Down || len(d["why"].([]string)) != 2 {
		t.Fatalf("%+v", d)
	}
	if d = get("192.168.1.77", "198.51.100.8"); d["level"] != "unknown" || d["owner"] != "" {
		t.Fatalf("%+v", d)
	}
}
