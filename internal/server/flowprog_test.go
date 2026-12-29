package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestUDPProgram(t *testing.T) {
	st := testStore(t)
	srv := &Server{st: st, book: st.book}
	now := time.Now()
	in := func(s []Sock) {
		if err := st.Ingest(&Payload{Agent: "win", OS: "windows", IPs: []string{"192.168.1.50"}, Socks: s}); err != nil {
			t.Fatal(err)
		}
	}
	in([]Sock{{Port: 51413, Proc: "qbittorrent"}, {Port: 40000, Proc: "kopia"}})
	if err := st.savePaths("win", map[string]string{"kopia": `C:\Kopia\kopia.exe`}); err != nil {
		t.Fatal(err)
	}
	flow := func(peer string, local int) NetFlow {
		return NetFlow{In: "192.168.1.50", Out: peer, Port: 20000, Proto: "UDP", Local: local, Down: 1000, Up: 700000000}
	}
	st.net.Add("r (NetFlow)", &NetSample{Iface: "x", Secs: 3, Flows: []NetFlow{flow("203.0.113.1", 51413), flow("203.0.113.2", 40000), flow("203.0.113.3", 40001)}}, now)
	for range 2 { // drugi zapis nie podwaja danych
		if err := st.net.Save(st, 0); err != nil {
			t.Fatal(err)
		}
	}
	var up int64
	if err := st.db.QueryRow(`SELECT SUM(up) FROM flowprog`).Scan(&up); err != nil || up != 1400000000 {
		t.Fatal(err, up)
	}
	st.net.socks, st.net.progs = map[string]map[int]sockSeen{}, map[progKey]*progUse{} // programu już nie ma
	if _, err := st.db.Exec(`INSERT INTO events(ts,agent,source,kind,service,ip,user,outcome,target,method,path,status,ua,text,tag,sev,raw) VALUES(?,'www','x','web','','203.0.113.2','','','foto.example.com','GET','/a',200,'','','',0,'')`, now.UnixMilli()-1000); err != nil {
		t.Fatal(err)
	}
	get := func(peer string) map[string]any {
		t.Helper()
		v, err := srv.flow(httptest.NewRequest("GET", "/api/flow?agent=r+(NetFlow)&h=1&a=192.168.1.50&b="+peer, nil))
		if err != nil {
			t.Fatal(err)
		}
		return v.(map[string]any)
	}
	d := get("203.0.113.2")
	p, h, a := d["progs"].([]flowProg), d["hist"].(*flowHist), d["acts"].([]peerAct)
	if len(p) != 1 || p[0].Who != "kopia" || p[0].How != "udp" || p[0].Path != `C:\Kopia\kopia.exe` || h.First != now.Truncate(time.Hour).UnixMilli() || len(a) != 1 || a[0].Target != "foto.example.com" {
		t.Fatalf("%+v %+v %+v", p, h, a)
	}
	if p := get("203.0.113.3")["progs"].([]flowProg); len(p) != 0 {
		t.Fatal(p)
	}
	if err := st.outflow(now); err != nil {
		t.Fatal(err)
	}
	l, err := st.Alerts()
	if err != nil || len(l) != 2 { // znany torrent nie alarmuje
		t.Fatal(err, l)
	}
	for _, x := range l {
		if x.IP == "203.0.113.2" && (!strings.Contains(x.Text, "Program: kopia") || !strings.Contains(x.Text, "foto.example.com")) {
			t.Fatal(x.Text)
		}
	}
}
