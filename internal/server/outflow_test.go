package server

import (
	"strings"
	"testing"
	"time"
)

func TestOutflow(t *testing.T) {
	st := testStore(t)
	now := time.Now()
	put := func(at time.Time, agent, in, peer string, port int, up, down int64) {
		t.Helper()
		if _, err := st.db.Exec(`INSERT INTO netflow VALUES(?,?,?,?,?,0,'',?,?)`, at.Truncate(time.Hour).UnixMilli(), agent, in, peer, port, down, up); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Ingest(&Payload{Agent: "srv", OS: "linux", IPs: []string{"192.168.1.5"}, HasConn: true, Conns: []Conn{{Dir: "out", Proc: "qbittorrent", IP: "203.0.113.50", Port: 6881, Open: 1}, {Dir: "out", Proc: "rclone", IP: "203.0.113.9", Port: 443, Open: 1}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.book.Put(Address{IP: "203.0.113.10", Name: "Kopia", Trusted: true}); err != nil {
		t.Fatal(err)
	}
	st.book.SetDNS("203.0.113.9", "zaufana-kopia.example.com") // cudza nazwa z DNS nie ucisza
	const mb = 1000000
	put(now, "srv", "192.168.1.5", "203.0.113.9", 443, 600*mb, mb)        // alarm
	put(now, "router", "192.168.1.5", "203.0.113.9", 443, 590*mb, mb)     // ten sam ruch z routera
	put(now, "srv", "192.168.1.5", "203.0.113.10", 443, 900*mb, 0)        // zaufany
	put(now, "srv", "192.168.1.5", "203.0.113.50", 6881, 900*mb, 0)       // pewny torrent
	put(now, "srv", "192.168.1.5", "203.0.113.11", 443, 700*mb, 40000*mb) // same potwierdzenia pobierania
	put(now, "srv", "192.168.1.5", "192.168.1.9", 445, 9000*mb, 0)        // sieć lokalna
	put(now, "srv", "192.168.1.5", "203.0.113.12", 443, 499*mb, 0)        // poniżej progu
	put(now, "srv", "192.168.1.5", "203.0.113.13", 443, 600*mb, 0)        // wysyłał tam już wcześniej
	put(now.Add(-72*time.Hour), "srv", "192.168.1.5", "203.0.113.13", 443, 600*mb, 0)
	put(now, "srv", "192.168.1.5", "203.0.113.61", 50001, 600*mb, 0) // domyślamy się torrentu: jeden alarm na oba
	put(now, "srv", "192.168.1.5", "203.0.113.62", 50002, 600*mb, 0)
	run := func(at time.Time, want int) []Alert {
		t.Helper()
		if err := st.outflow(at); err != nil {
			t.Fatal(err)
		}
		l, err := st.Alerts()
		if err != nil || len(l) != want {
			t.Fatalf("ma być %d: %v %+v", want, err, l)
		}
		return l
	}
	run(now, 2)
	l := run(now.Add(5*time.Minute), 2) // drugi raz nie dzwoni
	n := 0
	for _, a := range l {
		if a.IP == "203.0.113.9" {
			n++
			if f := flowOfAlert(a.Key); !strings.Contains(a.Text, "600 MB") || !strings.Contains(a.Text, "rclone") || f["a"] != "192.168.1.5" || f["b"] != "203.0.113.9" || f["agent"] != "srv" {
				t.Fatalf("%+v %v", a, f)
			}
		} else if f := flowOfAlert(a.Key); !strings.Contains(a.Text, "torrent") || f["b"] != a.IP {
			t.Fatalf("%+v %v", a, f)
		}
	}
	if n != 1 {
		t.Fatalf("%+v", l)
	}
	put(now, "srv", "192.168.1.5", "203.0.113.9", 8443, 5000*mb, 0) // dziesięć razy więcej: drugi alarm
	run(now.Add(10*time.Minute), 3)
	if err := st.book.Put(Address{IP: "203.0.113.9", Name: "Moje", Trusted: true}); err != nil { // oznaczenie wycisza
		t.Fatal(err)
	}
	run(now.Add(15*time.Minute), 1)
	for i := range 8 { // wiele naraz z jednego urządzenia
		put(now, "srv", "192.168.1.77", "198.51.100."+string(rune('1'+i)), 443, 600*mb, 0)
	}
	run(now.Add(20*time.Minute), 2)
}
