package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestScanFound(t *testing.T) {
	now := time.Now()
	run := func(want string, flows ...NetFlow) {
		t.Helper()
		var w scanWatch
		w.see(flows, now)
		got := ""
		for _, f := range w.find(now) {
			got += fmt.Sprintf("%s %s %d;", f.cli, f.kind, f.n)
		}
		if got != want {
			t.Fatalf("%q, ma być %q", got, want)
		}
		if l := w.find(now.Add(scanSpan + time.Minute)); len(l) != 0 || len(w.seen) != 0 {
			t.Fatal("stare próby mają zniknąć", l)
		}
	}
	many := func(n int, f func(i int) NetFlow) (out []NetFlow) {
		for i := range n {
			x := f(i)
			x.Proto = "TCP"
			out = append(out, x)
		}
		return
	}
	run("192.168.1.9 porty 25;", many(25, func(i int) NetFlow { return NetFlow{In: "192.168.1.9", Out: "192.168.1.5", Port: 100 + i, Up: 60} })...)
	run("192.168.1.9 sieć 16;", many(16, func(i int) NetFlow {
		return NetFlow{In: "192.168.1.9", Out: fmt.Sprintf("192.168.1.%d", 20+i), Port: 445, Up: 60}
	})...)
	run("192.168.1.9 internet 60;", many(60, func(i int) NetFlow {
		return NetFlow{In: "192.168.1.9", Out: fmt.Sprintf("203.0.113.%d", i), Port: 23, Up: 60}
	})...)
	// zwykły ruch: dużo stron, duże przesyły, wysokie porty, skaner z internetu
	run("", many(200, func(i int) NetFlow {
		return NetFlow{In: "192.168.1.9", Out: fmt.Sprintf("203.0.113.%d", i), Port: 443, Up: 60}
	})...)
	run("", many(40, func(i int) NetFlow { return NetFlow{In: "192.168.1.9", Out: "192.168.1.5", Port: 100 + i, Down: 90000} })...)
	run("", many(40, func(i int) NetFlow { return NetFlow{In: "192.168.1.9", Out: "192.168.1.5", Port: 40000 + i, Up: 60} })...)
	run("", many(40, func(i int) NetFlow {
		return NetFlow{In: "192.168.1.5", Out: "203.0.113.7", Port: 100 + i, Served: true, Down: 60}
	})...)
}

func TestMutes(t *testing.T) {
	st := testStore(t)
	rang := 0
	st.onLive = func(_ []*Event, a []*Alert) { rang += len(a) }
	raise := func(key string) {
		st.raise(&Alert{Ts: time.Now().UnixMilli(), Key: key, IP: "192.168.1.9", Sev: 2, Title: "t"})
	}
	open := func() int {
		l, err := st.Alerts()
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	id := func(key string) (n int64) {
		if err := st.db.QueryRow(`SELECT id FROM alerts WHERE key=?`, key).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	k := ownAlert + "scan|192.168.1.9|porty|"
	raise(k + "dzień 1")
	if err := st.Mute(id(k+"dzień 1"), 0, "ola"); err != nil || open() != 0 {
		t.Fatal(err, open())
	}
	raise(k + "dzień 2") // ta sama sprawa: tylko historia
	raise(ownAlert + "scan|192.168.1.99|porty|dzień 2")
	if rang != 2 || open() != 1 {
		t.Fatal(rang, open())
	}
	l, _ := st.alertRows("key=?", k+"dzień 2")
	if len(l) != 1 || !l[0].Muted {
		t.Fatalf("%+v", l)
	}
	if err := st.loadMutes(); err != nil { // po restarcie zostaje
		t.Fatal(err)
	}
	m, err := st.Mutes()
	if err != nil || len(m) != 1 || m[0].Who != "ola" || m[0].Until != 0 {
		t.Fatal(err, m)
	}
	if err := st.Unmute(m[0].Scope); err != nil {
		t.Fatal(err)
	}
	if raise(k + "dzień 3"); open() != 2 {
		t.Fatal(open())
	}
	raise("guess|203.0.113.9|admin|1")
	if st.Mute(id("guess|203.0.113.9|admin|1"), 0, "ola") == nil || st.Mute(id("guess|203.0.113.9|admin|1"), 7, "ola") != nil {
		t.Fatal("oznaki włamania wyciszamy najwyżej na 7 dni")
	}
	for _, x := range alertKinds { // nowy rodzaj musi mieć zakres wyciszenia
		if s, _ := muteScope(x.prefix + "a|b|c|d"); s == "" || !strings.HasPrefix(s, x.prefix) {
			t.Errorf("%s: dopisz w muteParts (%q)", x.prefix, s)
		}
	}
}

func TestDeviceUsage(t *testing.T) {
	st := testStore(t)
	srv := &Server{st: st, book: st.book}
	now := time.Now().Truncate(time.Hour)
	put := func(ago int, agent, peer string, down, up int64) {
		if _, err := st.db.Exec(`INSERT INTO netflow VALUES(?,?,'192.168.1.9',?,443,0,'',?,?)`, now.Add(-time.Duration(ago)*time.Hour).UnixMilli(), agent, peer, down, up); err != nil {
			t.Fatal(err)
		}
	}
	put(0, "router", "203.0.113.1", 500, 50)
	put(5, "router", "203.0.113.2", 100, 10)
	put(5, "srv", "203.0.113.2", 90, 10) // drugi pomiar tego samego
	for d := 1; d <= 4; d++ {
		put(d*24+3, "router", "203.0.113.1", int64(d*1000), 0)
	}
	st.raise(&Alert{Ts: now.UnixMilli(), Key: outflowKey + "192.168.1.9|203.0.113.1|1|1|router", IP: "203.0.113.1", Sev: 2, Title: "t"})
	v, err := srv.deviceUsage(httptest.NewRequest("GET", "/api/usage?ip=192.168.1.9&h=24", nil))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	data := m["data"].([][2]int64)
	if m["down"] != int64(600) || m["up"] != int64(60) || len(data) != 24 || data[23][0] != 500 || data[18][0] != 100 || m["agent"] != "router" {
		t.Fatalf("%+v", m)
	}
	if m["today"] != int64(660) || m["usual"] != int64(3000) || len(m["alerts"].([]alertRow)) != 1 || m["peers"].([]usagePeer)[0].IP != "203.0.113.1" {
		t.Fatalf("%+v", m)
	}
}
