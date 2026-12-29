package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLinkOutage(t *testing.T) {
	st := testStore(t)
	t0 := time.Now().Add(-time.Hour).Truncate(time.Minute)
	step := func(i, ok int) {
		t.Helper()
		if err := st.linkNote(t0.Add(time.Duration(i)*linkEvery), 12*time.Millisecond, ok, 3); err != nil {
			t.Fatal(err)
		}
	}
	titles := func() (s string) {
		l, err := st.Alerts()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range l {
			s += a.Title + ";"
		}
		return
	}
	i := 0
	run := func(n, ok int) {
		for range n {
			step(i, ok)
			i++
		}
	}
	run(6, 3)
	run(2, 0) // dwa potknięcia to jeszcze nie przerwa
	run(4, 1)
	if titles() != "" || !st.link.up {
		t.Fatal(titles())
	}
	start := i
	run(12, 0)
	if titles() != "Internet nie działa;" || st.link.up || st.link.since != t0.Add(time.Duration(start)*linkEvery).UnixMilli() {
		t.Fatal(titles())
	}
	run(6, 3)
	if titles() != "Internet wrócił;" {
		t.Fatal(titles())
	}
	srv := &Server{st: st, book: st.book}
	v, err := srv.linkView(httptest.NewRequest("GET", "/api/link?h=6", nil))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if g := m["gaps"].([]linkGap); len(g) != 1 || g[0].End-g[0].Start != 120000 || m["down"] != int64(120000) || m["avg"] != int64(12) {
		t.Fatalf("%+v", m)
	}
	// restart w trakcie przerwy: liczymy tylko to, co Portier widział
	run(6, 0)
	last := t0.Add(time.Duration(i-1) * linkEvery).UnixMilli()
	st.link = linkState{}
	i += 200
	run(1, 3)
	var stop int64
	if err := st.db.QueryRow(`SELECT stop FROM linkout ORDER BY start DESC LIMIT 1`).Scan(&stop); err != nil || stop != last {
		t.Fatal(err, stop, last)
	}
	for in, want := range map[string]string{"1.1.1.1,example.com:80  2001:db8::1": "1.1.1.1, example.com:80, 2001:db8::1", "": "", "http://x": "", "a,b,c,d,e,f,g": ""} {
		if got, err := cleanLinkHosts(in); got != want || (err == nil) != (want != "") {
			t.Fatal(in, got, err)
		}
	}
}

func TestReach(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reach(context.Background(), l.Addr().String(), time.Second); !ok {
		t.Fatal("działa, a nie widać")
	}
	l.Close()
	if _, ok := reach(context.Background(), l.Addr().String(), time.Second); !ok {
		t.Fatal("odmowa też znaczy, że maszyna działa")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := reach(ctx, "192.0.2.1:9", time.Second); ok {
		t.Fatal("przerwana próba to brak odpowiedzi")
	}
}

func TestGoneDevice(t *testing.T) {
	st := testStore(t)
	now := time.Now()
	see := func(ago time.Duration, macs ...string) {
		var l []Neigh
		for i, m := range macs {
			l = append(l, Neigh{MAC: m, IP: fmt.Sprintf("192.168.1.%d", 60+i), Name: "NAS"})
		}
		if err := st.SeeDevices(l, "UniFi", now.Add(-ago)); err != nil {
			t.Fatal(err)
		}
	}
	const nas, tv = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
	see(20*time.Minute, nas, tv)
	if err := st.WatchDevice(nas, true); err != nil {
		t.Fatal(err)
	}
	check := func(alive bool, want int) {
		t.Helper()
		if err := st.goneDevices(now, func(string) bool { return alive }); err != nil {
			t.Fatal(err)
		}
		if l, err := st.Alerts(); err != nil || len(l) != want {
			t.Fatal(err, l)
		}
	}
	check(false, 0) // nikogo nie widać: to UniFi milczy, a nie NAS
	if _, err := st.db.Exec(`UPDATE devices SET last=? WHERE mac=?`, now.UnixMilli(), tv); err != nil {
		t.Fatal(err)
	}
	check(false, 1)
	check(false, 1)
	check(true, 1) // odpowiedział, więc zaraz się zamknie
	check(true, 0)
}

func TestNewCountry(t *testing.T) {
	st := testStore(t)
	st.geo.fixed = map[string]Geo{"203.0.113.1": {CC: "PL"}, "203.0.113.2": {CC: "DE"}, "203.0.113.3": {CC: "BR", Org: "Operator"}, "203.0.113.4": {CC: "US", Org: "Google LLC"}}
	now := time.Now()
	put := func(ago time.Duration, in, peer string, n int) {
		if _, err := st.db.Exec(`INSERT INTO netflow VALUES(?,'r',?,?,443,0,'',?,0)`, now.Add(-ago).Truncate(time.Hour).UnixMilli(), in, peer, n); err != nil {
			t.Fatal(err)
		}
	}
	put(20*24*time.Hour, "192.168.1.60", "203.0.113.1", 1e6)
	put(10*24*time.Hour, "192.168.1.60", "203.0.113.2", 1e6)
	put(2*24*time.Hour, "192.168.1.61", "203.0.113.1", 1e6)
	run := func(want int) []Alert {
		t.Helper()
		if err := st.newCountries(now); err != nil {
			t.Fatal(err)
		}
		l, err := st.Alerts()
		if err != nil || len(l) != want {
			t.Fatal(err, l)
		}
		return l
	}
	run(0) // historia to nauka
	put(0, "192.168.1.60", "203.0.113.4", 1e6)
	put(0, "192.168.1.61", "203.0.113.3", 1e6) // zna je dopiero dwa dni
	run(0)
	put(0, "192.168.1.60", "203.0.113.3", 1e6)
	l := run(1)
	if !strings.Contains(l[0].Text, "Brazylia") || !strings.Contains(l[0].Text, "Niemcy, Polska") && !strings.Contains(l[0].Text, "Polska") {
		t.Fatal(l[0].Text)
	}
	run(1)
}

func TestTopology(t *testing.T) {
	st := testStore(t)
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := map[string]any{}
		switch p := strings.TrimPrefix(r.URL.Path, "/proxy/network/integration/v1"); p {
		case "/sites":
			out["data"] = []any{map[string]any{"id": "s"}}
		case "/sites/s/clients":
			out["totalCount"], out["data"] = 1, []any{map[string]any{"id": "c", "name": "Laptop", "ipAddress": "192.168.1.20", "macAddress": "00:00:5e:00:53:20", "type": "WIRELESS", "uplinkDeviceId": "ap"}}
		case "/sites/s/devices":
			out["totalCount"], out["data"] = 2, []any{map[string]any{"id": "gw", "name": "Brama", "macAddress": "00:00:5e:00:53:01", "state": "ONLINE"}, map[string]any{"id": "ap", "name": "Salon", "macAddress": "00:00:5e:00:53:02", "state": "OFFLINE"}}
		case "/sites/s/devices/ap":
			out["uplink"] = map[string]any{"deviceId": "gw"}
		case "/sites/s/devices/gw":
		default:
			w.WriteHeader(404)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer u.Close()
	if _, err := newUnifi(unifiConfig{URL: u.URL, Key: "k"}).round(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	st.raise(&Alert{Ts: time.Now().UnixMilli(), Key: ownAlert + "scan|192.168.1.20|porty|x", Sev: 2, Title: "t"})
	v, err := (&Server{st: st, book: st.book}).topology(nil)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, n := range v.(map[string]any)["nodes"].([]*topoNode) {
		got += fmt.Sprintf("%s<%s off=%v al=%d;", n.Name, n.Up, n.Off, n.Alerts)
	}
	if got != "Brama< off=false al=0;Salon<gw off=true al=0;Laptop<ap off=false al=1;" {
		t.Fatal(got)
	}
}
