package server

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Klient monitoringu z niskimi portami źródłowymi łączy się z usługą na 10051.
// Starszy agent zgłasza to odwrotnie, jakby serwer sprawdzał porty klienta.
func reversed(local int) (out []NetFlow) {
	for i := range 22 {
		out = append(out, NetFlow{In: "192.168.1.8", Out: "192.168.1.50", Port: 1137 + i*133, Proto: "TCP", Down: 355, Up: 255, Local: local})
	}
	return
}

func TestScanDirection(t *testing.T) {
	now := time.Now()
	found := func(st *Store, fl []NetFlow) []scanFound {
		st.net.Add("a", &NetSample{Iface: "x", Secs: 3, Flows: fl}, now)
		return st.net.scan.find(now)
	}
	for _, local := range []int{0, 10051} { // także bez listy portów
		if l := found(testStore(t), reversed(local)); len(l) != 0 {
			t.Fatalf("fałszywy alarm: %+v", l)
		}
	}
	// z listą portów rozmowa wraca na właściwą stronę
	st := testStore(t)
	if err := st.Ingest(&Payload{Agent: "srv", OS: "linux", IPs: []string{"192.168.1.8"}}); err != nil {
		t.Fatal(err)
	}
	st.portsOrLog(&Payload{Agent: "srv", HasPorts: true, Ports: []Listen{{Proto: "tcp", Port: 10051, Addrs: []string{"0.0.0.0"}, Proc: "zabbix"}, {Proto: "tcp", Port: 1137, Addrs: []string{"127.0.0.1"}}}}, now)
	if l := found(st, reversed(10051)); len(l) != 0 {
		t.Fatal(l)
	}
	n := 0
	for _, f := range st.net.agents["a"].flows {
		if n++; f.In != "192.168.1.50" || f.Out != "192.168.1.8" || f.Port != 10051 || f.Up != 22*355 || f.Down != 22*255 {
			t.Fatalf("%+v", f)
		}
	}
	if n != 1 {
		t.Fatal(n)
	}
	// NetFlow: ta sama lista, flagi TCP i kierunek od routera
	e := &exporter{live: st.net}
	rec := func(src, dst string, sp, dp uint16) nfRecord {
		return nfRecord{src: netip.MustParseAddr(src), dst: netip.MustParseAddr(dst), sp: sp, dp: dp, proto: 6, bytes: 100}
	}
	want := func(name string, r nfRecord, srv, sure bool) {
		t.Helper()
		if a, b := e.fromServer(r); a != srv || b != sure {
			t.Fatal(name, a, b)
		}
	}
	want("klient", rec("192.168.1.50", "192.168.1.8", 1137, 10051), false, true)
	want("serwer", rec("192.168.1.8", "192.168.1.50", 10051, 1200), true, true)
	want("domysł", rec("192.168.1.9", "192.168.1.50", 1137, 10051), true, false)
	x := rec("192.168.1.9", "192.168.1.50", 1137, 10051)
	x.flags = 0x02
	want("SYN", x, false, true)
	x.flags = 0x1b
	want("cała rozmowa", x, true, false)
	x.turned = true
	want("router", x, true, true)
}

func TestScanStillFound(t *testing.T) {
	now := time.Now()
	for name, change := range map[string]func(i int, f *NetFlow){
		"pewny kierunek":  func(i int, f *NetFlow) { f.Port, f.Sure = 2000+i, true },
		"zwykłe porty":    func(i int, f *NetFlow) { f.Port = 1000 + i*7 },
		"różne źródłowe":  func(i int, f *NetFlow) { f.Port, f.Local = 2000+i, 50000+i },
		"wspólny, niskie": func(i int, f *NetFlow) { f.Port, f.Local = 20+i*100, 44000 },
	} {
		st := testStore(t)
		if err := st.Ingest(&Payload{Agent: "srv", OS: "linux", IPs: []string{"192.168.1.9"}}); err != nil {
			t.Fatal(err)
		}
		var fl []NetFlow
		for i := range 22 {
			f := NetFlow{In: "192.168.1.9", Out: "192.168.1.5", Proto: "TCP", Up: 60, Proc: "nmap"}
			change(i, &f)
			fl = append(fl, f)
		}
		st.net.Add("a", &NetSample{Iface: "x", Secs: 3, Flows: fl}, now)
		st.scans(now)
		l, err := st.Alerts()
		if err != nil || len(l) != 1 || l[0].Title != "Skanowanie portów w Twojej sieci" {
			t.Fatal(name, err, l)
		}
		if x := l[0].Text; !strings.Contains(x, "Porty: ") || !strings.Contains(x, "Program: nmap.") || strings.Contains(x, "Port źródłowy: 44000.") != (name == "wspólny, niskie") {
			t.Fatal(name, x)
		}
	}
}
