package agent

import (
	"portier/internal/proto"
	"testing"
	"time"
)

func tcp(src, dst string, sp, dp uint16, flags byte, n int) []byte {
	b := ipv4(src, dst, 6, sp, dp, make([]byte, n))
	b[33] = flags
	return b
}

func TestDirection(t *testing.T) {
	const srv, cli = "192.168.1.8", "192.168.1.50"
	meter := func(own string) *Meter {
		m := NewMeter()
		m.iface = "eth0"
		m.setOwn([]string{own})
		return m
	}
	talk := func(m *Meter, sp uint16, syn bool) {
		if syn {
			m.packet(tcp(cli, srv, sp, 10051, 0x02, 0))
			m.packet(tcp(srv, cli, 10051, sp, 0x12, 0))
		}
		m.packet(tcp(cli, srv, sp, 10051, 0x18, 200))
		m.packet(tcp(srv, cli, 10051, sp, 0x18, 100))
	}
	one := func(m *Meter) proto.NetFlow {
		t.Helper()
		s := m.sample(time.Now())
		if len(s.Flows) != 1 {
			t.Fatalf("ma być jedna rozmowa: %+v", s.Flows)
		}
		return s.Flows[0]
	}
	// klient z niskimi portami źródłowymi: 22 połączenia to nadal jedna usługa
	for _, own := range []string{srv, cli} {
		m := meter(own)
		for i := range 22 {
			talk(m, uint16(1137+i*133), true)
		}
		if f := one(m); f.In != cli || f.Out != srv || f.Port != 10051 || !f.Sure || f.Up <= f.Down {
			t.Fatalf("%s: %+v", own, f)
		}
		talk(m, 1137, false) // po oddaniu próbki kierunek trwającej rozmowy zostaje
		if f := one(m); f.Port != 10051 || !f.Sure {
			t.Fatalf("%+v", f)
		}
	}
	// początku nie było widać, ale maszyna słucha na tym porcie
	m := meter(srv)
	m.setListen([]proto.Listen{{Proto: "tcp", Port: 10051}, {Proto: "udp", Port: 1137}})
	talk(m, 1137, false)
	if f := one(m); f.In != cli || f.Port != 10051 || !f.Sure {
		t.Fatalf("%+v", f)
	}
	// bez żadnych dowodów zostaje niższy port, i widać, że to domysł
	m = meter(cli)
	talk(m, 40000, false)
	if f := one(m); f.Port != 10051 || f.Sure {
		t.Fatalf("%+v", f)
	}
	// prawdziwy skan: samo pukanie, serwer odmawia
	m = meter(cli)
	for i := range 22 {
		p := uint16(2000 + i)
		m.packet(tcp(cli, srv, 1500, p, 0x02, 0))
		m.packet(tcp(srv, cli, p, 1500, 0x14, 0))
	}
	s := m.sample(time.Now())
	if len(s.Flows) != 22 {
		t.Fatal(len(s.Flows))
	}
	for _, f := range s.Flows {
		if f.In != cli || f.Port < 2000 || f.Local != 1500 || !f.Sure {
			t.Fatalf("%+v", f)
		}
	}
	m.forget(time.Now().Add(2 * time.Minute))
	if len(m.dirs) != 0 {
		t.Fatal("samo pukanie nie może zajmować pamięci", len(m.dirs))
	}
}
