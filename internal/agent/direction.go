package agent

import (
	"net/netip"
	"portier/internal/proto"
	"time"
)

// Kto zaczął rozmowę? Pewna odpowiedź to pierwszy pakiet połączenia (SYN).
// Drugi dowód to lista portów, na których słucha ta maszyna. Dopiero bez nich
// zgadujemy, że usługa ma niższy numer portu niż klient.

const (
	dirKeep = 30 * time.Minute
	dirSyn  = time.Minute // samo pukanie, bez dalszej rozmowy
)

type connKey struct{ a, b netip.AddrPort }

type connDir struct {
	srv  netip.AddrPort
	last time.Time
	talk bool
}

func keyOf(x, y netip.AddrPort) connKey {
	if y.Compare(x) < 0 {
		x, y = y, x
	}
	return connKey{x, y}
}

// learn zapamiętuje serwer połączenia. Wywołujący trzyma blokadę.
func (m *Meter) learn(cli, srv netip.AddrPort) {
	k := keyOf(cli, srv)
	if m.dirs[k] == nil && len(m.dirs) >= maxPairs {
		return
	}
	m.dirs[k] = &connDir{srv: srv, last: time.Now()}
}

// direction mówi, czy pakiet idzie do serwera i czy to pewne.
func (m *Meter) direction(src, dst netip.AddrPort, pr uint8) (toSrv, sure bool) {
	if pr == 6 {
		if d := m.dirs[keyOf(src, dst)]; d != nil {
			d.last = time.Now()
			return d.srv == dst, true
		}
		s, d := m.own[src.Addr()] && m.heard[src.Port()], m.own[dst.Addr()] && m.heard[dst.Port()]
		if s != d {
			return d, true
		}
	}
	return !(src.Port() < dst.Port() || src.Port() == dst.Port() && dst.Addr().Less(src.Addr())), false
}

func (m *Meter) forget(now time.Time) {
	if now.Sub(m.swept) < 30*time.Second {
		return
	}
	m.swept = now
	for k, d := range m.dirs {
		if age := now.Sub(d.last); age > dirKeep || !d.talk && age > dirSyn {
			delete(m.dirs, k)
		}
	}
}

func (m *Meter) setListen(l []proto.Listen) {
	ports := map[uint16]bool{}
	for _, x := range l {
		if x.Proto == "tcp" && x.Port > 0 && x.Port < 65536 {
			ports[uint16(x.Port)] = true
		}
	}
	m.mu.Lock()
	m.heard = ports
	m.mu.Unlock()
}
