package agent

import (
	"encoding/binary"
	"net/netip"
	"portier/internal/proto"
	"sort"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxPairs  = 50000 // skan portów nie może zapchać pamięci
	maxReport = 300
	maxProbes = 100 // tyle dodatkowych drobnych rozmów w sieci lokalnej, po nich widać skanowanie
	maxNames  = 500
)

type pair struct {
	cli, srv netip.Addr
	port     uint16
	proto    uint8
}

type pairBytes struct {
	toCli, toSrv int64
	local        uint16 // port po naszej stronie
	pid          uint32 // proces, gdy system go podaje
	sure         bool   // kierunek pewny, a nie zgadnięty
}

// Meter sumuje pakiety. Treści nie zapisuje: czyta tylko nagłówki oraz nazwy
// z odpowiedzi DNS i z początku połączeń TLS.
type Meter struct {
	mu       sync.Mutex
	own      map[netip.Addr]bool
	pairs    map[pair]*pairBytes
	names    map[string]string
	dirs     map[connKey]*connDir
	heard    map[uint16]bool // porty TCP, na których słucha ta maszyna
	swept    time.Time
	down, up int64
	since    time.Time
	iface    string
	err      string
}

func NewMeter() *Meter {
	return &Meter{own: map[netip.Addr]bool{}, pairs: map[pair]*pairBytes{}, names: map[string]string{}, dirs: map[connKey]*connDir{}, since: time.Now()}
}

func (m *Meter) setOwn(ips []string) {
	own := map[netip.Addr]bool{}
	for _, s := range ips {
		if a, err := netip.ParseAddr(s); err == nil {
			own[a.Unmap()] = true
		}
	}
	m.mu.Lock()
	m.own = own
	m.mu.Unlock()
}

func (m *Meter) inside(a netip.Addr) bool {
	return m.own[a] || proto.PrivateAddr(a)
}

// packet przyjmuje pakiet od nagłówka IP. b może być ucięty.
func (m *Meter) packet(b []byte) {
	if len(b) < 20 {
		return
	}
	var src, dst netip.Addr
	var size int64
	var proto uint8
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		hl := int(b[0]&15) * 4
		if hl < 20 || len(b) < hl {
			return
		}
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		size, proto = int64(binary.BigEndian.Uint16(b[2:])), b[9]
		if binary.BigEndian.Uint16(b[6:])&0x1fff == 0 { // dalsze fragmenty nie mają portów
			l4 = b[hl:]
		}
	case 6:
		if len(b) < 40 {
			return
		}
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		size, proto, l4 = 40+int64(binary.BigEndian.Uint16(b[4:])), b[6], b[40:]
	default:
		return
	}
	if src.IsMulticast() || dst.IsMulticast() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return
	}
	var sp, dp uint16
	var data []byte
	var flags byte
	if (proto == 6 || proto == 17) && len(l4) >= 8 {
		sp, dp = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
		if proto == 17 {
			data = l4[8:]
		} else if len(l4) >= 20 {
			flags = l4[13]
			if o := int(l4[12]>>4) * 4; o >= 20 && o <= len(l4) {
				data = l4[o:]
			}
		}
	}
	name, nameIPs := "", []string(nil)
	if proto == 17 && sp == 53 {
		name, nameIPs = dnsNames(data)
	} else if proto == 6 && len(data) > 5 && data[0] == 0x16 {
		if name = tlsName(data); name != "" {
			nameIPs = []string{dst.String()}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.names) < maxNames {
		for _, ip := range nameIPs {
			m.names[ip] = name
		}
	}
	if a, b := netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp); proto == 6 {
		switch flags & 0x12 {
		case 0x02: // SYN wysyła ten, kto zaczyna
			m.learn(a, b)
		case 0x12: // SYN z ACK to odpowiedź serwera
			m.learn(b, a)
		default:
			if d := m.dirs[keyOf(a, b)]; d != nil && flags&0x04 == 0 {
				d.talk = true
			}
		}
	}
	m.count(src, dst, sp, dp, proto, size, 0)
}

// count dolicza dane jednej rozmowy. Wywołujący trzyma blokadę.
func (m *Meter) count(src, dst netip.Addr, sp, dp uint16, proto uint8, size int64, pid uint32) {
	k := pair{src, dst, dp, proto}
	toSrv, sure := m.direction(netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp), proto)
	if !toSrv {
		k = pair{dst, src, sp, proto}
	}
	switch in, out := m.inside(dst), m.inside(src); {
	case in && !out, in && out && m.own[dst]:
		m.down += size
	case out && !in, in && out && m.own[src]:
		m.up += size
	}
	p := m.pairs[k]
	if p == nil {
		if len(m.pairs) >= maxPairs {
			return
		}
		p = &pairBytes{}
		m.pairs[k] = p
	}
	if pid > 0 {
		p.pid = pid
	}
	p.sure = p.sure || sure
	if m.own[src] {
		p.local = sp
	} else if m.own[dst] {
		p.local = dp
	}
	if toSrv {
		p.toSrv += size
	} else {
		p.toCli += size
	}
}

// sample oddaje to, co zebrano od poprzedniego wywołania, i zaczyna od zera.
func (m *Meter) sample(now time.Time) *proto.NetSample {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.iface == "" && m.err == "" {
		return nil
	}
	m.forget(now)
	s := &proto.NetSample{Iface: m.iface, Secs: now.Sub(m.since).Seconds(), Down: m.down, Up: m.up, Names: m.names, Error: m.err}
	names := map[uint32]string{}
	for _, v := range m.pairs {
		if v.pid > 0 {
			names = pidNames()
			break
		}
	}
	for k, v := range m.pairs {
		f := proto.NetFlow{In: k.cli.String(), Out: k.srv.String(), Port: int(k.port), Proto: map[uint8]string{6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMP"}[k.proto], Down: v.toCli, Up: v.toSrv, Sure: v.sure}
		if m.inside(k.srv) && !m.inside(k.cli) {
			f.In, f.Out, f.Served, f.Down, f.Up = f.Out, f.In, true, v.toSrv, v.toCli
		}
		if a := k.cli; f.Served && m.own[k.srv] || !f.Served && m.own[a] {
			f.Local = int(v.local)
			f.Proc = names[v.pid]
		}
		s.Flows = append(s.Flows, f)
	}
	sort.Slice(s.Flows, func(a, b int) bool { return s.Flows[a].Down+s.Flows[a].Up > s.Flows[b].Down+s.Flows[b].Up })
	if len(s.Flows) > maxReport {
		out, n := s.Flows[:maxReport:maxReport], 0
		for _, f := range s.Flows[maxReport:] {
			if n < maxProbes && f.Proto == "TCP" && proto.IsPrivate(f.In) && proto.IsPrivate(f.Out) {
				out = append(out, f)
				n++
			}
		}
		s.Flows = out
	}
	m.pairs, m.names, m.down, m.up, m.since = map[pair]*pairBytes{}, map[string]string{}, 0, 0, now
	return s
}

// dnsNames: o jaką nazwę pytano i jakie adresy przyszły w odpowiedzi.
func dnsNames(b []byte) (string, []string) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || !h.Response {
		return "", nil
	}
	q, err := p.Question()
	if err != nil {
		return "", nil
	}
	name := proto.CleanDomain(q.Name.String())
	if name == "" || p.SkipAllQuestions() != nil {
		return "", nil
	}
	var ips []string
	for {
		r, err := p.Answer()
		if err != nil {
			break
		}
		switch x := r.Body.(type) {
		case *dnsmessage.AResource:
			ips = append(ips, netip.AddrFrom4(x.A).String())
		case *dnsmessage.AAAAResource:
			ips = append(ips, netip.AddrFrom16(x.AAAA).String())
		}
	}
	return name, ips
}

// tlsName czyta nazwę serwera (SNI) z pierwszego pakietu połączenia TLS.
func tlsName(b []byte) string {
	skip := func(n int) bool {
		if n > len(b) {
			return false
		}
		b = b[n:]
		return true
	}
	if len(b) < 6 || b[5] != 1 || !skip(5+4+2+32) || len(b) < 1 || !skip(1+int(b[0])) {
		return ""
	}
	if len(b) < 2 || !skip(2+int(binary.BigEndian.Uint16(b))) || len(b) < 1 || !skip(1+int(b[0])) || !skip(2) {
		return ""
	}
	for len(b) >= 4 {
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if !skip(4) {
			return ""
		}
		if typ == 0 {
			if n < 5 || len(b) < n {
				return ""
			}
			l := int(binary.BigEndian.Uint16(b[3:]))
			if b[2] != 0 || 5+l > n {
				return ""
			}
			return proto.CleanDomain(string(b[5 : 5+l]))
		}
		if !skip(n) {
			return ""
		}
	}
	return ""
}
