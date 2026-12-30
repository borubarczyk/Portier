package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/netsampler/goflow2/v2/decoders/netflow"
	"github.com/netsampler/goflow2/v2/decoders/netflowlegacy"
)

// Router przysyła podsumowanie rozmowy dopiero po jej zakończeniu albo co
// kilka minut. Rozkładamy je więc na tyle sekund, ile rozmowa trwała, żeby
// wykres pokazywał rzeczywistą prędkość, a nie skoki.
const (
	nfTick    = 3 * time.Second
	nfMaxSpan = 5 * time.Minute
	nfMaxPend = 200000
)

type nfRecord struct {
	src, dst netip.Addr
	sp, dp   uint16
	proto    uint8
	bytes    int64 // od src do dst
	back     int64 // od dst do src (tylko rekordy dwukierunkowe)
	dur      time.Duration
	flags    uint8 // flagi TCP zebrane z całego przepływu
	first    bool  // router wie, że zaczął src
	turned   bool  // router wie, że zaczął dst
}

type nfPending struct {
	f        NetFlow
	down, up int64
	ticks    int64
}

type nfSeenKey struct {
	src, dst netip.Addr
	sp, dp   uint16
	bytes    int64
}

type exporter struct {
	ip       string
	tpl      netflow.NetFlowTemplateSystem
	sampling int64
	pending  []nfPending
	seen     map[nfSeenKey]time.Time
	last     time.Time
	packets  int
	records  int
	bad      int
	err      string
	version  string
	live     *NetLive // nil w testach
}

type NetFlowIn struct {
	live *NetLive
	mu   sync.Mutex
	exp  map[string]*exporter
}

func num(b []byte) int64 {
	if len(b) == 0 || len(b) > 8 {
		return 0
	}
	var x [8]byte
	copy(x[8-len(b):], b)
	return int64(binary.BigEndian.Uint64(x[:]) & (1<<63 - 1))
}

func addr(b []byte) netip.Addr {
	a, _ := netip.AddrFromSlice(b)
	return a.Unmap()
}

func fields(v []netflow.DataField) map[uint16][]byte {
	m := make(map[uint16][]byte, len(v))
	for _, f := range v {
		if b, ok := f.Value.([]byte); ok && !f.PenProvided {
			m[f.Type] = b
		}
	}
	return m
}

func ipfixRecord(v []netflow.DataField) (r nfRecord, ok bool) {
	m := fields(v)
	first := func(ids ...uint16) []byte {
		for _, i := range ids {
			if b := m[i]; len(b) > 0 {
				return b
			}
		}
		return nil
	}
	r.src, r.dst = addr(first(8, 27)), addr(first(12, 28))
	if !r.src.IsValid() || !r.dst.IsValid() {
		return r, false
	}
	// po stronie internetu widać adres routera; tu odzyskujemy urządzenie zza NAT
	if x := addr(first(225, 281)); privateAddr(x) && !privateAddr(r.src) {
		r.src = x
	}
	if x := addr(first(226, 282)); privateAddr(x) && !privateAddr(r.dst) {
		r.dst = x
	}
	r.sp, r.dp, r.proto = uint16(num(m[7])), uint16(num(m[11])), uint8(num(m[4]))
	if m[231] != nil || m[232] != nil {
		r.bytes, r.back, r.first = num(m[231]), num(m[232]), m[231] != nil && m[232] != nil
	} else {
		r.bytes = num(first(1, 85, 23))
	}
	r.flags = uint8(num(m[6]))
	switch num(m[239]) { // biflowDirection
	case 1:
		r.first = true
	case 2:
		r.first, r.turned = false, true
	}
	switch {
	case m[152] != nil && m[153] != nil:
		r.dur = time.Duration(num(m[153])-num(m[152])) * time.Millisecond
	case m[150] != nil && m[151] != nil:
		r.dur = time.Duration(num(m[151])-num(m[150])) * time.Second
	case m[21] != nil && m[22] != nil:
		r.dur = time.Duration(num(m[21])-num(m[22])) * time.Millisecond
	}
	return r, r.bytes+r.back > 0
}

func samplingOf(v []netflow.DataField) int64 {
	m := fields(v)
	if n := num(m[34]); n > 0 {
		return n
	}
	if a, b := num(m[305]), num(m[306]); a > 0 {
		return (a + b) / a
	}
	return 0
}

// decode czyta jeden pakiet NetFlow v5, v9 albo IPFIX.
func (e *exporter) decode(b []byte) (out []nfRecord, err error) {
	defer func() { // dane przychodzą z sieci, błąd dekodera nie może zatrzymać serwera
		if x := recover(); x != nil {
			err = fmt.Errorf("uszkodzony pakiet: %v", x)
		}
	}()
	if len(b) < 2 {
		return nil, errors.New("za krótki pakiet")
	}
	if binary.BigEndian.Uint16(b) == 5 {
		e.version = "NetFlow v5"
		var p netflowlegacy.PacketNetFlowV5
		if err := netflowlegacy.DecodeMessageVersion(bytes.NewBuffer(b), &p); err != nil {
			return nil, err
		}
		if n := int64(p.SamplingInterval & 0x3fff); n > 0 {
			e.sampling = n
		}
		v4 := func(x netflowlegacy.IPAddress) netip.Addr {
			return netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)})
		}
		for _, r := range p.Records {
			out = append(out, nfRecord{src: v4(r.SrcAddr), dst: v4(r.DstAddr), sp: r.SrcPort, dp: r.DstPort, proto: r.Proto, flags: r.TCPFlags, bytes: int64(r.DOctets), dur: time.Duration(int32(r.Last-r.First)) * time.Millisecond})
		}
		return out, nil
	}
	var v9 netflow.NFv9Packet
	var ix netflow.IPFIXPacket
	err = netflow.DecodeMessageVersion(bytes.NewBuffer(b), e.tpl, &v9, &ix)
	sets := v9.FlowSets
	if ix.Version == 10 {
		sets, e.version = ix.FlowSets, "IPFIX"
	} else if v9.Version == 9 {
		e.version = "NetFlow v9"
	}
	for _, s := range sets {
		switch x := s.(type) {
		case netflow.DataFlowSet:
			for _, d := range x.Records {
				if r, ok := ipfixRecord(d.Values); ok {
					out = append(out, r)
				}
			}
		case netflow.OptionsDataFlowSet:
			for _, d := range x.Records {
				if n := samplingOf(d.OptionsValues); n > 0 {
					e.sampling = n
				}
			}
		}
	}
	if errors.Is(err, netflow.ErrorTemplateNotFound) {
		err = errors.New("czekam na opis pól od routera, przyśle go w ciągu kilku minut")
	}
	return out, err
}

// fromServer: czy przepływ idzie od serwera do klienta i czy to pewne.
func (e *exporter) fromServer(r nfRecord) (yes, sure bool) {
	switch {
	case r.turned:
		return true, true
	case r.first || r.back > 0:
		return false, true
	case r.proto == 6 && r.flags&0x12 == 0x02: // SYN bez ACK: ktoś zaczął i nie dostał odpowiedzi
		return false, true
	}
	if e.live != nil && r.proto == 6 {
		s, d := e.live.isServer(r.src.String(), int(r.sp)), e.live.isServer(r.dst.String(), int(r.dp))
		if s != d {
			return s, true
		}
	}
	return r.sp < r.dp || r.sp == r.dp && r.dst.Less(r.src), false
}

func (e *exporter) add(r nfRecord, now time.Time) {
	if r.src.IsMulticast() || r.dst.IsMulticast() {
		return
	}
	in, out := privateAddr(r.src), privateAddr(r.dst)
	if !in && !out {
		return // strona internetowa NAT: ta sama rozmowa jest już policzona od strony sieci
	}
	// router potrafi zgłosić tę samą rozmowę na wejściu i na wyjściu
	k := nfSeenKey{r.src, r.dst, r.sp, r.dp, r.bytes}
	if t, dup := e.seen[k]; dup && now.Sub(t) < 5*time.Second {
		return
	}
	if len(e.seen) > nfMaxPend {
		clear(e.seen)
	}
	e.seen[k] = now
	e.records++
	mul := max(1, e.sampling)
	r.bytes, r.back = r.bytes*mul, r.back*mul
	cli, srv, port, toSrv, toCli := r.src, r.dst, r.dp, r.bytes, r.back
	fromSrv, sure := e.fromServer(r)
	if fromSrv {
		cli, srv, port, toSrv, toCli = r.dst, r.src, r.sp, r.back, r.bytes
	}
	p := nfPending{ticks: int64(max(nfTick, min(r.dur, nfMaxSpan)) / nfTick)}
	p.f = NetFlow{In: cli.String(), Out: srv.String(), Port: int(port), Proto: map[uint8]string{6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMP"}[r.proto], Sure: sure}
	p.down, p.up = toCli, toSrv
	p.f.Local = int(r.sp) + int(r.dp) - int(port)
	if privateAddr(srv) && !privateAddr(cli) {
		p.f.In, p.f.Out, p.f.Served, p.down, p.up = p.f.Out, p.f.In, true, toSrv, toCli
		p.f.Local = int(port)
	}
	if len(e.pending) >= nfMaxPend {
		p.ticks = 1
	}
	e.pending = append(e.pending, p)
}

// tick oddaje porcję ruchu przypadającą na kolejne trzy sekundy.
func (e *exporter) tick() *NetSample {
	type key struct {
		in, out, proto string
		port           int
		served         bool
	}
	s := &NetSample{Iface: e.version, Secs: nfTick.Seconds()}
	sum := map[key]*NetFlow{}
	keep := e.pending[:0]
	for _, p := range e.pending {
		d, u := p.down/p.ticks, p.up/p.ticks
		p.down, p.up, p.ticks = p.down-d, p.up-u, p.ticks-1
		k := key{p.f.In, p.f.Out, p.f.Proto, p.f.Port, p.f.Served}
		if sum[k] == nil {
			f := p.f
			sum[k] = &f
		}
		sum[k].Sure = sum[k].Sure || p.f.Sure
		sum[k].Down += d
		sum[k].Up += u
		if !isPrivate(p.f.Out) {
			s.Down += d
			s.Up += u
		}
		if p.ticks > 0 {
			keep = append(keep, p)
		}
	}
	e.pending = keep
	for _, f := range sum {
		s.Flows = append(s.Flows, *f)
	}
	return s
}

func (n *NetFlowIn) packet(ip string, b []byte, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	e := n.exp[ip]
	if e == nil {
		if len(n.exp) >= 20 {
			return
		}
		e = &exporter{ip: ip, live: n.live, tpl: netflow.CreateTemplateSystem(), seen: map[nfSeenKey]time.Time{}}
		n.exp[ip] = e
	}
	rec, err := e.decode(b)
	e.packets++
	e.last, e.err = now, ""
	if err != nil {
		e.bad++
		e.err = err.Error()
	}
	for _, r := range rec {
		e.add(r, now)
	}
}

func (n *NetFlowIn) flush(st *Store, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for ip, e := range n.exp {
		if now.Sub(e.last) > 30*time.Minute {
			delete(n.exp, ip)
			continue
		}
		name, _, _ := st.book.Find(ip)
		if name == "" || strings.HasPrefix(name, "Sieć") {
			name = ip
		}
		name += " (NetFlow)"
		if e.version != "" && e.records > 0 {
			smp := e.tick()
			st.net.Add(name, smp, now)
			st.mu.Lock()
			for a := range st.conns { // maszyny, które same nie mierzą ruchu, np. Windows
				if !st.metered[a] {
					st.creditConns(a, smp, now)
				}
			}
			st.mu.Unlock()
		}
		for k, t := range e.seen {
			if now.Sub(t) > 5*time.Second {
				delete(e.seen, k)
			}
		}
		st.mu.Lock()
		st.agents[name] = &AgentStat{Name: name, OS: "netflow", Last: e.last.UnixMilli()}
		st.sources[name] = &SourceStat{Agent: name, Name: "Ruch z routera", Format: e.version, Lines: e.packets, Known: e.packets - e.bad, Events: e.records, Last: e.last.UnixMilli(), Sample: e.err}
		st.mu.Unlock()
	}
}

func listenNetFlow(ctx context.Context, listen string, st *Store) error {
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	if u, ok := pc.(*net.UDPConn); ok {
		_ = u.SetReadBuffer(4 << 20)
	}
	n := &NetFlowIn{live: st.net, exp: map[string]*exporter{}}
	go func() { <-ctx.Done(); pc.Close() }()
	go func() {
		buf := make([]byte, 65536)
		for {
			c, a, err := pc.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			if ip := cleanIP(a.String()); isPrivate(ip) {
				n.packet(ip, append([]byte(nil), buf[:c]...), time.Now())
			}
		}
	}()
	go func() {
		t := time.NewTicker(nfTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				n.flush(st, now)
			}
		}
	}()
	log.Println("NetFlow (UDP) na", listen)
	return nil
}
