package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Nazwy komputerów z wybranych serwerów DNS, np. z kontrolera domeny. To samo
// co „nslookup ADRES SERWER”. Sam z siebie Portier pyta tylko o adresy z sieci
// lokalnej, żeby pytania o obcych nie wychodziły do internetu.

const (
	rdnsKey   = "cfg|dns"
	rdnsMax   = 5
	rdnsAgain = time.Hour // nazwy zmieniają się razem z DHCP
	rdnsBatch = 60        // tyle adresów na minutę
)

type rdnsServer struct {
	Addr  string `json:"addr"`
	State string `json:"state"`
	OK    bool   `json:"ok"`
	Names int    `json:"names"` // ile nazw podał
	Blank bool   `json:"blank"` // odpowiada, ale nie zna żadnej nazwy
	asked int    // odpowiedzi „nie znam”
}

type rdnsName struct {
	Name   string
	Server string
	at     time.Time
}

type RDNS struct {
	mu      sync.Mutex
	st      *Store
	servers []rdnsServer
	names   map[string]rdnsName // także puste: pytaliśmy i nikt nie zna
	ask     func(ctx context.Context, server, ip string) (string, error)
}

func NewRDNS(st *Store) *RDNS {
	d := &RDNS{st: st, names: map[string]rdnsName{}, ask: askPTR}
	var l []string
	_ = json.Unmarshal([]byte(st.getKV(rdnsKey)), &l)
	for _, a := range l {
		d.servers = append(d.servers, rdnsServer{Addr: a, State: "Jeszcze nie pytany"})
	}
	return d
}

func cleanDNSAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			return "", errors.New("podaj adres IP serwera DNS, np. 192.168.1.10")
		}
		ap = netip.AddrPortFrom(a, 53)
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if a := ap.Addr(); !a.IsLoopback() && !privateAddr(a) {
		return "", errors.New("podaj serwer DNS ze swojej sieci; publiczny nie zna nazw Twoich komputerów")
	}
	if ap.Port() == 53 {
		return ap.Addr().String(), nil
	}
	return ap.String(), nil
}

var errNoName = errors.New("nie zna nazwy tego adresu")

func arpa(ip string) (dnsmessage.Name, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return dnsmessage.Name{}, err
	}
	var b strings.Builder
	l := a.AsSlice()
	for i := len(l) - 1; i >= 0; i-- {
		if a.Is4() {
			fmt.Fprintf(&b, "%d.", l[i])
		} else {
			fmt.Fprintf(&b, "%x.%x.", l[i]&15, l[i]>>4)
		}
	}
	return dnsmessage.NewName(b.String() + map[bool]string{true: "in-addr.arpa.", false: "ip6.arpa."}[a.Is4()])
}

// askPTR pyta dokładnie ten serwer. Funkcje z biblioteki standardowej zaglądają
// najpierw do pliku hosts, więc mogłyby odpowiedzieć zamiast niego.
func askPTR(ctx context.Context, server, ip string) (string, error) {
	silent := errors.New("nie odpowiada")
	name, err := arpa(ip)
	if err != nil {
		return "", errors.New("to nie jest adres IP")
	}
	to := server
	if _, err := netip.ParseAddrPort(server); err != nil {
		to = net.JoinHostPort(server, "53")
	}
	id := uint16(rand.Uint32())
	ask := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}}}
	q, err := ask.Pack()
	if err != nil {
		return "", err
	}
	b := make([]byte, 4096)
	for range 2 { // pakiet UDP może zginąć
		c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", to)
		if err != nil {
			return "", silent
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		n := 0
		if _, err = c.Write(q); err == nil {
			n, err = c.Read(b)
		}
		c.Close()
		var m dnsmessage.Message
		if err != nil || m.Unpack(b[:n]) != nil || m.ID != id || !m.Response {
			continue
		}
		switch m.RCode {
		case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
		case dnsmessage.RCodeRefused:
			return "", errors.New("odmawia odpowiedzi temu serwerowi")
		default:
			return "", errNoName // np. brak strefy i brak dokąd zapytać dalej
		}
		for _, a := range m.Answers {
			if p, ok := a.Body.(*dnsmessage.PTRResource); ok {
				if n := cleanDomain(p.PTR.String()); n != "" {
					return n, nil
				}
			}
		}
		return "", errNoName
	}
	return "", silent
}

// lookup pyta serwery po kolei i kończy na pierwszym, który zna nazwę.
func (d *RDNS) lookup(ctx context.Context, ip string) (name, server string) {
	d.mu.Lock()
	l := append([]rdnsServer{}, d.servers...)
	d.mu.Unlock()
	for _, s := range l {
		n, err := d.ask(ctx, s.Addr, ip)
		if ctx.Err() != nil {
			return "", ""
		}
		d.mu.Lock()
		for i := range d.servers {
			if x := &d.servers[i]; x.Addr == s.Addr {
				x.OK, x.State = err == nil || errors.Is(err, errNoName), "Działa"
				if errors.Is(err, errNoName) {
					x.asked++
				}
				if !x.OK {
					x.State = titleCase(err.Error())
				}
			}
		}
		d.mu.Unlock()
		if err == nil {
			return n, s.Addr
		}
	}
	return "", ""
}

func (d *RDNS) wanted(now time.Time) []string {
	since := now.Add(-24 * time.Hour).UnixMilli()
	seen := map[string]bool{}
	add := func(ip string, last int64) {
		if a, err := netip.ParseAddr(ip); err == nil && last >= since && !a.IsLoopback() && !a.IsLinkLocalUnicast() && privateAddr(a) {
			seen[ip] = true
		}
	}
	d.st.mu.Lock()
	for ip, i := range d.st.ips {
		add(ip, i.Last)
	}
	for _, m := range d.st.conns {
		for _, c := range m {
			add(c.IP, c.Last)
		}
	}
	d.st.mu.Unlock()
	if rows, err := d.st.db.Query(`SELECT ip,last FROM devices WHERE ip!='' UNION SELECT DISTINCT client,MAX(hour)+3600000 FROM dns GROUP BY client`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var ip string
			var last int64
			if rows.Scan(&ip, &last) == nil {
				add(ip, last)
			}
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for ip := range seen {
		if now.Sub(d.names[ip].at) > rdnsAgain {
			out = append(out, ip)
		}
	}
	sort.Slice(out, func(a, b int) bool { return d.names[out[a]].at.Before(d.names[out[b]].at) })
	return out[:min(len(out), rdnsBatch)]
}

func (d *RDNS) round(ctx context.Context, now time.Time) {
	d.mu.Lock()
	on := len(d.servers) > 0
	d.mu.Unlock()
	if !on {
		return
	}
	var wg sync.WaitGroup
	slots := make(chan bool, 4)
	for _, ip := range d.wanted(now) {
		wg.Add(1)
		slots <- true
		go func() {
			defer func() { <-slots; wg.Done() }()
			n, s := d.lookup(ctx, ip)
			if ctx.Err() == nil {
				d.remember(ip, n, s, now)
			}
		}()
	}
	wg.Wait()
}

func (d *RDNS) remember(ip, name, server string, now time.Time) {
	d.mu.Lock()
	d.names[ip] = rdnsName{name, server, now}
	d.mu.Unlock()
	short, _, _ := strings.Cut(name, ".")
	d.st.book.SetDNS(ip, short)
}

func (d *RDNS) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
			d.round(ctx, time.Now())
		}
	}
}

func (d *RDNS) name(ip string) map[string]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if x := d.names[ip]; x.Name != "" {
		return map[string]string{"name": x.Name, "server": x.Server}
	}
	return nil
}

func (d *RDNS) view() map[string]any {
	d.mu.Lock()
	l := append([]rdnsServer{}, d.servers...)
	n := map[string]int{}
	for _, x := range d.names {
		if x.Name != "" {
			n[x.Server]++
		}
	}
	d.mu.Unlock()
	have := map[string]bool{}
	for i := range l {
		l[i].Names = n[l[i].Addr]
		if l[i].Blank = l[i].OK && l[i].Names == 0 && l[i].asked >= 3; l[i].Blank {
			l[i].State = "Odpowiada, ale nie zna żadnej nazwy. Zwykle brakuje strefy wyszukiwania wstecznego"
		}
		have[l[i].Addr] = true
	}
	return map[string]any{"servers": l, "found": d.found(have)}
}

// found podpowiada serwery DNS, które widać na maszynach z agentem.
func (d *RDNS) found(have map[string]bool) []map[string]string {
	out := []map[string]string{}
	rows, err := d.st.db.Query(`SELECT DISTINCT agent,proc,container FROM ports WHERE port=53 AND gone=0 ORDER BY agent`)
	if err != nil {
		return out
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var agent, proc, box string
		if rows.Scan(&agent, &proc, &box) != nil || proc == "systemd-resolve" || proc == "dnsmasq" && box == "" {
			continue // pamięć podręczna systemu albo sieć maszyn wirtualnych, a nie serwer dla innych
		}
		d.st.mu.Lock()
		a := lanIP(d.st.agentIPs[agent])
		d.st.mu.Unlock()
		if a.IsValid() && !have[a.String()] && !seen[a.String()] {
			seen[a.String()] = true
			out = append(out, map[string]string{"addr": a.String(), "agent": agent, "who": orHost(box, proc)})
		}
	}
	return out
}

func (d *RDNS) save(l []rdnsServer) error {
	a := []string{}
	for _, s := range l {
		a = append(a, s.Addr)
	}
	b, _ := json.Marshal(a)
	if err := d.st.setKV(rdnsKey, string(b)); err != nil {
		return err
	}
	d.servers = l
	for ip, x := range d.names { // przy zmianie kolejności pytamy od nowa
		x.at = time.Time{}
		d.names[ip] = x
	}
	return nil
}

// Add sprawdza serwer pytaniem o jego własny adres i kilka znanych.
func (d *RDNS) Add(ctx context.Context, raw string) (warning string, err error) {
	addr, err := cleanDNSAddr(raw)
	if err != nil {
		return "", err
	}
	host := addr
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		host = ap.Addr().String()
	}
	try := append([]string{host}, d.wanted(time.Now().Add(rdnsAgain))...)
	known, asked := 0, 0
	for _, ip := range try[:min(len(try), 6)] {
		_, err := d.ask(ctx, addr, ip)
		if err != nil && !errors.Is(err, errNoName) {
			if asked == 0 {
				if strings.Contains(err.Error(), "odmawia") {
					return "", errors.New("serwer DNS odmawia odpowiedzi Portierowi.\nZezwól w nim na zapytania z adresu serwera, na którym działa Portier")
				}
				return "", errors.New("serwer DNS nie odpowiada pod tym adresem.\nSprawdź adres i czy zapora przepuszcza port 53 (UDP) z serwera, na którym działa Portier")
			}
			continue
		}
		asked++
		if err == nil {
			known++
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, s := range d.servers {
		if s.Addr == addr {
			return "", errors.New("ten serwer jest już na liście")
		}
	}
	if len(d.servers) >= rdnsMax {
		return "", errors.New("wystarczy pięć serwerów")
	}
	if known == 0 {
		warning = "Serwer odpowiada, ale nie zna nazwy żadnego ze sprawdzonych adresów. Na kontrolerze domeny brakuje pewnie strefy wyszukiwania wstecznego, zobacz instrukcję niżej."
	}
	return warning, d.save(append(append([]rdnsServer{}, d.servers...), rdnsServer{Addr: addr, State: "Działa", OK: true}))
}

// Change usuwa serwer albo przesuwa go o jedno miejsce wyżej.
func (d *RDNS) Change(addr string, up bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	l := append([]rdnsServer{}, d.servers...)
	for i := range l {
		if l[i].Addr != addr {
			continue
		}
		if !up {
			l = append(l[:i], l[i+1:]...)
			for ip, x := range d.names {
				if x.Server == addr {
					d.names[ip] = rdnsName{}
					d.st.book.SetDNS(ip, "")
				}
			}
		} else if i > 0 {
			l[i-1], l[i] = l[i], l[i-1]
		}
		return d.save(l)
	}
	return errors.New("tego serwera nie ma na liście")
}

type rdnsAnswer struct {
	Server string `json:"server"`
	Name   string `json:"name"`
	Err    string `json:"err"`
}

// Ask pyta wszystkie serwery o jeden adres, na wyraźną prośbę także o obcy.
func (d *RDNS) Ask(ctx context.Context, raw string) ([]rdnsAnswer, error) {
	ip := cleanIP(raw)
	if ip == "" {
		return nil, errors.New("to nie jest adres IP")
	}
	d.mu.Lock()
	l := append([]rdnsServer{}, d.servers...)
	d.mu.Unlock()
	if len(l) == 0 {
		return nil, errors.New("najpierw dodaj serwer DNS w Ustawieniach, w sekcji Integracje")
	}
	out := make([]rdnsAnswer, len(l))
	first := true
	for i, s := range l {
		n, err := d.ask(ctx, s.Addr, ip)
		out[i] = rdnsAnswer{Server: s.Addr, Name: n}
		if err != nil {
			out[i].Err = err.Error()
		} else if first && isPrivate(ip) {
			first = false
			d.remember(ip, n, s.Addr, time.Now())
		}
	}
	return out, nil
}
