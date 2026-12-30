package server

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// Wykrywanie skanowania: jedno urządzenie z Twojej sieci w krótkim czasie
// zagląda do wielu portów albo wielu adresów i prawie nic nie przesyła.

const (
	scanSpan   = 10 * time.Minute
	scanPorts  = 20    // różnych portów na jednym urządzeniu
	scanHosts  = 15    // urządzeń w sieci na tym samym porcie
	scanOut    = 50    // adresów w internecie na porcie, którego używają robaki
	scanTiny   = 6000  // bajtów na cel; prawdziwa rozmowa przesyła więcej
	scanTop    = 20000 // wyższe porty losują sobie zwykłe połączenia
	scanSource = 5000  // celów na jedno urządzenie
)

// Usługi, których szukają zainfekowane urządzenia.
var wormPorts = []int{22, 23, 445, 1433, 2323, 3306, 3389, 5555, 5900, 6379, 7547, 8291}

type scanTarget struct {
	ip   string
	port int
}

type scanHit struct {
	local int    // port po stronie źródła
	proc  string // program, gdy agent go podał
	sure  bool
	last  int64
	bytes int64
}

type scanWatch struct {
	mu   sync.Mutex
	seen map[string]map[scanTarget]*scanHit
}

func (w *scanWatch) see(flows []NetFlow, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen == nil {
		w.seen = map[string]map[scanTarget]*scanHit{}
	}
	for _, f := range flows {
		if f.Proto != "TCP" || f.Port < 1 {
			continue
		}
		cli, srv := f.In, f.Out
		if f.Served {
			cli, srv = srv, cli
		}
		if cli == "" || srv == "" || cli == srv || !isPrivate(cli) {
			continue
		}
		if lan := isPrivate(srv); lan && f.Port >= scanTop || !lan && !slices.Contains(wormPorts, f.Port) {
			continue
		}
		m := w.seen[cli]
		if m == nil {
			if len(w.seen) >= 5000 {
				continue
			}
			m = map[scanTarget]*scanHit{}
			w.seen[cli] = m
		}
		t := scanTarget{srv, f.Port}
		h := m[t]
		if h == nil {
			if len(m) >= scanSource {
				continue
			}
			h = &scanHit{}
			m[t] = h
		}
		h.sure = h.sure || f.Sure
		if !f.Served {
			h.local, h.proc = f.Local, orHost(clip(f.Proc, 60), h.proc)
		}
		h.last, h.bytes = now.UnixMilli(), h.bytes+max(f.Down, 0)+max(f.Up, 0)
	}
}

type scanFound struct {
	cli, kind, target string
	n, port           int
	ports             []int // sprawdzane porty, rosnąco
	local             int   // wspólny port źródłowy, 0 = różne lub nieznane
	proc              string
	ips               []string // sprawdzane adresy
}

func (w *scanWatch) find(now time.Time) (out []scanFound) {
	w.mu.Lock()
	defer w.mu.Unlock()
	cut := now.Add(-scanSpan).UnixMilli()
	for cli, m := range w.seen {
		ports, hosts, far := map[string]int{}, map[int]int{}, map[int]int{}
		for t, h := range m {
			switch {
			case h.last < cut:
				delete(m, t)
			case h.bytes > scanTiny:
			case !isPrivate(t.ip):
				far[t.port]++
			default:
				ports[t.ip]++
				hosts[t.port]++
			}
		}
		if len(m) == 0 {
			delete(w.seen, cli)
			continue
		}
		best := func(kind string, least int) {
			f := scanFound{cli: cli, kind: kind}
			switch kind {
			case "porty":
				for ip, n := range ports {
					if n >= least && mixedUp(m, ip) {
						continue
					}
					if n > f.n || n == f.n && ip < f.target {
						f.n, f.target = n, ip
					}
				}
			default:
				l := hosts
				if kind == "internet" {
					l = far
				}
				for p, n := range l {
					if n > f.n || n == f.n && p < f.port {
						f.n, f.port = n, p
					}
				}
			}
			if f.n >= least {
				f.trace(m)
				out = append(out, f)
			}
		}
		best("porty", scanPorts)
		best("sieć", scanHosts)
		best("internet", scanOut)
	}
	return out
}

// mixedUp: jeden port po stronie „skanującego”, a po drugiej same wysokie. Tak
// samo wygląda klient, który łączy się w kółko z jedną usługą, gdy pomylono
// strony. Bez pewności, kto zaczął, nie alarmujemy.
func mixedUp(m map[scanTarget]*scanHit, ip string) bool {
	local, first := 0, true
	for t, h := range m {
		if t.ip != ip || h.bytes > scanTiny {
			continue
		}
		if h.sure || t.port < 1024 || !first && h.local != local {
			return false
		}
		local, first = h.local, false
	}
	return true
}

// trace zbiera szczegóły, po których można znaleźć przyczynę.
func (f *scanFound) trace(m map[scanTarget]*scanHit) {
	first := true
	for t, h := range m {
		if h.bytes > scanTiny || f.kind == "porty" && t.ip != f.target || f.kind != "porty" && (t.port != f.port || isPrivate(t.ip) != (f.kind == "sieć")) {
			continue
		}
		if f.kind == "porty" {
			f.ports = append(f.ports, t.port)
		} else {
			f.ips = append(f.ips, t.ip)
		}
		if h.proc != "" {
			f.proc = h.proc
		}
		if first {
			f.local, first = h.local, false
		} else if f.local != h.local {
			f.local = 0
		}
	}
	slices.Sort(f.ports)
	slices.Sort(f.ips)
}

// clue: porty, program i port źródłowy, jeśli je znamy.
func (s *Store) clue(f *scanFound) string {
	const most = 12
	out := ""
	if len(f.ports) > 0 {
		var l []string
		for _, p := range f.ports[:min(len(f.ports), most)] {
			l = append(l, fmt.Sprint(p))
		}
		if len(f.ports) > most {
			l = append(l, "…")
		}
		out += " Porty: " + strings.Join(l, ", ") + "."
	} else if len(f.ips) > 0 {
		l := slices.Clone(f.ips[:min(len(f.ips), 5)])
		if len(f.ips) > 5 {
			l = append(l, "…")
		}
		out += " Adresy: " + strings.Join(l, ", ") + "."
	}
	if f.proc == "" {
		s.mu.Lock()
		for a, ips := range s.agentIPs {
			if !ips[f.cli] {
				continue
			}
			for _, c := range s.conns[a] {
				if c.Dir == "out" && (f.kind == "porty" && c.IP == f.target && slices.Contains(f.ports, c.Port) || f.kind != "porty" && c.Port == f.port && slices.Contains(f.ips, c.IP)) {
					f.proc = orHost(c.Who(), f.proc)
				}
			}
		}
		s.mu.Unlock()
	}
	if f.proc != "" {
		out += " Program: " + f.proc + "."
	}
	if f.local > 0 {
		out += fmt.Sprintf(" Port źródłowy: %d.", f.local)
	}
	return out
}

func (s *Store) scans(now time.Time) {
	var al []*Alert
	for _, f := range s.net.scan.find(now) {
		name := func(ip string) string {
			if n, _, _ := s.book.Find(ip); n != "" && n != "Sieć lokalna" && n != "Sieć lokalna lub Docker" {
				return n + " (" + ip + ")"
			}
			return ip
		}
		a := &Alert{Ts: now.UnixMilli(), Key: ownAlert + "scan|" + f.cli + "|" + f.kind + "|" + now.Format("2006-01-02"), IP: f.cli, Sev: 2}
		switch f.kind {
		case "porty":
			a.Title = "Skanowanie portów w Twojej sieci"
			a.Text = fmt.Sprintf("Z %s sprawdzano %d różnych portów na %s w ciągu 10 minut. Tak wygląda szukanie słabych punktów, ale robi to też np. Nmap albo program do monitoringu.", name(f.cli), f.n, name(f.target))
		case "sieć":
			a.Title = "Ktoś rozgląda się po Twojej sieci"
			a.Text = fmt.Sprintf("Z %s sprawdzano %d urządzeń, każde na porcie %d, w ciągu 10 minut. Tak zachowuje się intruz albo wirus, ale też np. program do monitoringu.", name(f.cli), f.n, f.port)
		default:
			a.Sev, a.Title = 3, "Urządzenie skanuje internet"
			a.Text = fmt.Sprintf("Z %s sprawdzano %d adresów w internecie, każdy na porcie %d, w ciągu 10 minut. Zwykle oznacza to zainfekowane urządzenie.", name(f.cli), f.n, f.port)
		}
		a.Text += s.clue(&f)
		al = append(al, a)
	}
	s.raise(al...)
}
