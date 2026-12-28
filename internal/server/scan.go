package server

import (
	"fmt"
	"slices"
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
		h.last, h.bytes = now.UnixMilli(), h.bytes+max(f.Down, 0)+max(f.Up, 0)
	}
}

type scanFound struct {
	cli, kind, target string
	n, port           int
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
				out = append(out, f)
			}
		}
		best("porty", scanPorts)
		best("sieć", scanHosts)
		best("internet", scanOut)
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
		al = append(al, a)
	}
	s.raise(al...)
}
