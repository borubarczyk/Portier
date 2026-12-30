package server

import (
	"context"
	"math"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type agentNet struct {
	iface, err string
	last       time.Time
	series     [][3]float64 // czas (ms), pobieranie, wysyłanie w bitach na sekundę
	flows      map[string]*liveFlow
}

type liveFlow struct {
	NetFlow
	bps  float64
	last time.Time
}

// NetLive trzyma ostatnie minuty ruchu każdej maszyny; zużycie godzinowe idzie do bazy.
type NetLive struct {
	mu      sync.Mutex
	agents  map[string]*agentNet
	names   map[string]string
	use     map[useKey]*useVal
	trimmer flowTrim
	scan    scanWatch
	serves  atomic.Pointer[map[svc]bool] // usługi na maszynach z agentem
	socks   map[string]map[int]sockSeen  // adres → port UDP → program
	progs   map[progKey]*progUse
	local   map[[2]string]int // para adresów → ostatni port po naszej stronie
}

type useKey struct {
	hour            int64
	agent, in, peer string
	port            int
	served          bool
}

type useVal struct {
	down, up int64
	name     string
}

const netPoints = 200

// Każda maszyna ma osobne wiersze, bo dwóch agentów może widzieć ten sam ruch.
const netSchema = `DROP TABLE IF EXISTS netuse;
CREATE TABLE IF NOT EXISTS netflow(hour INTEGER, agent TEXT, inip TEXT, peer TEXT, port INTEGER, served INTEGER, name TEXT, down INTEGER, up INTEGER, PRIMARY KEY(hour,agent,inip,peer,port,served)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS nf_in ON netflow(inip,hour);
CREATE INDEX IF NOT EXISTS nf_peer ON netflow(peer,hour);`

func NewNetLive() *NetLive {
	return &NetLive{agents: map[string]*agentNet{}, names: map[string]string{}, use: map[useKey]*useVal{}, local: map[[2]string]int{}, socks: map[string]map[int]sockSeen{}, progs: map[progKey]*progUse{}}
}

func (n *NetLive) Add(agent string, s *NetSample, now time.Time) {
	s.Flows = n.orient(s.Flows)
	n.scan.see(s.Flows, now)
	n.mu.Lock()
	defer n.mu.Unlock()
	a := n.agents[agent]
	if a == nil {
		a = &agentNet{flows: map[string]*liveFlow{}}
		n.agents[agent] = a
	}
	a.iface, a.err, a.last = s.Iface, clip(s.Error, 200), now
	if len(n.names) > 20000 {
		clear(n.names)
	}
	for ip, d := range s.Names {
		if ip, d = cleanIP(ip), cleanDomain(d); ip != "" && d != "" {
			n.names[ip] = d
		}
	}
	if s.Secs < 0.5 || s.Error != "" {
		return
	}
	a.series = append(a.series, [3]float64{float64(now.UnixMilli()), float64(s.Down) * 8 / s.Secs, float64(s.Up) * 8 / s.Secs})
	if len(a.series) > netPoints {
		a.series = a.series[len(a.series)-netPoints:]
	}
	hour := now.Truncate(time.Hour).UnixMilli()
	for _, x := range a.flows {
		x.bps = 0
	}
	for _, f := range s.Flows {
		f.In, f.Out = cleanIP(f.In), cleanIP(f.Out)
		if f.In == "" || f.Out == "" || f.Down < 0 || f.Up < 0 {
			continue
		}
		k := f.In + "|" + f.Out + "|" + f.Proto + "|" + portName(f.Port)
		a.flows[k] = &liveFlow{f, float64(f.Down+f.Up) * 8 / s.Secs, now}
		if f.Local > 0 {
			if len(n.local) > 20000 {
				clear(n.local)
			}
			n.local[[2]string{f.In, f.Out}] = f.Local
		}
		n.creditProg(&f, now)
		u := useKey{hour, agent, f.In, f.Out, f.Port, f.Served}
		if n.use[u] == nil {
			n.use[u] = &useVal{}
		}
		n.use[u].down += f.Down
		n.use[u].up += f.Up
		if d := n.names[f.Out]; d != "" {
			n.use[u].name = d
		}
	}
	for k, x := range a.flows {
		if now.Sub(x.last) > 15*time.Second {
			delete(a.flows, k)
		}
	}
}

// Save dopisuje zużycie do bazy i sprząta historię starszą niż before.
func (n *NetLive) Save(st *Store, before int64) error {
	n.mu.Lock()
	use := n.use
	n.use = map[useKey]*useVal{}
	n.mu.Unlock()
	use = foldBatch(use)
	err := func() error {
		tx, err := st.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for k, v := range use {
			if _, err := tx.Exec(`INSERT INTO netflow VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET down=down+excluded.down, up=up+excluded.up, name=CASE WHEN excluded.name!='' THEN excluded.name ELSE name END`, k.hour, k.agent, k.in, k.peer, k.port, k.served, v.name, v.down, v.up); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DELETE FROM netflow WHERE hour<?`, before); err != nil {
			return err
		}
		return tx.Commit()
	}()
	if err != nil { // nic nie ginie, spróbujemy przy następnym zapisie
		n.mu.Lock()
		for k, v := range use {
			if o := n.use[k]; o != nil {
				o.down += v.down
				o.up += v.up
			} else {
				n.use[k] = v
			}
		}
		n.mu.Unlock()
		return err
	}
	if err := n.saveProgs(st, time.Now()); err != nil {
		return err
	}
	return n.trim(st, time.Now())
}

func (n *NetLive) SetNames(m map[string]string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.names) > 20000 {
		clear(n.names)
	}
	for ip, d := range m {
		n.names[ip] = d
	}
}

func (n *NetLive) domain(ip string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.names[ip]
}

var appPorts = map[int]string{22: "SSH", 53: "DNS", 80: "WWW", 123: "Czas (NTP)", 443: "WWW", 445: "Udziały Windows", 853: "DNS", 993: "Poczta", 3389: "RDP", 5514: "Syslog", 8099: "Portier", 32400: "Plex", 51820: "WireGuard", 1194: "OpenVPN"}

func (s *Server) netState(r *http.Request) (any, error) {
	n := s.st.net
	want := r.URL.Query().Get("agent")
	now := time.Now()
	n.mu.Lock()
	var names []string
	best := -1.0
	pick := ""
	for name, a := range n.agents {
		if now.Sub(a.last) > time.Minute {
			continue
		}
		names = append(names, name)
		if c := len(a.series); c > 0 { // domyślnie router, a bez niego maszyna z największym ruchem
			v := a.series[c-1][1] + a.series[c-1][2]
			if strings.HasSuffix(name, "(NetFlow)") { // router widzi całą sieć, więc ma pierwszeństwo
				v += 1e15
			}
			if v > best {
				best, pick = v, name
			}
		} else if pick == "" {
			pick = name
		}
	}
	sort.Strings(names)
	for _, x := range names {
		if x == want {
			pick = want
		}
	}
	out := map[string]any{"agents": names, "agent": pick, "error": "", "iface": "", "series": [][3]float64{}}
	if a := n.agents[pick]; a != nil {
		out["error"], out["iface"], out["series"] = a.err, a.iface, append([][3]float64{}, a.series...)
	}
	n.mu.Unlock()
	out["router"] = s.st.routerState(now)
	use, err := s.usage(since(r))
	out["usage"] = use
	return out, err
}

// routerState mówi, czy jest już pomiar całej sieci: none (nic nie przyszło),
// waiting (przychodzą pakiety, ale jeszcze bez danych), silent albo live.
func (s *Store) routerState(now time.Time) map[string]any {
	s.mu.Lock()
	var x *SourceStat
	for _, y := range s.sources {
		if y.Name == "Ruch z routera" && (x == nil || y.Last > x.Last) {
			x = y
		}
	}
	out := map[string]any{"state": "none", "last": int64(0), "packets": 0, "note": ""}
	name := ""
	if x != nil {
		name = x.Agent
		out["last"], out["packets"], out["note"], out["name"] = x.Last, x.Lines, x.Sample, name
	}
	s.mu.Unlock()
	if x == nil {
		return out
	}
	s.net.mu.Lock()
	_, has := s.net.agents[name]
	s.net.mu.Unlock()
	switch {
	case now.Sub(time.UnixMilli(out["last"].(int64))) > 10*time.Minute:
		out["state"] = "silent"
	case has:
		out["state"] = "live"
	default:
		out["state"] = "waiting"
	}
	return out
}

// label: nazwa z książki, a gdy jej nie ma, domena widziana w DNS lub TLS.
func (s *Server) label(ip string) string {
	name, _, _ := s.book.Find(ip)
	if name == "" {
		return s.st.net.domain(ip)
	}
	if strings.HasPrefix(name, "Sieć lokalna") { // nazwa zastępcza, adres mówi więcej
		return ""
	}
	return name
}

type usageRow struct {
	IP   string `json:"ip"`
	Name string `json:"name"`
	Down int64  `json:"down"`
	Up   int64  `json:"up"`
}

func (s *Server) usage(from int64) ([]usageRow, error) {
	return s.usageBetween(from-3600000, math.MaxInt64)
}

func (s *Server) usageBetween(from, to int64) ([]usageRow, error) {
	rows, err := s.st.db.Query(`SELECT inip,MAX(d),MAX(u) FROM (SELECT inip,agent,SUM(down) d,SUM(up) u FROM netflow WHERE hour>=? AND hour<? GROUP BY inip,agent) GROUP BY inip ORDER BY MAX(d+u) DESC LIMIT 30`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []usageRow{}
	for rows.Next() {
		var u usageRow
		if err := rows.Scan(&u.IP, &u.Down, &u.Up); err != nil {
			return nil, err
		}
		u.Name = s.label(u.IP)
		out = append(out, u)
	}
	return out, rows.Err()
}

// demo udaje ruch w sieci.
func (n *NetLive) demo(ctx context.Context) {
	down, up := 40e6, 8e6
	fl := []NetFlow{{In: "192.168.1.20", Out: "192.0.2.15", Port: 443, Proto: "TCP"}, {In: "192.168.1.31", Out: "203.0.113.24", Port: 32400, Proto: "TCP", Served: true}, {In: "192.168.1.31", Out: "203.0.113.77", Port: 51413, Proto: "UDP"}, {In: "192.168.1.31", Out: "198.51.100.4", Port: 22, Proto: "TCP", Served: true}, {In: "192.168.1.20", Out: "192.168.1.31", Port: 445, Proto: "TCP"}, {In: "192.168.1.20", Out: "198.51.100.33", Port: 443, Proto: "TCP"}, {In: "192.168.1.31", Out: "192.0.2.80", Port: 443, Proto: "TCP"}, {In: "192.168.1.31", Out: "198.51.100.58", Port: 443, Proto: "TCP"}, {In: "192.168.1.31", Out: "203.0.113.10", Port: 443, Proto: "TCP", Served: true}, {In: "192.168.1.20", Out: "192.168.1.1", Port: 53, Proto: "UDP"}}
	step := func(t time.Time) {
		down = max(2e6, min(300e6, down*(0.82+rand.Float64()*0.38)))
		up = max(1e6, min(90e6, up*(0.82+rand.Float64()*0.38)))
		s := &NetSample{Iface: "eth0", Secs: 3, Names: map[string]string{"192.0.2.15": "video.example.com", "198.51.100.33": "cdn.example.net", "192.0.2.80": "updates.example.org", "198.51.100.58": "backup.example.net"}}
		for i, f := range fl {
			v := down
			if f.Served {
				v = up
			}
			big := int64(v / float64(i+2) * (0.7 + rand.Float64()*0.6) * 3 / 8)
			f.Down, f.Up = big, big/12
			if f.Served {
				f.Down, f.Up = f.Up, f.Down
			}
			if !isPrivate(f.Out) {
				s.Down += f.Down
				s.Up += f.Up
			}
			s.Flows = append(s.Flows, f)
		}
		n.Add("serwer-dom", s, t)
	}
	for i := netPoints; i > 0; i-- {
		step(time.Now().Add(-time.Duration(i) * 3 * time.Second))
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
			step(time.Now())
		}
	}
}
