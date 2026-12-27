package main

import (
	"context"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Flow to jedna rozmowa pokazywana w panelu.
type Flow struct {
	Src     string  `json:"src"`
	Dst     string  `json:"dst"`
	SrcName string  `json:"src_name"`
	DstName string  `json:"dst_name"`
	Port    int     `json:"port"`
	App     string  `json:"app"`
	Bps     float64 `json:"bps"`
	IP      string  `json:"ip"` // strona, o którą warto zapytać (zwykle ta z internetu)
	Verdict string  `json:"verdict"`
	Geo     Geo     `json:"geo"`
}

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
	mu     sync.Mutex
	agents map[string]*agentNet
	names  map[string]string
	use    map[useKey]*[2]int64
}

type useKey struct {
	hour   int64
	ip     string
	inside bool
}

const netPoints = 200

const netSchema = `CREATE TABLE IF NOT EXISTS netuse(hour INTEGER, ip TEXT, inside INTEGER, down INTEGER, up INTEGER, PRIMARY KEY(hour,ip,inside)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS nu_ip ON netuse(ip,hour);`

func NewNetLive() *NetLive {
	return &NetLive{agents: map[string]*agentNet{}, names: map[string]string{}, use: map[useKey]*[2]int64{}}
}

func (n *NetLive) Add(agent string, s *NetSample, now time.Time) {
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
	add := func(ip string, inside bool, down, up int64) {
		k := useKey{hour, ip, inside}
		if n.use[k] == nil {
			n.use[k] = &[2]int64{}
		}
		n.use[k][0] += down
		n.use[k][1] += up
	}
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
		add(f.In, true, f.Down, f.Up)
		add(f.Out, false, f.Up, f.Down)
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
	n.use = map[useKey]*[2]int64{}
	n.mu.Unlock()
	err := func() error {
		tx, err := st.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for k, v := range use {
			if _, err := tx.Exec(`INSERT INTO netuse VALUES(?,?,?,?,?) ON CONFLICT(hour,ip,inside) DO UPDATE SET down=down+excluded.down, up=up+excluded.up`, k.hour, k.ip, k.inside, v[0], v[1]); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DELETE FROM netuse WHERE hour<?`, before); err != nil {
			return err
		}
		return tx.Commit()
	}()
	if err != nil { // nic nie ginie, spróbujemy przy następnym zapisie
		n.mu.Lock()
		for k, v := range use {
			if o := n.use[k]; o != nil {
				o[0] += v[0]
				o[1] += v[1]
			} else {
				n.use[k] = v
			}
		}
		n.mu.Unlock()
	}
	return err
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
		if c := len(a.series); c > 0 { // domyślnie maszyna z największym ruchem
			if v := a.series[c-1][1] + a.series[c-1][2]; v > best {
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
	var live []liveFlow
	if a := n.agents[pick]; a != nil {
		out["error"], out["iface"], out["series"] = a.err, a.iface, append([][3]float64{}, a.series...)
		for _, f := range a.flows {
			live = append(live, *f)
		}
	}
	n.mu.Unlock()
	sort.Slice(live, func(a, b int) bool {
		if live[a].bps != live[b].bps {
			return live[a].bps > live[b].bps
		}
		return live[a].In+live[a].Out < live[b].In+live[b].Out
	})
	flows := []Flow{}
	for _, l := range live[:min(len(live), 40)] {
		f := Flow{Src: l.In, Dst: l.Out, Port: l.Port, Bps: l.bps, App: appPorts[l.Port], IP: l.Out}
		if l.Served {
			f.Src, f.Dst = l.Out, l.In
		}
		if f.App == "" {
			f.App = l.Proto
		}
		f.SrcName, f.DstName = s.label(f.Src), s.label(f.Dst)
		v := s.st.IP(f.IP)
		f.Verdict, f.Geo = v.Verdict, v.Geo
		flows = append(flows, f)
	}
	out["flows"] = flows
	use, err := s.usage(since(r))
	out["usage"] = use
	return out, err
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
	rows, err := s.st.db.Query(`SELECT ip,SUM(down),SUM(up) FROM netuse WHERE inside=1 AND hour>=? GROUP BY ip ORDER BY SUM(down)+SUM(up) DESC LIMIT 30`, from-3600000)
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
	fl := []NetFlow{{In: "192.168.1.20", Out: "192.0.2.15", Port: 443, Proto: "TCP"}, {In: "192.168.1.31", Out: "203.0.113.24", Port: 32400, Proto: "TCP", Served: true}, {In: "192.168.1.31", Out: "203.0.113.77", Port: 51413, Proto: "UDP"}, {In: "192.168.1.31", Out: "198.51.100.4", Port: 22, Proto: "TCP", Served: true}, {In: "192.168.1.20", Out: "192.168.1.31", Port: 445, Proto: "TCP"}}
	step := func(t time.Time) {
		down = max(2e6, min(300e6, down*(0.82+rand.Float64()*0.38)))
		up = max(1e6, min(90e6, up*(0.82+rand.Float64()*0.38)))
		s := &NetSample{Iface: "eth0", Secs: 3, Down: int64(down * 3 / 8), Up: int64(up * 3 / 8), Names: map[string]string{"192.0.2.15": "video.example.com"}}
		for i, f := range fl {
			f.Down = int64(down / float64(i*i*3+2) * (0.7 + rand.Float64()*0.6) * 3 / 8)
			f.Up = f.Down / 9
			if f.Served {
				f.Down, f.Up = f.Up, f.Down
			}
			s.Flows = append(s.Flows, f)
		}
		n.Add("SRV04", s, t)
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
