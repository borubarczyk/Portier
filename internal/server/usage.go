package server

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

type usagePeer struct {
	IP      string `json:"ip"`
	Name    string `json:"name"`
	Down    int64  `json:"down"`
	Up      int64  `json:"up"`
	Verdict string `json:"verdict"`
	Geo     Geo    `json:"geo"`
}

type usageProg struct {
	Who   string `json:"who"`
	Label string `json:"label"`
	N     int    `json:"n"`
}

// usageStep: szerokość słupka w godzinach dla okresu w godzinach.
func usageStep(h int) int {
	switch {
	case h <= 24:
		return 1
	case h <= 72:
		return 3
	case h <= 168:
		return 6
	}
	return 24
}

// deviceUsage: ile urządzenie przesyła, z kim, czym i jakie ma alarmy.
func (s *Server) deviceUsage(r *http.Request) (any, error) {
	ip, mac := cleanIP(r.URL.Query().Get("ip")), cleanMAC(r.URL.Query().Get("mac"))
	if ip == "" {
		return nil, fmt.Errorf("to nie jest adres IP")
	}
	h := hours(r)
	stepH := usageStep(h)
	now := time.Now()
	n := max(1, h/stepH)
	step := int64(stepH) * 3600000
	end := now.Truncate(time.Hour).Add(time.Hour).UnixMilli()
	from := end - int64(n)*step

	// Ruch tego urządzenia może mierzyć kilka punktów. Bierzemy ten, który widzi najwięcej.
	var agent string
	rows, err := s.st.db.Query(`SELECT agent FROM netflow WHERE inip=? AND hour>=? GROUP BY agent ORDER BY SUM(down+up) DESC LIMIT 1`, ip, min(from, now.UnixMilli()-15*dayMs))
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		if err := rows.Scan(&agent); err != nil {
			rows.Close()
			return nil, err
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	data := make([][2]int64, n)
	var down, up int64
	past := map[int64]int64{} // ile dni temu → bajty
	lastDay := end - dayMs
	today := int64(0)
	rows, err = s.st.db.Query(`SELECT hour,SUM(down),SUM(up) FROM netflow WHERE inip=? AND agent=? AND hour>=? GROUP BY hour`, ip, agent, min(from, lastDay-14*dayMs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var hour, d, u int64
		if err := rows.Scan(&hour, &d, &u); err != nil {
			return nil, err
		}
		if i := (hour - from) / step; hour >= from && i < int64(n) {
			data[i][0] += d
			data[i][1] += u
			down, up = down+d, up+u
		}
		if hour >= lastDay {
			today += d + u
		} else if k := (lastDay - 1 - hour) / dayMs; k < 14 {
			past[k] += d + u
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	usual := int64(-1) // za mało historii
	if len(past) >= 3 {
		var l []int64
		for _, v := range past {
			l = append(l, v)
		}
		sort.Slice(l, func(a, b int) bool { return l[a] < l[b] })
		usual = l[len(l)/2]
	}

	peers := []usagePeer{}
	pr, err := s.st.db.Query(`SELECT peer,MAX(name),SUM(down),SUM(up) FROM netflow WHERE inip=? AND agent=? AND hour>=? GROUP BY peer ORDER BY peer='*',SUM(down+up) DESC LIMIT 10`, ip, agent, from)
	if err != nil {
		return nil, err
	}
	defer pr.Close()
	for pr.Next() {
		var p usagePeer
		var name string
		if err := pr.Scan(&p.IP, &name, &p.Down, &p.Up); err != nil {
			return nil, err
		}
		if p.IP == restPeer {
			continue
		}
		p.Name = orHost(s.label(p.IP), name)
		peers = append(peers, p)
	}
	if err := pr.Err(); err != nil {
		return nil, err
	}
	for i := range peers {
		v := s.st.IP(peers[i].IP)
		peers[i].Verdict, peers[i].Geo = v.Verdict, v.Geo
	}

	al, err := s.st.alertRows(`ts>=? AND (ip=? OR instr(key||'|',?)>0 OR (?!='' AND instr(key||'|',?)>0))`, now.UnixMilli()-30*dayMs, ip, "|"+ip+"|", mac, "|"+mac+"|")
	if err != nil {
		return nil, err
	}

	owner, progs := "", map[string]*usageProg{}
	s.st.mu.Lock()
	for a, ips := range s.st.agentIPs {
		if ips[ip] && (owner == "" || a < owner) {
			owner = a
		}
	}
	for _, x := range s.st.conns[owner] {
		if w := x.Who(); w != "" && x.Ended == 0 {
			if progs[w] == nil {
				l, _, _ := classInfo(x.Class)
				progs[w] = &usageProg{Who: w, Label: l}
			}
			progs[w].N += max(x.Open, 1)
		}
	}
	s.st.mu.Unlock()
	pl := []usageProg{}
	for _, p := range progs {
		pl = append(pl, *p)
	}
	sort.Slice(pl, func(a, b int) bool {
		return pl[a].N > pl[b].N || pl[a].N == pl[b].N && strings.Compare(pl[a].Who, pl[b].Who) < 0
	})
	return map[string]any{"from": from, "step": step, "data": data, "down": down, "up": up, "today": today, "usual": usual, "agent": agent, "peers": peers,
		"alerts": al[:min(len(al), 10)], "owner": owner, "progs": pl[:min(len(pl), 8)]}, nil
}
