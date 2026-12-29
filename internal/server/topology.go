package server

import (
	"net/http"
	"sort"
	"time"
)

// Mapa sieci: co jest z czym połączone. Układ podaje UniFi, a bez niego wiemy
// tylko, kto jest w sieci i czy przez Wi-Fi.

type topoNode struct {
	ID      string  `json:"id"`
	Up      string  `json:"up"`   // "" = bezpośrednio pod routerem albo sam router
	Kind    string  `json:"kind"` // unifi | client
	MAC     string  `json:"mac"`
	Name    string  `json:"name"`
	IP      string  `json:"ip"`
	Model   string  `json:"model"`
	How     string  `json:"how"`
	Off     bool    `json:"off"` // sprzęt UniFi nie działa albo urządzenia od dawna nie widać
	New     bool    `json:"new"`
	Agent   string  `json:"agent"`
	Alerts  int     `json:"alerts"`
	Bps     float64 `json:"bps"` // teraz, w obie strony
	Watch   bool    `json:"watch"`
	Verdict string  `json:"verdict"`
}

func (s *Server) topology(*http.Request) (any, error) {
	now := time.Now()
	devs, err := s.st.Devices()
	if err != nil {
		return nil, err
	}
	al, err := s.st.Alerts()
	if err != nil {
		return nil, err
	}
	bps := map[string]float64{}
	n := s.st.net
	n.mu.Lock()
	for _, a := range n.agents { // ten sam ruch mierzy czasem kilka punktów, liczy się największy
		if now.Sub(a.last) > time.Minute {
			continue
		}
		sum := map[string]float64{}
		for _, f := range a.flows {
			sum[f.In] += f.bps
			if isPrivate(f.Out) {
				sum[f.Out] += f.bps
			}
		}
		for ip, v := range sum {
			bps[ip] = max(bps[ip], v)
		}
	}
	n.mu.Unlock()
	owner := map[string]string{}
	s.st.mu.Lock()
	for a, ips := range s.st.agentIPs {
		for ip := range ips {
			owner[ip] = a
		}
	}
	s.st.mu.Unlock()
	alerts := map[string]int{}
	for _, a := range al {
		seen := map[string]bool{}
		for _, k := range splitKey(a.Key) {
			if !seen[k] {
				seen[k] = true
				alerts[k]++
			}
		}
	}
	m := s.st.topo.Load()
	fresh := m != nil && now.UnixMilli()-m.At < 10*60000
	out, have, ids := []*topoNode{}, map[string]*topoNode{}, map[string]bool{}
	if fresh {
		for _, x := range m.Nodes {
			if have[x.MAC] != nil {
				continue
			}
			t := &topoNode{ID: x.ID, Up: x.Up, Kind: "client", MAC: x.MAC, Name: x.Name, IP: x.IP, Model: x.Model}
			if x.Dev {
				t.Kind, t.Off = "unifi", x.State != "" && x.State != "ONLINE"
				ids[x.ID] = true
			}
			have[x.MAC] = t
			out = append(out, t)
		}
	}
	for _, d := range devs {
		t := have[d.MAC]
		if t == nil {
			if now.UnixMilli()-d.Last > dayMs {
				continue // dawno niewidziane tylko zaśmieca mapę
			}
			t = &topoNode{ID: d.MAC, Kind: "client", MAC: d.MAC, IP: d.IP, Off: now.UnixMilli()-d.Last > goneAfter.Milliseconds()}
			have[d.MAC] = t
			out = append(out, t)
		}
		t.Name, t.How, t.New, t.Watch = d.title(), d.How, !d.Known, d.Watch
		t.IP = orHost(t.IP, d.IP)
	}
	for _, t := range out {
		if !ids[t.Up] || t.Up == t.ID {
			t.Up = ""
		}
		t.Agent, t.Bps = owner[t.IP], bps[t.IP]
		t.Alerts = alerts[t.MAC]
		if t.IP != "" {
			t.Alerts = max(t.Alerts, alerts[t.IP])
			t.Verdict = s.st.IP(t.IP).Verdict
		}
		if t.Agent != "" {
			t.Alerts = max(t.Alerts, alerts[t.Agent])
		}
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if (x.Kind == "unifi") != (y.Kind == "unifi") {
			return x.Kind == "unifi"
		}
		if (x.Alerts > 0) != (y.Alerts > 0) {
			return x.Alerts > 0
		}
		if x.Bps != y.Bps {
			return x.Bps > y.Bps
		}
		return x.Name < y.Name
	})
	return map[string]any{"nodes": out, "unifi": fresh}, nil
}
