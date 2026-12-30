package server

import (
	"log"
	"strings"
)

// Kierunek rozmów, gdy nie widać było ich początku. Agenci mówią, na jakich
// portach słuchają maszyny, więc strona z takim portem jest serwerem.

type svc struct {
	ip   string
	port int
}

func (n *NetLive) isServer(ip string, port int) bool {
	m := n.serves.Load()
	return m != nil && (*m)[svc{ip, port}]
}

// loadServes odświeża listę usług na maszynach z agentem.
func (s *Store) loadServes() error {
	rows, err := s.db.Query(`SELECT agent,port,addrs FROM ports WHERE proto='tcp' AND gone=0`)
	if err != nil {
		return err
	}
	defer rows.Close()
	by := map[string][]int{}
	for rows.Next() {
		var a, addrs string
		p := PortRow{}
		if err := rows.Scan(&a, &p.Port, &addrs); err != nil {
			return err
		}
		if p.Addrs = strings.Fields(addrs); !p.local() {
			by[a] = append(by[a], p.Port)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	m := map[svc]bool{}
	s.mu.Lock()
	for a, ports := range by {
		for ip := range s.agentIPs[a] {
			for _, p := range ports {
				m[svc{ip, p}] = true
			}
		}
	}
	s.mu.Unlock()
	s.net.serves.Store(&m)
	return nil
}

func (s *Store) loadServesOrLog() {
	if err := s.loadServes(); err != nil {
		log.Println("usługi:", err)
	}
}

// orient odwraca rozmowy w sieci lokalnej, w których starszy agent pomylił
// strony, i skleja te, które po odwróceniu dotyczą tej samej usługi.
func (n *NetLive) orient(in []NetFlow) []NetFlow {
	turned := false
	for i := range in {
		f := &in[i]
		if f.Proto != "TCP" || f.Sure || f.Served || f.Local < 1 || !isPrivate(f.In) || !isPrivate(f.Out) {
			continue
		}
		a, b := n.isServer(cleanIP(f.In), f.Local), n.isServer(cleanIP(f.Out), f.Port)
		if a != b {
			f.Sure = true
		}
		if a && !b {
			f.In, f.Out, f.Port, f.Local, f.Down, f.Up, f.Proc = f.Out, f.In, f.Local, f.Port, f.Up, f.Down, ""
			turned = true
		}
	}
	if !turned {
		return in
	}
	type key struct {
		in, out, proto string
		port           int
		served         bool
	}
	at, out := map[key]int{}, in[:0:0]
	for _, f := range in {
		k := key{f.In, f.Out, f.Proto, f.Port, f.Served}
		if i, ok := at[k]; ok {
			out[i].Down, out[i].Up = out[i].Down+f.Down, out[i].Up+f.Up
			continue
		}
		at[k] = len(out)
		out = append(out, f)
	}
	return out
}
