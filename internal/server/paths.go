package server

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// pathRow: ile danych przeszło między dwoma adresami. Src zaczyna rozmowę.
type pathRow struct {
	Src     string  `json:"src"`
	Dst     string  `json:"dst"`
	SrcName string  `json:"src_name"`
	DstName string  `json:"dst_name"`
	Port    int     `json:"port"`
	App     string  `json:"app"`
	V       float64 `json:"v"`   // bajty, a na żywo bity na sekundę
	Out     float64 `json:"out"` // z tego od Src do Dst, reszta wraca
	IP      string  `json:"ip"`
	Verdict string  `json:"verdict"`
	Geo     Geo     `json:"geo"`
	served  bool
}

type pathNode struct {
	ID      string  `json:"id"`
	Label   string  `json:"label"`
	IP      string  `json:"ip,omitempty"` // gdy węzeł to dokładnie jeden adres
	V       float64 `json:"v"`
	Verdict string  `json:"verdict"`
	n       int
}

type pathLink struct {
	Src     string  `json:"src"`
	Dst     string  `json:"dst"`
	V       float64 `json:"v"`
	Out     float64 `json:"out"`
	Verdict string  `json:"verdict"`
}

const (
	otherID   = "*"
	pathSrcs  = 8
	pathDests = 14
	pathMost  = 5000
)

func worse(a, b string) string {
	rank := map[string]int{"attack": 3, "watch": 2, "normal": 1}
	if rank[b] > rank[a] || a == "" {
		return b
	}
	return a
}

func (s *Server) pathRows(r *http.Request) ([]pathRow, error) {
	q := r.URL.Query()
	agent := q.Get("agent")
	var out []pathRow
	add := func(in, peer, name string, port int, served bool, v, down float64) {
		p := pathRow{Src: in, Dst: peer, Port: port, V: v, Out: v - down, IP: peer, served: served}
		if name == "" {
			name = s.st.net.domain(peer)
		}
		p.SrcName, p.DstName = s.label(in), s.label(peer)
		if p.DstName == "" {
			p.DstName = name
		}
		if served {
			p.Src, p.Dst, p.SrcName, p.DstName = p.Dst, p.Src, p.DstName, p.SrcName
			p.Out = down
		}
		out = append(out, p)
	}
	if q.Get("live") == "1" {
		n := s.st.net
		var live []liveFlow
		n.mu.Lock()
		if a := n.agents[agent]; a != nil && time.Since(a.last) < time.Minute {
			for _, f := range a.flows {
				live = append(live, *f)
			}
		}
		n.mu.Unlock()
		for _, f := range live {
			if f.bps > 0 {
				add(f.In, f.Out, "", f.Port, f.Served, f.bps, f.bps*float64(f.Down)/float64(f.Down+f.Up))
			}
		}
	} else {
		rows, err := s.st.db.Query(`SELECT inip,peer,port,served,MAX(name),SUM(down+up),SUM(down) FROM netflow WHERE agent=? AND hour>=? GROUP BY inip,peer,port,served ORDER BY 6 DESC`, agent, since(r)-3600000)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		// Opisanie każdego adresu kosztuje, a w długim okresie są ich setki tysięcy.
		// Bez filtra wystarczą największe, reszta idzie do sumy.
		flt, err := s.st.newFilter(r)
		if err != nil {
			return nil, err
		}
		rest := map[string]*[2]float64{}
		for rows.Next() {
			var in, peer, name string
			var port int
			var served bool
			var v, down float64
			if err := rows.Scan(&in, &peer, &port, &served, &name, &v, &down); err != nil {
				return nil, err
			}
			if len(out) >= pathMost && flt.empty() && peer != restPeer {
				if rest[in] == nil {
					rest[in] = &[2]float64{}
				}
				rest[in][0] += v
				rest[in][1] += down
				continue
			}
			add(in, peer, name, port, served, v, down)
		}
		for in, x := range rest {
			add(in, restPeer, "", 0, false, x[0], x[1])
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].V != out[b].V {
			return out[a].V > out[b].V
		}
		return out[a].Src+out[a].Dst < out[b].Src+out[b].Dst
	})
	return out, nil
}

// paths układa ruch w wykres „skąd → dokąd”. Cele można łączyć w strony lub kraje.
func (s *Server) paths(r *http.Request) (any, error) {
	rows, err := s.pathRows(r)
	if err != nil {
		return nil, err
	}
	flt, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	by, only := r.URL.Query().Get("by"), r.URL.Query().Get("src")
	type info struct {
		verdict string
		geo     Geo
	}
	cache := map[string]info{}
	look := func(ip string) info {
		x, ok := cache[ip]
		if !ok {
			v := s.st.IP(ip)
			x = info{v.Verdict, v.Geo}
			cache[ip] = x
		}
		return x
	}
	srcs, dsts := map[string]*pathNode{}, map[string]*pathNode{}
	bump := func(m map[string]*pathNode, id, label, ip string, v float64, verdict string) {
		n := m[id]
		if n == nil {
			n = &pathNode{ID: id, Label: label, IP: ip}
			m[id] = n
		} else if n.IP != ip {
			n.IP = ""
		}
		n.V += v
		n.Verdict = worse(n.Verdict, verdict)
	}
	dstKey := func(p *pathRow) (string, string) {
		switch by {
		case "country":
			if isPrivate(p.Dst) {
				return "lan", "Sieć lokalna"
			}
			if c := countryPL(look(p.Dst).geo.CC); c != "" {
				return c, c
			}
			return "?", "Nieznany kraj"
		case "site":
			if p.DstName != "" && strings.Contains(p.DstName, ".") && cleanDomain(p.DstName) != "" {
				if d, err := publicsuffix.EffectiveTLDPlusOne(p.DstName); err == nil {
					return d, d
				}
			}
			if p.DstName != "" {
				return p.DstName, p.DstName
			}
		}
		return p.Dst, orHost(p.DstName, p.Dst)
	}
	type key struct{ s, d string }
	links := map[key]*pathLink{}
	total := 0.0
	kept := rows[:0]
	for _, p := range rows {
		if p.Dst == restPeer { // suma drobnych rozmów: nie wiadomo, z kim, więc filtr jej nie obejmuje
			if !flt.empty() || only != "" && p.Src != only {
				continue
			}
			bump(srcs, p.Src, orHost(p.SrcName, p.Src), p.Src, p.V, look(p.Src).verdict)
			bump(dsts, otherID, "Pozostałe adresy", "", p.V, "normal")
			k := key{p.Src, otherID}
			if links[k] == nil {
				links[k] = &pathLink{Src: p.Src, Dst: otherID, Verdict: "normal"}
			}
			links[k].V += p.V
			links[k].Out += p.Out
			total += p.V
			continue
		}
		// wszystkie źródła zostają w wyborze, filtr zawęża resztę
		peer := look(p.IP).verdict
		g := look(p.IP)
		if !flt.row(&IPInfo{IP: p.IP, Verdict: g.verdict, Geo: g.geo, Private: isPrivate(p.IP), Lists: s.st.lists.hits(p.IP)}, "", "", p.Src, p.Dst, p.SrcName, p.DstName, fmt.Sprint(p.Port)) {
			continue
		}
		if only != "" && p.Src != only {
			continue
		}
		kept = append(kept, p)
		id, label := dstKey(&p)
		bump(srcs, p.Src, orHost(p.SrcName, p.Src), p.Src, p.V, look(p.Src).verdict)
		bump(dsts, id, label, p.Dst, p.V, look(p.Dst).verdict)
		k := key{p.Src, id}
		if links[k] == nil {
			links[k] = &pathLink{Src: p.Src, Dst: id}
		}
		links[k].V += p.V
		links[k].Out += p.Out
		links[k].Verdict = worse(links[k].Verdict, peer)
		total += p.V
	}
	// dwa urządzenia z jednej opisanej sieci odróżnia końcówka adresu
	ids := map[string]map[string]bool{}
	for _, m := range []map[string]*pathNode{srcs, dsts} {
		for _, n := range m {
			if ids[n.Label] == nil {
				ids[n.Label] = map[string]bool{}
			}
			ids[n.Label][n.ID] = true
		}
	}
	for _, m := range []map[string]*pathNode{srcs, dsts} {
		for _, n := range m {
			if len(ids[n.Label]) > 1 && n.IP != "" && n.Label != n.IP {
				n.Label += " " + n.IP[strings.LastIndexAny(n.IP, ".:"):]
			}
		}
	}
	// najwięksi zostają osobno, reszta trafia do „Pozostałe”
	top := func(m map[string]*pathNode, max int) ([]*pathNode, map[string]bool) {
		l := []*pathNode{}
		for id, n := range m {
			if id != otherID {
				l = append(l, n)
			}
		}
		sort.Slice(l, func(a, b int) bool {
			if l[a].V != l[b].V {
				return l[a].V > l[b].V
			}
			return l[a].ID < l[b].ID
		})
		keep := map[string]bool{}
		if len(l) > max {
			rest := &pathNode{ID: otherID}
			for _, n := range l[max-1:] {
				rest.V += n.V
				rest.n++
				rest.Verdict = worse(rest.Verdict, n.Verdict)
			}
			rest.Label = fmt.Sprintf("Pozostałe: %d", rest.n)
			if s := m[otherID]; s != nil {
				rest.V += s.V
				rest.Label = s.Label
			}
			l = append(l[:max-1], rest)
		} else if s := m[otherID]; s != nil {
			l = append(l, s)
		}
		for _, n := range l {
			keep[n.ID] = true
		}
		return l, keep
	}
	sl, sk := top(srcs, pathSrcs)
	dl, dk := top(dsts, pathDests)
	merged := map[key]*pathLink{}
	for k, l := range links {
		if !sk[k.s] {
			k.s = otherID
		}
		if !dk[k.d] {
			k.d = otherID
		}
		if merged[k] == nil {
			merged[k] = &pathLink{Src: k.s, Dst: k.d}
		}
		merged[k].V += l.V
		merged[k].Out += l.Out
		merged[k].Verdict = worse(merged[k].Verdict, l.Verdict)
	}
	ll := []*pathLink{}
	for _, l := range merged {
		ll = append(ll, l)
	}
	sort.Slice(ll, func(a, b int) bool { return ll[a].Src+"|"+ll[a].Dst < ll[b].Src+"|"+ll[b].Dst })
	count := len(kept)
	table := append([]pathRow{}, kept[:min(count, 40)]...)
	for i := range table {
		p := &table[i]
		if p.App = appPorts[p.Port]; p.App == "" && p.Port > 0 {
			p.App = "Inne"
		}
		x := look(p.IP)
		p.Verdict, p.Geo = x.verdict, x.geo
	}
	return map[string]any{"total": total, "sources": sl, "dests": dl, "links": ll, "rows": table, "count": count}, nil
}
