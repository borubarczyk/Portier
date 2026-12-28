package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Odpowiedź na pytanie „co to za ruch”: kto z kim rozmawia, który program to
// robi, w którą stronę płyną dane i czy jest się czym przejmować.

type flowProg struct {
	Who   string `json:"who"`
	Agent string `json:"agent"`
	Label string `json:"label"`
	How   string `json:"how"` // conn: widzieliśmy połączenie | port: program czeka na tym porcie | guess
	Conn  int64  `json:"conn,omitempty"`
	class string
}

type flowSum struct {
	Down int64 `json:"down"` // odebrane przez naszą stronę
	Up   int64 `json:"up"`
	port int
	srv  bool
	v    int64
}

const flowBig = 100 << 20 // od tylu wysłanych danych pytamy, czy to celowe

func (s *Server) flow(r *http.Request) (any, error) {
	q := r.URL.Query()
	agent, in, peer := q.Get("agent"), cleanIP(q.Get("a")), cleanIP(q.Get("b"))
	if in == "" || peer == "" {
		return nil, fmt.Errorf("to nie jest adres IP")
	}
	sum, in, peer, err := s.flowSum(agent, in, peer, since(r)-3600000)
	if err != nil {
		return nil, err
	}
	n := s.st.net
	var down, up float64
	n.mu.Lock()
	if a := n.agents[agent]; a != nil && time.Since(a.last) < time.Minute {
		for _, f := range a.flows {
			if t := float64(f.Down + f.Up); f.In == in && f.Out == peer && t > 0 {
				down += f.bps * float64(f.Down) / t
				up += f.bps * float64(f.Up) / t
			}
		}
	}
	local := n.local[[2]string{in, peer}]
	n.mu.Unlock()

	owner, prog, err := s.flowProgs(in, peer, local, sum, since(r))
	if err != nil {
		return nil, err
	}
	i := s.st.IP(peer)
	us := orHost(s.label(in), in)
	name := s.label(peer)
	if name == "" && s.rdns != nil {
		name = s.rdns.name(peer)["name"]
	}
	level, title, why := judgeFlow(us, owner, prog, i, sum)
	return map[string]any{"in": in, "in_name": s.label(in), "peer": peer, "peer_name": name,
		"sum": sum, "port": sum.port, "now": []float64{down, up}, "owner": owner, "progs": append([]flowProg{}, prog...), "info": i, "hosting": hosting(i.Geo.Org),
		"level": level, "title": title, "why": why}, nil
}

// flowSum liczy dane między dwoma adresami i ustala, który z nich jest nasz.
func (s *Server) flowSum(agent, a, b string, from int64) (x flowSum, in, peer string, err error) {
	in, peer = a, b
	if isPrivate(b) && !isPrivate(a) {
		in, peer = b, a
	}
	add := func(i string, port int, srv bool, down, up int64) {
		if i != in { // dwa adresy w sieci: pomiar mógł iść od drugiej strony
			down, up, srv = up, down, !srv
		}
		x.Down, x.Up = x.Down+down, x.Up+up
		if down+up >= x.v {
			x.v, x.port, x.srv = down+up, port, srv
		}
	}
	rows, err := s.st.db.Query(`SELECT inip,port,served,SUM(down),SUM(up) FROM netflow WHERE agent=? AND hour>=? AND ((inip=? AND peer=?) OR (inip=? AND peer=?)) GROUP BY inip,port,served`, agent, from, in, peer, peer, in)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var i string
		var port int
		var srv bool
		var d, u int64
		if err = rows.Scan(&i, &port, &srv, &d, &u); err != nil {
			return
		}
		add(i, port, srv, d, u)
	}
	if err = rows.Err(); err != nil {
		return
	}
	n := s.st.net // jeszcze niezapisane
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, v := range n.use {
		if k.agent == agent && k.hour >= from && (k.in == in && k.peer == peer || k.in == peer && k.peer == in) {
			add(k.in, k.port, k.served, v.down, v.up)
		}
	}
	return
}

// flowProgs szuka programu od najpewniejszego dowodu do domysłu.
func (s *Server) flowProgs(in, peer string, local int, sum flowSum, from int64) (owner string, out []flowProg, err error) {
	s.st.mu.Lock()
	for a, ips := range s.st.agentIPs {
		if ips[in] && (owner == "" || a < owner) {
			owner = a
		}
	}
	torrent := ""
	for _, x := range s.st.conns[owner] {
		if x.Class == "p2p" || x.Class == "p2ppanel" {
			torrent = x.Who()
		}
	}
	s.st.mu.Unlock()
	if owner == "" {
		return
	}
	has := func(who string) bool {
		return slices.ContainsFunc(out, func(p flowProg) bool { return p.Who == who })
	}
	conns, err := s.st.Conns("ip=? AND agent=? AND (last>=? OR ended=0) ORDER BY ended=0 DESC,last DESC LIMIT 200", peer, owner, from)
	if err != nil {
		return
	}
	for _, x := range conns {
		if w := x.Who(); w != "" && !has(w) && len(out) < 5 {
			out = append(out, flowProg{Who: w, Agent: owner, Label: x.Label, How: "conn", Conn: x.ID, class: x.Class})
		}
	}
	if len(out) > 0 {
		return
	}
	if sum.srv {
		local = sum.port
	}
	if local > 0 {
		var ports []*PortRow
		if ports, _, err = s.st.Ports(time.Now()); err != nil {
			return
		}
		for _, p := range ports {
			if w := p.who(); p.Agent == owner && p.Port == local && p.Gone == 0 && w != "" && !has(w) {
				c := connClass(&Conn{Dir: "in", Proc: p.Proc, Container: p.Container, Port: p.connPort()})
				l, _, _ := classInfo(c)
				out = append(out, flowProg{Who: w, Agent: owner, Label: l, How: "port", class: c})
			}
		}
	}
	if len(out) == 0 && torrent != "" && sum.port > 1024 && appPorts[sum.port] == "" {
		out = append(out, flowProg{Who: torrent, Agent: owner, Label: "Torrent", How: "guess", class: "p2p"})
	}
	return
}

// judgeFlow: ok | ask | bad | unknown, jedno zdanie i powody.
func judgeFlow(us, owner string, prog []flowProg, i *IPInfo, sum flowSum) (level, title string, why []string) {
	p2p, sure := false, false
	for _, p := range prog {
		p2p = p2p || p.class == "p2p"
		sure = sure || p.How != "guess"
	}
	switch {
	case i.Verdict == "attack":
		level, title = "bad", "Raczej niepożądany"
		why = append(why, "Ten adres już atakował Twoje usługi albo tak go oznaczono.")
	case i.Private:
		level, title = "ok", "Ruch w Twojej sieci"
		why = append(why, "Oba adresy są w sieci lokalnej, więc te dane nie wychodzą do internetu.")
	case i.Trusted:
		level, title = "ok", "Znany adres"
		why = append(why, "Ten adres masz oznaczony jako zaufany.")
	case p2p && sure:
		level, title = "ok", "Wymiana plików przez torrent"
		why = append(why, "To normalne, jeśli ten program działa tam za Twoją zgodą. Inni pobierają od niego tylko to, co sam udostępnia.")
	case p2p:
		level, title = "ask", "Prawdopodobnie torrent"
		why = append(why, "Na tej maszynie działa program do torrentów, a port nie pasuje do żadnej znanej usługi. To domysł, nie dowód.")
	case len(i.Lists) > 0 || i.Verdict == "watch":
		level, title = "ask", "Sprawdź ten adres"
		why = append(why, "Adres jest podejrzany albo znajduje się na liście zagrożeń.")
	case len(prog) == 0:
		level, title = "unknown", "Nie wiadomo, który to program"
	case sum.srv && sum.port != 80 && sum.port != 443:
		level, title = "ask", "Ktoś z internetu korzysta z Twojej usługi"
		why = append(why, "To w porządku, jeśli ta usługa ma być dostępna z internetu.")
	default:
		level, title = "ok", "Wygląda na zwykły ruch"
		why = append(why, "Program jest znany, a adres nie ma złej historii.")
	}
	if len(i.Lists) > 0 && p2p {
		why = append(why, "Adres jest na liście zagrożeń. W sieci torrent trafiają się takie adresy, ale warto to sprawdzić.")
	}
	if sum.Up > flowBig && sum.Up > sum.Down && !i.Private && !i.Trusted {
		if level == "ok" && !p2p {
			level, title = "ask", "Dużo danych wychodzi z Twojej sieci"
		}
		why = append(why, "Więcej danych wyszło niż przyszło. Zwykle to kopia w chmurze, udostępnianie plików albo film oglądany spoza domu. Jeśli nic takiego nie działa, sprawdź to.")
	}
	if len(prog) == 0 {
		if owner == "" {
			why = append(why, "Na "+us+" nie ma agenta Portiera, a router podaje tylko adresy. Zainstaluj tam agenta, a zobaczysz program.")
		} else {
			why = append(why, "Agent na "+owner+" widzi połączenia TCP. To było bardzo krótkie albo szło przez UDP, a wtedy system nie podaje, z kim rozmawia program.")
		}
	}
	return level, title, why
}

// hosting: firmy, które wynajmują serwery. Właściciel adresu nic wtedy nie mówi o tym, kto z niego korzysta.
func hosting(org string) bool {
	o := strings.ToLower(org)
	return slices.ContainsFunc([]string{"worldstream", "leaseweb", "hetzner", "ovh", "digitalocean", "m247", "datacamp", "contabo", "linode", "akamai connected", "vultr", "choopa", "scaleway", "hostinger", "online s.a.s", "host europe", "hosting", "datacenter", "data center", "server"}, func(x string) bool { return strings.Contains(o, x) })
}
