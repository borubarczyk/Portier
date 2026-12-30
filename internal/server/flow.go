package server

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Odpowiedź na pytanie „co to za ruch”: kto z kim rozmawia, który program to
// robi, w którą stronę płyną dane i czy jest się czym przejmować.

type flowProg struct {
	Who   string `json:"who"`
	Agent string `json:"agent"`
	Label string `json:"label"`
	How   string `json:"how"` // conn: widzieliśmy połączenie | udp: port UDP programu | port: program czeka na tym porcie | guess
	Conn  int64  `json:"conn,omitempty"`
	Path  string `json:"path,omitempty"`
	First int64  `json:"first,omitempty"`
	Last  int64  `json:"last,omitempty"`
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
	from, to := since(r)-3600000, time.Now().Add(time.Hour).UnixMilli()
	if at, _ := strconv.ParseInt(q.Get("at"), 10, 64); at > 0 { // chwila alarmu: doba przed nim
		from, to = at-24*3600000, at+3600000
	}
	sum, in, peer, err := s.st.flowSum(agent, in, peer, from, to)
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
	n.mu.Unlock()
	local := n.localPort(in, peer)

	owner, prog, err := s.st.flowProgs(in, peer, local, sum, from)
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
	hist, err := s.st.flowHours2(agent, in, peer, from, to)
	if err != nil {
		return nil, err
	}
	acts, err := s.st.peerActs(peer, from, to)
	if err != nil {
		return nil, err
	}
	s.st.mu.Lock()
	system := ""
	if a := s.st.agents[owner]; a != nil {
		system = a.OS
	}
	s.st.mu.Unlock()
	return map[string]any{"in": in, "in_name": s.label(in), "peer": peer, "peer_name": name,
		"sum": sum, "port": sum.port, "now": []float64{down, up}, "owner": owner, "progs": append([]flowProg{}, prog...), "info": i, "hosting": hosting(i.Geo.Org),
		"level": level, "title": title, "why": why, "hist": hist, "acts": acts, "os": system, "local": local, "served": sum.srv, "service": flowService(sum)}, nil
}

// flowSum liczy dane między dwoma adresami i ustala, który z nich jest nasz.
func (s *Store) flowSum(agent, a, b string, from, to int64) (x flowSum, in, peer string, err error) {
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
	rows, err := s.db.Query(`SELECT inip,port,served,SUM(down),SUM(up) FROM netflow WHERE agent=? AND hour>=? AND hour<? AND ((inip=? AND peer=?) OR (inip=? AND peer=?)) GROUP BY inip,port,served`, agent, from, to, in, peer, peer, in)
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
	n := s.net // jeszcze niezapisane
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, v := range n.use {
		if k.agent == agent && k.hour >= from && k.hour < to && (k.in == in && k.peer == peer || k.in == peer && k.peer == in) {
			add(k.in, k.port, k.served, v.down, v.up)
		}
	}
	return
}

// flowProgs szuka programu od najpewniejszego dowodu do domysłu.
func (s *Store) flowProgs(in, peer string, local int, sum flowSum, from int64) (owner string, out []flowProg, err error) {
	s.mu.Lock()
	for a, ips := range s.agentIPs {
		if ips[in] && (owner == "" || a < owner) {
			owner = a
		}
	}
	torrent := ""
	for _, x := range s.conns[owner] {
		if x.Class == "p2p" || x.Class == "p2ppanel" {
			torrent = x.Who()
		}
		if x.Class == "p2p" && x.IP == peer && x.ID == 0 && len(out) == 0 { // małe torrenty nie mają wiersza w bazie
			out = append(out, flowProg{Who: x.Who(), Agent: owner, Label: "Torrent", How: "conn", First: x.First, Last: x.until(), Path: "", class: x.Class})
		}
	}
	s.mu.Unlock()
	if owner == "" {
		return
	}
	has := func(who string) bool {
		return slices.ContainsFunc(out, func(p flowProg) bool { return p.Who == who })
	}
	conns, err := s.Conns("ip=? AND agent=? AND (last>=? OR ended=0) ORDER BY ended=0 DESC,last DESC LIMIT 200", peer, owner, from)
	if err != nil {
		return
	}
	for _, x := range conns {
		if w := x.Who(); w != "" && !has(w) && len(out) < 5 {
			out = append(out, flowProg{Who: w, Agent: owner, Label: x.Label, How: "conn", Conn: x.ID, First: x.First, Last: x.until(), Path: s.progPath(owner, x.Container, x.Proc), class: x.Class})
		}
	}
	udp, err := s.db.Query(`SELECT proc,container,first,last FROM flowprog WHERE inip=? AND peer=? AND last>=? ORDER BY down+up DESC LIMIT 5`, in, peer, from)
	if err != nil {
		return
	}
	defer udp.Close()
	for udp.Next() {
		var c Conn
		p := flowProg{Agent: owner, How: "udp"}
		if err = udp.Scan(&c.Proc, &c.Container, &p.First, &p.Last); err != nil {
			return
		}
		if p.Who = c.Who(); has(p.Who) {
			continue
		}
		c.Dir = "out"
		p.class = connClass(&c)
		p.Label, _, _ = classInfo(p.class)
		p.Path = s.progPath(owner, c.Container, c.Proc)
		out = append(out, p)
	}
	if err = udp.Err(); err != nil || len(out) > 0 {
		return
	}
	if sum.srv {
		local = sum.port
	}
	if local > 0 {
		var ports []*PortRow
		if ports, _, err = s.Ports(time.Now()); err != nil {
			return
		}
		for _, p := range ports {
			if w := p.who(); p.Agent == owner && p.Port == local && p.Gone == 0 && w != "" && !has(w) {
				c := connClass(&Conn{Dir: "in", Proc: p.Proc, Container: p.Container, Port: p.connPort()})
				l, _, _ := classInfo(c)
				out = append(out, flowProg{Who: w, Agent: owner, Label: l, How: "port", Path: s.progPath(owner, p.Container, p.Proc), class: c})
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
			why = append(why, "Agent na "+owner+" nie zauważył programu. Rozmowa była krótka albo odbyła się, zanim agent nauczył się rozpoznawać ruch UDP.")
		}
	}
	return level, title, why
}

// hosting: firmy, które wynajmują serwery. Właściciel adresu nic wtedy nie mówi o tym, kto z niego korzysta.
func hosting(org string) bool {
	o := strings.ToLower(org)
	return slices.ContainsFunc([]string{"worldstream", "leaseweb", "hetzner", "ovh", "digitalocean", "m247", "datacamp", "contabo", "linode", "akamai connected", "vultr", "choopa", "scaleway", "hostinger", "online s.a.s", "host europe", "hosting", "datacenter", "data center", "server"}, func(x string) bool { return strings.Contains(o, x) })
}

type flowHist struct {
	From  int64      `json:"from"`
	Step  int64      `json:"step"`
	Data  [][2]int64 `json:"data"`
	First int64      `json:"first"` // pierwsza i ostatnia godzina z ruchem
	Last  int64      `json:"last"`
}

// flowHours2: kiedy szły dane, godzina po godzinie.
func (s *Store) flowHours2(agent, in, peer string, from, to int64) (*flowHist, error) {
	const hour = int64(3600000)
	h := &flowHist{From: from - from%hour, Step: hour}
	n := int((to - h.From + hour - 1) / hour)
	for n > 72 { // dłuższy okres grupujemy, żeby słupki dało się odczytać
		h.Step *= 2
		n = (n + 1) / 2
	}
	h.Data = make([][2]int64, n)
	rows, err := s.db.Query(`SELECT hour,inip,SUM(down),SUM(up) FROM netflow WHERE agent=? AND hour>=? AND hour<? AND ((inip=? AND peer=?) OR (inip=? AND peer=?)) GROUP BY hour,inip`, agent, h.From, to, in, peer, peer, in)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t, d, u int64
		var i string
		if err := rows.Scan(&t, &i, &d, &u); err != nil {
			return nil, err
		}
		if i != in {
			d, u = u, d
		}
		if h.First == 0 || t < h.First {
			h.First = t
		}
		h.Last = max(h.Last, t)
		if k := int((t - h.From) / h.Step); k >= 0 && k < n {
			h.Data[k][0] += d
			h.Data[k][1] += u
		}
	}
	return h, rows.Err()
}

type peerAct struct {
	Kind   string `json:"kind"` // web | login
	Target string `json:"target"`
	User   string `json:"user"`
	N      int    `json:"n"`
	OK     int    `json:"ok"`
	Last   int64  `json:"last"`
}

// peerActs: co ten adres robił w tym czasie na Twoich stronach i usługach.
func (s *Store) peerActs(ip string, from, to int64) ([]peerAct, error) {
	out := []peerAct{}
	rows, err := s.db.Query(`SELECT CASE WHEN path!='' THEN 'web' ELSE 'login' END k,CASE WHEN path!='' THEN target ELSE service END t,CASE WHEN path!='' THEN '' ELSE user END u,COUNT(*) n,SUM(CASE WHEN path!='' THEN status<400 ELSE outcome='ok' END),MAX(ts)
		FROM events WHERE ip=? AND ts>=? AND ts<? AND ((path!='' AND target!='') OR kind='login') GROUP BY k,t,u ORDER BY n DESC LIMIT 6`, ip, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a peerAct
		if err := rows.Scan(&a.Kind, &a.Target, &a.User, &a.N, &a.OK, &a.Last); err != nil {
			return nil, err
		}
		if a.Kind == "login" {
			a.Target = serviceLabel(a.Target)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func flowService(sum flowSum) string {
	if n := appPorts[sum.port]; n != "" {
		return n
	}
	return ""
}
