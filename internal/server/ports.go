package server

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Otwarte porty: agent co minutę mówi, na czym słucha maszyna. Skąd port jest
// dostępny, wiemy tylko z historii połączeń. Niczego nie skanujemy z zewnątrz.

const portSchema = `
CREATE TABLE IF NOT EXISTS ports(agent TEXT, proto TEXT, port INTEGER, addrs TEXT, proc TEXT, container TEXT, inner INTEGER,
 first INTEGER, since INTEGER, gone INTEGER, ok_by TEXT DEFAULT '', ok_ts INTEGER DEFAULT 0, PRIMARY KEY(agent,proto,port));
CREATE TABLE IF NOT EXISTS port_agents(agent TEXT PRIMARY KEY, since INTEGER, last INTEGER, err TEXT DEFAULT '');
`

const (
	mostPorts = 3000             // więcej z jednej maszyny to błąd albo złośliwość
	portBlink = 10 * time.Minute // krótsza przerwa to restart programu, a nie nowe otwarcie
	portStale = 5 * time.Minute  // agent żyje, ale listy nie przysyła
)

type portID struct {
	Agent string `json:"agent"`
	Proto string `json:"proto"`
	Port  int    `json:"port"`
}

type PortRow struct {
	portID
	Addrs     []string `json:"addrs"`
	Proc      string   `json:"proc"`
	Container string   `json:"container"`
	Inner     int      `json:"inner"`
	First     int64    `json:"first"`
	Since     int64    `json:"since"` // od kiedy otwarty bez dłuższej przerwy
	Gone      int64    `json:"gone"`  // 0 = nadal otwarty
	OkBy      string   `json:"ok_by"` // kto oznaczył „Tak ma być”
	OkTs      int64    `json:"ok_ts"`

	Class   string   `json:"class"`
	Label   string   `json:"label"`
	Risk    string   `json:"risk"` // high | mid | low
	Why     string   `json:"why"`
	Todo    string   `json:"todo"`
	Reach   string   `json:"reach"` // net | lan | local
	Public  bool     `json:"public"`
	Notes   []string `json:"notes"`
	SeenIP  string   `json:"seen_ip"` // ostatni gość z internetu
	SeenAt  int64    `json:"seen_at"`
	SeenIPs int      `json:"seen_ips"`
	Silent  bool     `json:"silent"`
}

func (p *PortRow) who() string { return orHost(p.Container, p.Proc) }

// local: port widać tylko z tej samej maszyny.
func (p *PortRow) local() bool {
	return len(p.Addrs) > 0 && !slices.ContainsFunc(p.Addrs, func(a string) bool {
		ip, err := netip.ParseAddr(a)
		return err != nil || !ip.IsLoopback()
	})
}

// connPort: numer, pod którym agent zapisuje połączenia do tej usługi. Dla
// kontenera widzi je w jego wnętrzu, czyli z portem wewnętrznym.
func (p *PortRow) connPort() int {
	if p.Inner > 0 {
		return p.Inner
	}
	return p.Port
}

func (p *PortRow) classify() {
	p.Class = connClass(&Conn{Dir: "in", Proc: p.Proc, Container: p.Container, Port: p.connPort()})
	if p.Class == "docker" && !slices.Contains([]int{2375, 2376, 4243}, p.Port) {
		p.Class = "" // dockerd trzyma też zwykłe porty usług ze Swarma
	}
	p.Label, _, _ = classInfo(p.Class)
	p.Label = orHost(p.Label, "Nierozpoznana usługa")
	if strings.HasPrefix(p.Proc, "portier") {
		p.Label = "Portier"
	}
}

// W sieci lokalnej te usługi są zwyczajne i pytają o hasło, więc sam nasłuch to jeszcze nie alarm.
var lanRisk = map[string]string{"smb": "mid", "nfs": "mid", "winrm": "mid", "rdp": "mid", "ftp": "mid", "p2ppanel": "mid", "rpc": "low", "dc": "low", "hyperv": "low", "veeam": "low"}

// judge ocenia ryzyko i podaje powód oraz radę, po jednym zdaniu.
func (p *PortRow) judge() {
	_, advice, risky := classInfo(p.Class)
	open := p.Reach == "net" || p.Public
	short := "port widać z sieci lokalnej"
	switch {
	case p.Reach == "net":
		short = "z internetu już ktoś się z nim połączył"
	case p.Public:
		short = "maszyna ma publiczny adres, więc port może być otwarty na internet"
	}
	switch {
	case p.Reach == "local":
		p.Risk, p.Why, p.Todo = "low", "Port słucha tylko na adresie tej maszyny, więc nikt z sieci się z nim nie połączy.", "Nic nie trzeba robić."
		return
	case strings.HasPrefix(p.Proc, "portier"):
		p.Risk, p.Why, p.Todo = "low", "To sam Portier, a "+short+".", "Nic nie trzeba robić, dopóki port nie jest otwarty na internet."
		if open {
			p.Risk, p.Todo = "mid", "Zostaw dostęp tylko z sieci lokalnej, przez VPN albo przez proxy z HTTPS."
		}
		return
	case risky && open:
		p.Risk, p.Why = "high", strings.TrimSuffix(advice, ".")+", a "+short+"."
	case risky:
		p.Risk, p.Why = orHost(lanRisk[p.Class], "high"), strings.TrimSuffix(advice, ".")+", a "+short+"."
	case p.Class == "p2p":
		p.Risk, p.Why, p.Todo = "low", "Program do torrentów potrzebuje otwartego portu, żeby wymieniać pliki.", "Nic nie trzeba robić, jeśli to Twój program."
		return
	case open && p.Class == "ssh":
		p.Risk, p.Why, p.Todo = "mid", "SSH jest bezpieczne, ale boty zgadują do niego hasła, a "+short+".", "Zostaw samo logowanie kluczem i wyłącz hasła albo łącz się przez VPN."
		return
	case open && p.Class == "dns":
		p.Risk, p.Why = "mid", "Otwarty serwer DNS bywa używany do atakowania innych, a "+short+"."
	case open && (p.Class == "vpn" || p.Class == "mail" || p.Class == "web" && (p.Port == 80 || p.Port == 443)):
		p.Risk, p.Why, p.Todo = "low", "To usługa, którą zwykle wystawia się do internetu.", "Dbaj o aktualizacje, a jeśli z niej nie korzystasz, wyłącz ją."
		return
	case open && p.Class == "web":
		p.Risk, p.Why = "mid", "To strona lub panel poza zwykłym portem 443, a "+short+"."
	case open && p.Class != "":
		p.Risk, p.Why = "mid", "Ta usługa jest przeznaczona dla sieci lokalnej, a "+short+"."
	case open:
		p.Risk, p.Why = "mid", "Portier nie zna tej usługi, a "+short+"."
	default:
		p.Risk, p.Why, p.Todo = "low", "Port widać z sieci lokalnej, a z internetu nikogo nie widziano.", "Nic nie trzeba robić, jeśli z tego korzystasz."
		if p.Class == "" {
			p.Why = "Portier nie zna tej usługi, ale widać ją tylko z sieci lokalnej i z internetu nikogo nie widziano."
			p.Todo = "Sprawdź, czy znasz ten program, a jeśli nie, wyłącz go."
		}
		return
	}
	switch {
	case p.Risk == "low":
		p.Todo = "Nic nie trzeba robić, dopóki port nie jest przekierowany w routerze."
	case p.Class == "telnet":
		p.Todo = "Wyłącz Telnet i używaj SSH."
	case p.Class == "docker" && p.Container != "":
		p.Todo = fmt.Sprintf("Usuń mapowanie portu %d w docker-compose.yml. Jeśli korzysta z niego inna maszyna, ogranicz je do adresu w sieci lokalnej i wpuść w zaporze tylko tę maszynę.", p.Port)
	case p.Class == "docker":
		p.Todo = "Usuń adres tcp:// z ustawień Dockera i łącz się przez SSH."
	case p.Inner > 0:
		p.Todo = fmt.Sprintf("W docker-compose.yml zmień „%d:%d” na „127.0.0.1:%d:%d” albo usuń ten wpis, a z zewnątrz łącz się przez VPN.", p.Port, p.Inner, p.Port, p.Inner)
	case p.Public:
		p.Todo = fmt.Sprintf("Zablokuj port %d w zaporze dla wszystkich poza Twoimi adresami i łącz się przez VPN.", p.Port)
	case p.Reach == "net":
		p.Todo = fmt.Sprintf("Usuń przekierowanie portu %d w routerze i łącz się przez VPN.", p.Port)
	default:
		p.Todo = fmt.Sprintf("Dopuść w zaporze tej maszyny do portu %d tylko te adresy, które go potrzebują.", p.Port)
	}
}

/* ---------- Zbieranie ---------- */

func (s *Store) portsOrLog(p *Payload, now time.Time) {
	if !p.HasPorts && p.PortsErr == "" {
		return
	}
	if err := s.savePaths(p.Agent, p.Paths); err != nil {
		log.Println("programy:", err)
	}
	if err := s.seePorts(p, now); err != nil {
		log.Println("otwarte porty:", err)
	}
	s.loadServesOrLog()
}

// cleanPorts sprawdza listę agenta i skleja ją do jednego wpisu na port. Gdy na
// jednym porcie słucha kilka programów, liczy się ten widoczny z sieci.
func cleanPorts(in []Listen, agent string) map[portID]*PortRow {
	out := map[portID]*PortRow{}
	for _, l := range in[:min(len(in), mostPorts)] {
		if (l.Proto != "tcp" && l.Proto != "udp") || l.Port < 1 || l.Port > 65535 || l.Inner < 0 || l.Inner > 65535 {
			continue
		}
		x := &PortRow{portID: portID{agent, l.Proto, l.Port}, Proc: clip(l.Proc, 60), Container: clip(l.Container, 100), Inner: l.Inner}
		for _, a := range l.Addrs[:min(len(l.Addrs), 20)] {
			if ip, err := netip.ParseAddr(a); err == nil {
				x.Addrs = append(x.Addrs, ip.Unmap().WithZone("").String())
			}
		}
		if len(x.Addrs) == 0 {
			continue
		}
		o := out[x.portID]
		switch {
		case o == nil || o.local() && !x.local():
			out[x.portID] = x
		case o.local() == x.local():
			for _, a := range x.Addrs {
				if !slices.Contains(o.Addrs, a) && len(o.Addrs) < 20 {
					o.Addrs = append(o.Addrs, a)
				}
			}
		}
	}
	for _, x := range out {
		sort.Strings(x.Addrs)
	}
	return out
}

func (s *Store) seePorts(p *Payload, now time.Time) error {
	s.portMu.Lock()
	defer s.portMu.Unlock()
	ms := now.UnixMilli()
	if !p.HasPorts {
		_, err := s.db.Exec(`INSERT INTO port_agents VALUES(?1,0,0,?2) ON CONFLICT(agent) DO UPDATE SET err=?2`, p.Agent, clip(p.PortsErr, 200))
		return err
	}
	var since int64
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(since),0) FROM port_agents WHERE agent=?`, p.Agent).Scan(&since); err != nil {
		return err
	}
	if since == 0 {
		since = ms
	}
	l, err := s.scanPorts("agent=?", p.Agent)
	if err != nil {
		return err
	}
	old := map[portID]*PortRow{}
	for _, x := range l {
		old[x.portID] = x
	}
	cur := cleanPorts(p.Ports, p.Agent)
	pub := s.publicAddr(p.Agent)
	high := func(x *PortRow) bool {
		x.classify()
		x.reach(nil, pub, nil)
		x.judge()
		return x.Risk == "high"
	}
	var fresh []*PortRow
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO port_agents VALUES(?1,?2,?3,'') ON CONFLICT(agent) DO UPDATE SET since=?2,last=?3,err=''`, p.Agent, since, ms); err != nil {
		return err
	}
	for k, x := range cur {
		o := old[k]
		x.First, x.Since = ms, ms
		if o != nil {
			x.First, x.OkBy = o.First, o.OkBy
			if o.Gone == 0 || ms-o.Gone < portBlink.Milliseconds() {
				x.Since = o.Since
			}
			if x.who() == "" { // agent chwilowo nie odczytał nazwy
				x.Proc, x.Container, x.Inner = o.Proc, o.Container, o.Inner
			}
			if o.Gone == 0 && x.Proc == o.Proc && x.Container == o.Container && x.Inner == o.Inner && slices.Equal(x.Addrs, o.Addrs) {
				continue
			}
		}
		if _, err := tx.Exec(`INSERT INTO ports(agent,proto,port,addrs,proc,container,inner,first,since,gone) VALUES(?,?,?,?,?,?,?,?,?,0)
 ON CONFLICT(agent,proto,port) DO UPDATE SET addrs=excluded.addrs,proc=excluded.proc,container=excluded.container,inner=excluded.inner,since=excluded.since,gone=0`,
			x.Agent, x.Proto, x.Port, strings.Join(x.Addrs, " "), x.Proc, x.Container, x.Inner, x.First, x.Since); err != nil {
			return err
		}
		if ms-since >= learnFor.Milliseconds() && x.OkBy == "" && high(x) && (o == nil || !high(o)) {
			fresh = append(fresh, x)
		}
	}
	for k, o := range old {
		if cur[k] == nil && o.Gone == 0 {
			if _, err := tx.Exec(`UPDATE ports SET gone=? WHERE agent=? AND proto=? AND port=?`, ms, k.Agent, k.Proto, k.Port); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.raise(s.portAlerts(fresh, now)...)
	return nil
}

func portKey(k portID) string {
	return fmt.Sprintf("%sport|%s|%s|%d", ownAlert, k.Agent, k.Proto, k.Port)
}

func portOfAlert(key string) *portID {
	rest, ok := strings.CutPrefix(key, ownAlert+"port|")
	f := strings.Split(rest, "|")
	if !ok || len(f) < 3 {
		return nil
	}
	n, _ := strconv.Atoi(f[len(f)-1])
	return &portID{strings.Join(f[:len(f)-2], "|"), f[len(f)-2], n}
}

func (s *Store) portAlerts(fresh []*PortRow, now time.Time) []*Alert {
	sort.Slice(fresh, func(a, b int) bool { return fresh[a].Port < fresh[b].Port })
	var out []*Alert
	for _, x := range fresh {
		// o usłudze, do której ktoś już wszedł z internetu, mówi alarm „exposed”
		var told int
		if s.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE key=?`, fmt.Sprintf("%sexposed|%s|%s|%d", ownAlert, x.Agent, x.Class, x.connPort())).Scan(&told) == nil && told > 0 {
			continue
		}
		out = append(out, &Alert{Ts: now.UnixMilli(), Key: portKey(x.portID), Sev: 2, Title: fmt.Sprintf("Nowy otwarty port %d na %s", x.Port, x.Agent),
			Text: fmt.Sprintf("%s, program %s. %s %s Jeśli tak ma być, oznacz to w szczegółach portu.", x.Label, orHost(x.who(), "nieznany"), x.Why, x.Todo)})
	}
	if len(out) > 5 { // np. nowy zestaw kontenerów; jeden zbiorczy zamiast lawiny
		return []*Alert{{Ts: now.UnixMilli(), Key: fmt.Sprintf("%sports|%s|%d", ownAlert, fresh[0].Agent, now.UnixMilli()), Sev: 2, Title: "Wiele nowych otwartych portów na " + fresh[0].Agent,
			Text: fmt.Sprintf("Naraz pojawiło się %s wysokiego ryzyka. Lista jest w widoku Otwarte porty.", plural(len(out), "nowy port", "nowe porty", "nowych portów"))}}
	}
	return out
}

func (s *Store) dropPorts(agent string) error {
	s.portMu.Lock()
	defer s.portMu.Unlock()
	_, e1 := s.db.Exec(`DELETE FROM ports WHERE agent=?`, agent)
	_, e2 := s.db.Exec(`DELETE FROM port_agents WHERE agent=?`, agent)
	return errors.Join(e1, e2)
}

// expectPort oznacza port jako zamierzony albo cofa to oznaczenie.
func (s *Store) expectPort(k portID, on bool, who string, now time.Time) error {
	s.portMu.Lock()
	defer s.portMu.Unlock()
	ts := now.UnixMilli()
	if !on {
		who, ts = "", 0
	}
	r, err := s.db.Exec(`UPDATE ports SET ok_by=?,ok_ts=? WHERE agent=? AND proto=? AND port=?`, who, ts, k.Agent, k.Proto, k.Port)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return errors.New("tego portu nie ma już na liście")
	}
	if on {
		_, err = s.db.Exec(`UPDATE alerts SET ack=1,ack_by=?,ack_ts=? WHERE ack=0 AND key=?`, who, ts, portKey(k))
	}
	return err
}

/* ---------- Dostępność z internetu ---------- */

// publicAddr: publiczny adres IPv4 na karcie maszyny, np. u dostawcy hostingu.
// IPv6 pomijamy, bo w domu mają go wszystkie urządzenia, a chroni je router.
func (s *Store) publicAddr(agent string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ip := range s.agentIPs[agent] {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() && !privateAddr(a) {
			return ip
		}
	}
	return ""
}

type portSeen struct {
	ip   string
	last int64
	ips  int
}

type seenKey struct {
	agent, container string
	port             int
}

// portVisits: kto z internetu łączył się z naszymi usługami.
func (s *Store) portVisits() (map[seenKey]*portSeen, error) {
	s.mu.Lock()
	home := map[string][]netip.Prefix{} // własne podsieci IPv6: sąsiad z publicznym adresem to nadal sieć lokalna
	for ag, ips := range s.agentIPs {
		for ip := range ips {
			if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
				home[ag] = append(home[ag], netip.PrefixFrom(a, 64).Masked())
			}
		}
	}
	s.mu.Unlock()
	rows, err := s.db.Query(`SELECT agent,container,port,ip,MAX(last) FROM conns WHERE dir='in' AND lan=0 GROUP BY 1,2,3,4`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[seenKey]*portSeen{}
	for rows.Next() {
		var k seenKey
		var ip string
		var last int64
		if err := rows.Scan(&k.agent, &k.container, &k.port, &ip, &last); err != nil {
			return nil, err
		}
		a, err := netip.ParseAddr(ip)
		if err != nil || isPrivate(ip) || slices.ContainsFunc(home[k.agent], func(p netip.Prefix) bool { return p.Contains(a) }) {
			continue
		}
		x := out[k]
		if x == nil {
			x = &portSeen{}
			out[k] = x
		}
		x.ips++
		if last > x.last {
			x.ip, x.last = ip, last
		}
	}
	return out, rows.Err()
}

// reach ustala dostępność wyłącznie z dowodów. twins to inne porty hosta,
// które prowadzą do tego samego portu w kontenerze.
func (p *PortRow) reach(seen *portSeen, pub string, twins []string) {
	p.Reach, p.Notes = "lan", []string{}
	note := func(f string, a ...any) { p.Notes = append(p.Notes, fmt.Sprintf(f, a...)) }
	if p.local() {
		p.Reach = "local"
		return
	}
	for _, a := range p.Addrs {
		ip, err := netip.ParseAddr(a)
		p.Public = p.Public || pub != "" && err == nil && (ip.IsUnspecified() || a == pub)
	}
	if p.Public {
		note("Maszyna ma publiczny adres %s, więc przed internetem chroni ten port tylko zapora.", pub)
	}
	switch {
	case p.Proto == "udp":
		note("Agent zapisuje tylko połączenia TCP, więc o ruchu do portu UDP nic nie wiadomo.")
	case strings.HasPrefix(p.Proc, "portier"):
		note("Agent nie zapisuje połączeń do samego Portiera, więc nie wiadomo, czy ktoś łączył się z internetu.")
	case p.Proc == "docker-proxy":
		note("Nie udało się ustalić, który to kontener, więc nie widać też jego połączeń. Jeśli Docker trzyma dane w innym katalogu, wpisz go agentowi w PORTIER_DOCKER.")
	case seen != nil && len(twins) > 0:
		note("Z kontenerem łączono się z internetu, ostatnio z %s, ale nie wiadomo przez który port, bo do tego samego miejsca prowadzi też %s.", seen.ip, strings.Join(twins, ", "))
	case seen != nil:
		p.Reach, p.SeenIP, p.SeenAt, p.SeenIPs = "net", seen.ip, seen.last, seen.ips
	}
}

/* ---------- Odczyt ---------- */

func (s *Store) scanPorts(where string, args ...any) ([]*PortRow, error) {
	rows, err := s.db.Query(`SELECT agent,proto,port,addrs,proc,container,inner,first,since,gone,ok_by,ok_ts FROM ports WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*PortRow
	for rows.Next() {
		x := &PortRow{}
		var addrs string
		if err := rows.Scan(&x.Agent, &x.Proto, &x.Port, &addrs, &x.Proc, &x.Container, &x.Inner, &x.First, &x.Since, &x.Gone, &x.OkBy, &x.OkTs); err != nil {
			return nil, err
		}
		x.Addrs = strings.Fields(addrs)
		out = append(out, x)
	}
	return out, rows.Err()
}

type portAgent struct {
	Name     string `json:"name"`
	Last     int64  `json:"last"`     // ostatnia lista
	State    string `json:"state"`    // ok | old | error | silent
	Learning int64  `json:"learning"` // do kiedy zapamiętujemy bez alarmu; 0 = koniec
	Err      string `json:"err"`
}

// portAgents: które maszyny przysyłają listę, a które nie i dlaczego.
func (s *Store) portAgents(now time.Time) (map[string]*portAgent, error) {
	rows, err := s.db.Query(`SELECT agent,since,last,err FROM port_agents`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	got := map[string]*portAgent{}
	for rows.Next() {
		x := &portAgent{}
		var since int64
		if err := rows.Scan(&x.Name, &since, &x.Last, &x.Err); err != nil {
			return nil, err
		}
		if end := since + learnFor.Milliseconds(); since > 0 && end > now.UnixMilli() {
			x.Learning = end
		}
		got[x.Name] = x
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_, agents := s.Sources()
	out := map[string]*portAgent{}
	for _, a := range agents {
		if a.OS != "linux" && a.OS != "windows" {
			continue
		}
		x := got[a.Name]
		if x == nil {
			x = &portAgent{Name: a.Name}
		}
		out[a.Name] = x
		switch {
		case x.Err != "":
			x.State = "error"
		case a.Last-x.Last > portStale.Milliseconds():
			x.State = "old"
		case now.UnixMilli()-a.Last > portStale.Milliseconds():
			x.State = "silent"
		default:
			x.State = "ok"
		}
	}
	return out, nil
}

func (s *Store) Ports(now time.Time) ([]*PortRow, map[string]*portAgent, error) {
	l, err := s.scanPorts("1")
	if err != nil {
		return nil, nil, err
	}
	agents, err := s.portAgents(now)
	if err != nil {
		return nil, nil, err
	}
	seen, err := s.portVisits()
	if err != nil {
		return nil, nil, err
	}
	key := func(x *PortRow) seenKey { return seenKey{x.Agent, x.Container, x.connPort()} }
	same := map[seenKey][]*PortRow{}
	for _, x := range l {
		if x.Inner > 0 && x.Proto == "tcp" && x.Gone == 0 && !x.local() {
			same[key(x)] = append(same[key(x)], x)
		}
	}
	pub := map[string]string{}
	for a := range agents {
		pub[a] = s.publicAddr(a)
	}
	for _, x := range l {
		var twins []string
		for _, y := range same[key(x)] {
			if y != x {
				twins = append(twins, strconv.Itoa(y.Port))
			}
		}
		if a := agents[x.Agent]; a == nil || a.State != "ok" {
			x.Silent = true
		}
		x.classify()
		x.reach(seen[key(x)], pub[x.Agent], twins)
		x.judge()
	}
	rank := map[string]int{"high": 0, "mid": 1, "low": 2, "net": 0, "lan": 1, "local": 2}
	sort.Slice(l, func(a, b int) bool {
		x, y := l[a], l[b]
		switch {
		case (x.OkBy == "") != (y.OkBy == ""):
			return x.OkBy == ""
		case x.Risk != y.Risk:
			return rank[x.Risk] < rank[y.Risk]
		case x.Reach != y.Reach:
			return rank[x.Reach] < rank[y.Reach]
		case x.Agent != y.Agent:
			return x.Agent < y.Agent
		case x.Port != y.Port:
			return x.Port < y.Port
		}
		return x.Proto < y.Proto
	})
	return l, agents, nil
}

func (s *Server) portList(r *http.Request) (any, error) {
	f, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	for field := range ipFields { // port to nie gość, więc cechy adresu go nie dotyczą
		f = f.without(field)
	}
	all, agents, err := s.st.Ports(time.Now())
	if err != nil {
		return nil, err
	}
	out := []*PortRow{}
	for _, x := range all {
		if f.row(&IPInfo{}, x.Agent, x.who(), x.Proc, strconv.Itoa(x.Port), x.Proto, x.Label, x.SeenIP, strings.Join(x.Addrs, " ")) {
			out = append(out, x)
		}
	}
	al := []*portAgent{}
	for _, a := range agents {
		al = append(al, a)
	}
	sort.Slice(al, func(a, b int) bool { return al[a].Name < al[b].Name })
	return map[string]any{"ports": out, "agents": al}, nil
}

func (s *Server) portOne(r *http.Request) (any, error) {
	q := r.URL.Query()
	n, _ := strconv.Atoi(q.Get("port"))
	id := portID{q.Get("agent"), q.Get("proto"), n}
	all, _, err := s.st.Ports(time.Now())
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(all, func(x *PortRow) bool { return x.portID == id })
	if i < 0 {
		return nil, errors.New("tego portu nie ma już na liście")
	}
	x := all[i]
	conns := []*ConnRow{}
	if x.Proto == "tcp" {
		if conns, err = s.st.Conns("agent=? AND dir='in' AND container=? AND port=? ORDER BY lan,last DESC LIMIT 60", x.Agent, x.Container, x.connPort()); err != nil {
			return nil, err
		}
		if err := s.st.fillLogins(conns); err != nil {
			return nil, err
		}
	}
	return map[string]any{"port": x, "conns": conns, "days": cfg().Days}, nil
}
