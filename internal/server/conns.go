package server

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Historia połączeń TCP. Agent co kilka sekund przysyła listę otwartych, a
// serwer robi z niej ciąg: początek, koniec, ilość danych i czy było logowanie.

const connSchema = `
CREATE TABLE IF NOT EXISTS conns(id INTEGER PRIMARY KEY, agent TEXT, dir TEXT, proc TEXT, container TEXT, ip TEXT, port INTEGER, class TEXT, lan INTEGER,
 first INTEGER, last INTEGER, ended INTEGER, n INTEGER, peak INTEGER, down INTEGER, up INTEGER, lost INTEGER);
CREATE INDEX IF NOT EXISTS co_last ON conns(last);
CREATE INDEX IF NOT EXISTS co_ip ON conns(ip,last);
CREATE INDEX IF NOT EXISTS co_open ON conns(ended) WHERE ended=0;
`

const (
	connRejoin = 60 * 1000      // powrót w tym czasie to dalej to samo połączenie
	connGap    = 60 * 1000      // dłuższa cisza agenta: końca nie znamy dokładnie
	connRecent = 10 * 60 * 1000 // tyle pamiętamy zakończone, bo router liczy dane z opóźnieniem
	keepP2P    = 48 * time.Hour
	keepLAN    = 7 * 24 * time.Hour
)

type ConnRow struct {
	Conn
	ID    int64  `json:"id"`
	Agent string `json:"agent"`
	Class string `json:"class"`
	First int64  `json:"first"`
	Last  int64  `json:"last"`
	Ended int64  `json:"ended"` // 0 = nie widzieliśmy końca
	N     int    `json:"n"`     // ile razy łączył się w tym czasie
	Peak  int    `json:"peak"`  // najwięcej równoległych
	Down  int64  `json:"down"`  // odebrane przez maszynę; -1 = nie zmierzono
	Up    int64  `json:"up"`
	Lost  bool   `json:"lost"` // koniec przypadł, gdy agent milczał

	State   string     `json:"state"` // live | ended | unknown
	Label   string     `json:"label"` // rodzaj usługi po ludzku
	Name    string     `json:"name"`
	Verdict string     `json:"verdict"`
	Private bool       `json:"private"`
	Geo     Geo        `json:"geo"`
	Login   *connLogin `json:"login,omitempty"`
	lists   []string

	dirty, touched bool // dirty: zapisz zaraz, touched: przy najbliższym zapisie zbiorczym
}

type connLogin struct {
	State string `json:"state"` // ok | fail | none | unknown | na
	Text  string `json:"text"`
	Why   string `json:"why"`
	Event int64  `json:"event,omitempty"`
}

/* ---------- Rodzaj usługi ---------- */

// Program rozstrzyga przed portem: qBittorrent na porcie 5913 to nie VNC.
var connClasses = []struct {
	id, name string
	risky    bool
	procs    []string
	ports    []int
	advice   string
}{
	{"ssh", "SSH", false, []string{"sshd", "dropbear"}, []int{22}, ""},
	{"vnc", "VNC (zdalny pulpit)", true, []string{"winvnc", "tvnserver", "x11vnc", "xvnc", "x0vncserver", "vncserver", "wayvnc", "vino-server", "uvnc"}, []int{5900, 5901, 5902, 5903, 5800}, "VNC często ma słabe hasło albo żadnego."},
	{"rdp", "RDP (zdalny pulpit)", true, []string{"xrdp"}, []int{3389}, "Boty zgadują hasła RDP przez całą dobę."},
	{"db", "Baza danych", true, []string{"mysqld", "mariadbd", "postgres", "sqlservr", "mongod", "redis-server", "valkey-server", "memcached"}, []int{1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017}, "Z bazą powinny rozmawiać tylko Twoje aplikacje."},
	{"smb", "Udziały plików (SMB)", true, []string{"smbd"}, []int{139, 445}, "Przez otwarte udziały rozchodzi się ransomware."},
	{"docker", "Sterowanie Dockerem", true, []string{"dockerd"}, []int{2375, 2376}, "Kto ma ten dostęp, przejmuje cały serwer."},
	{"winrm", "Zdalne zarządzanie Windows (WinRM)", true, nil, []int{5985, 5986}, "Służy do pełnego zarządzania serwerem."},
	{"telnet", "Telnet", true, []string{"telnetd", "in.telnetd"}, []int{23}, "Telnet przesyła hasła otwartym tekstem."},
	{"ftp", "FTP", true, []string{"vsftpd", "proftpd", "pure-ftpd"}, []int{21}, "FTP przesyła hasła otwartym tekstem."},
	{"nfs", "Udziały plików (NFS)", true, nil, []int{2049}, "NFS zwykle nie pyta o hasło, tylko ufa adresowi."},
	{"rpc", "Usługi systemowe Windows (RPC)", true, nil, []int{135, 593}, "RPC służy komputerom w sieci lokalnej, a nie z internetu."},
	{"dns", "DNS", false, []string{"named", "unbound", "dnsmasq", "systemd-resolve", "pihole-ftl", "coredns"}, []int{53, 853}, ""},
	{"mail", "Poczta", false, []string{"dovecot", "exim"}, []int{25, 110, 143, 465, 587, 993, 995}, ""},
	{"vpn", "VPN", false, []string{"openvpn", "tailscaled"}, []int{500, 1194, 4500, 51820}, ""},
	{"dc", "Kontroler domeny (Active Directory)", true, []string{"lsass", "ntds", "samba-ad"}, []int{88, 389, 464, 636, 3268, 3269, 9389}, "Przez te porty komputery logują się do domeny, więc nie powinny być dostępne z internetu."},
	{"hyperv", "Hyper-V", true, []string{"vmms"}, []int{2179}, "Tędy steruje się maszynami wirtualnymi."},
	{"veeam", "Kopie zapasowe Veeam", true, []string{"veeam"}, []int{6160, 6161, 6162, 6163, 6164, 6165, 6166, 6167, 6168, 6169, 6170}, "Kto przejmie kopie zapasowe, może je usunąć."},
	{"radius", "RADIUS (logowanie do Wi-Fi i VPN)", false, []string{"radiusd", "freeradius"}, []int{1812, 1813}, ""},
	{"ntp", "Czas (NTP)", false, []string{"ntpd", "chronyd"}, []int{123}, ""},
	{"names", "Nazwy w sieci lokalnej", false, []string{"avahi-daemon", "nmbd"}, []int{137, 138, 5353, 5355}, ""},
	{"print", "Drukowanie", false, []string{"cupsd"}, []int{631, 9100}, ""},
	{"web", "Strony WWW", false, []string{"nginx", "caddy", "traefik", "apache2", "httpd", "haproxy", "w3wp"}, []int{80, 443, 8080, 8443}, ""},
}

var p2pProcs = []string{"qbittorrent", "transmission", "deluge", "rtorrent", "utorrent", "bittorrent", "biglybt", "azureus", "vuze", "tixati", "ktorrent", "aria2c"}

// Programy torrent mają na tych portach swój panel WWW, a nie wymianę plików.
var p2pPanel = []int{8080, 8081, 8090, 8112, 9091}

func connClass(c *Conn) string {
	proc, box := strings.ToLower(c.Proc), strings.ToLower(c.Container)
	for _, p := range p2pProcs {
		if strings.HasPrefix(proc, p) || strings.Contains(box, p) {
			if c.Dir == "in" && slices.Contains(p2pPanel, c.Port) {
				return "p2ppanel"
			}
			return "p2p"
		}
	}
	if c.Dir != "in" {
		return ""
	}
	// serwer WWW może przekazywać ruch do bazy, więc jego nazwa jest na końcu
	for _, step := range []struct{ web, proc bool }{{false, true}, {false, false}, {true, true}, {true, false}} {
		for _, k := range connClasses {
			if (k.id == "web") != step.web {
				continue
			}
			if !step.proc && slices.Contains(k.ports, c.Port) {
				return k.id
			}
			if step.proc && slices.ContainsFunc(k.procs, func(p string) bool { return strings.HasPrefix(proc, p) }) {
				return k.id
			}
		}
	}
	return ""
}

func classInfo(id string) (name, advice string, risky bool) {
	switch id {
	case "p2p":
		return "Torrent", "", false
	case "p2ppanel":
		return "Panel programu do torrentów", "Kto wejdzie do panelu, może uruchamiać polecenia na serwerze.", true
	}
	for _, k := range connClasses {
		if k.id == id {
			return k.name, k.advice, k.risky
		}
	}
	return "", "", false
}

/* ---------- Zbieranie ---------- */

func connKey(c *Conn) string {
	return fmt.Sprintf("%s|%s|%s|%s|%d", c.Dir, c.Proc, c.Container, c.IP, c.Port)
}

func (x *ConnRow) end(ms int64) {
	x.Ended, x.Open, x.Lost, x.dirty = x.Last, 0, ms-x.Last > connGap, true
}

func (s *Store) updateConns(p *Payload, now time.Time) ([]*Event, []*Alert) {
	ms := now.UnixMilli()
	m := s.conns[p.Agent]
	if m == nil {
		m = map[string]*ConnRow{}
		s.conns[p.Agent] = m
	}
	cur := map[string]*Conn{}
	var keys []string
	for _, c := range p.Conns {
		if c.IP = usableIP(c.IP); c.IP == "" {
			continue
		}
		k := connKey(&c)
		if x := cur[k]; x != nil {
			x.Open += c.Open
			continue
		}
		cur[k] = &c
		keys = append(keys, k)
	}
	for k, x := range m {
		switch {
		case x.Ended == 0 && (cur[k] == nil || ms-x.Last > connRecent):
			x.end(ms)
		case x.Ended > 0 && ms-x.Ended > connRecent && !x.dirty && !x.touched:
			delete(m, k)
		}
	}
	var evs []*Event
	var alerts []*Alert
	for _, k := range keys {
		c, x := cur[k], m[k]
		if x != nil && x.Ended > 0 && ms-x.Ended > connRejoin {
			if x.dirty || x.touched {
				s.connQ = append(s.connQ, x)
			}
			x = nil
		}
		fresh := x == nil || x.Ended > 0
		if x == nil {
			x = &ConnRow{Conn: *c, Agent: p.Agent, Class: connClass(c), First: ms, Down: -1, Up: -1}
			m[k] = x
		}
		if fresh {
			x.N, x.Ended, x.Lost, x.dirty = x.N+1, 0, false, true
		}
		x.Last, x.Open, x.Peak, x.touched = ms, c.Open, max(x.Peak, c.Open), true

		if x.Class == "p2p" {
			s.p2pSeen(x, ms, fresh)
			continue // setki przypadkowych adresów: są w historii połączeń, nie w zdarzeniach
		}
		if a := s.exposed(x, ms); fresh && a != nil {
			alerts = append(alerts, a)
		}
		full := p.Agent + "|" + k
		last := s.seen[full]
		s.seen[full] = ms
		if isPrivate(c.IP) || ms-last < 30*60000 || (c.Dir == "in" && (c.Port == 80 || c.Port == 443)) {
			continue // ruch WWW opisują już logi
		}
		e := &Event{Ts: ms, Agent: p.Agent, Source: "Połączenia", Kind: "conn", Service: c.Who(), IP: c.IP, Status: c.Port, Method: c.Dir}
		if c.Dir == "in" {
			e.Text = "Połączenie przychodzące do " + portName(c.Port) + " na " + p.Agent
			if c.Who() != "" {
				e.Text += " (" + c.Who() + ")"
			}
		} else {
			e.Text = orHost(c.Who(), "Program") + " na " + p.Agent + " łączy się na zewnątrz do " + portName(c.Port)
		}
		evs = append(evs, e)
	}
	return evs, alerts
}

// torrents: czy na tej maszynie działa program do torrentów.
func (s *Store) torrents(agent string) bool {
	for _, x := range s.conns[agent] {
		if x.Class == "p2p" || x.Class == "p2ppanel" {
			return true
		}
	}
	return false
}

// exposed: ktoś z internetu dotarł do usługi, która nie powinna być publiczna.
func (s *Store) exposed(x *ConnRow, ms int64) *Alert {
	name, advice, risky := classInfo(x.Class)
	if !risky || x.Dir != "in" || isPrivate(x.IP) {
		return nil
	}
	if _, trusted, _ := s.book.Find(x.IP); trusted {
		return nil
	}
	from := x.IP
	if c := countryPL(s.geo.Lookup(x.IP).CC); c != "" {
		from += ", " + c
	}
	return &Alert{Ts: ms, Key: fmt.Sprintf("%sexposed|%s|%s|%d", ownAlert, x.Agent, x.Class, x.Port), IP: x.IP, Sev: 2, Title: name + ": usługa dostępna z internetu",
		Text: fmt.Sprintf("%s, port %d na %s, przyjął połączenie z internetu (%s). To jeszcze nie znaczy, że ktoś się zalogował. %s Jeśli dostęp nie jest celowy, usuń przekierowanie portu w routerze i łącz się przez VPN.", orHost(x.Who(), "Nieznany program"), x.Port, x.Agent, from, advice)}
}

// creditConns dolicza zmierzone dane do połączeń maszyny agent.
func (s *Store) creditConns(agent string, n *NetSample, now time.Time) {
	own := s.agentIPs[agent]
	if len(n.Flows) == 0 || len(own) == 0 || len(s.conns[agent]) == 0 {
		return
	}
	by := map[string][]*ConnRow{}
	for _, x := range s.conns[agent] {
		by[x.IP] = append(by[x.IP], x)
	}
	for _, f := range n.Flows {
		if f.Proto != "TCP" || f.Down < 0 || f.Up < 0 {
			continue
		}
		in, out, served, down, up := cleanIP(f.In), cleanIP(f.Out), f.Served, f.Down, f.Up
		if !own[in] {
			if !own[out] {
				continue
			}
			out, served, down, up = in, !served, up, down
		}
		if x := pickConn(by[out], f.Port, served); x != nil {
			x.Down, x.Up, x.touched = max(x.Down, 0)+down, max(x.Up, 0)+up, true
			if x.Class == "p2p" {
				s.p2pBytes(x, now.UnixMilli(), down, up)
			}
		}
	}
}

// pickConn dopasowuje przepływ do połączenia. Port bywa inny (mapowanie w
// Dockerze) albo strony są zamienione, więc bez dokładnego trafienia wybieramy
// tylko wtedy, gdy z tym adresem rozmawia dokładnie jeden program.
func pickConn(l []*ConnRow, port int, served bool) *ConnRow {
	pick := func(ok func(*ConnRow) bool) (best *ConnRow, n int) {
		for _, open := range []bool{true, false} {
			for _, x := range l {
				if (x.Ended == 0) == open && ok(x) {
					n++
					if best == nil || x.Last > best.Last {
						best = x
					}
				}
			}
			if n > 0 {
				return best, n
			}
		}
		return nil, 0
	}
	if x, n := pick(func(x *ConnRow) bool { return x.Port == port && (x.Dir == "in") == served }); n > 0 {
		return x
	}
	if x, n := pick(func(*ConnRow) bool { return true }); n == 1 {
		return x
	}
	return nil
}

/* ---------- Zapis ---------- */

const connCols = `id,agent,dir,proc,container,ip,port,class,first,last,ended,n,peak,down,up,lost`

// saveConns zapisuje zmiany. Bez all tylko początki i końce, żeby nie pisać co 3 sekundy.
func (s *Store) saveConns(all bool) error {
	var l []*ConnRow
	for _, x := range s.connQ {
		if s.apart(x) {
			l = append(l, x)
		}
	}
	for _, m := range s.conns {
		for _, x := range m {
			switch {
			case !x.dirty && !(all && x.touched):
			case s.apart(x):
				l = append(l, x)
			default: // policzone zbiorczo
				x.dirty, x.touched = false, false
			}
		}
	}
	if len(l) == 0 && !all {
		s.connQ = nil
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ids := make([]int64, len(l))
	for i, x := range l {
		ids[i] = x.ID
		if x.ID > 0 {
			_, err = tx.Exec(`UPDATE conns SET last=?,ended=?,n=?,peak=?,down=?,up=?,lost=? WHERE id=?`, x.Last, x.Ended, x.N, x.Peak, x.Down, x.Up, x.Lost, x.ID)
		} else {
			var r sql.Result
			if r, err = tx.Exec(`INSERT INTO conns(agent,dir,proc,container,ip,port,class,lan,first,last,ended,n,peak,down,up,lost) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				x.Agent, x.Dir, x.Proc, x.Container, x.IP, x.Port, x.Class, isPrivate(x.IP), x.First, x.Last, x.Ended, x.N, x.Peak, x.Down, x.Up, x.Lost); err == nil {
				ids[i], err = r.LastInsertId()
			}
		}
		if err != nil {
			return err
		}
	}
	if all {
		if err := s.saveP2P(tx); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if all {
		s.savedP2P(time.Now())
	}
	for i, x := range l {
		x.ID, x.dirty, x.touched = ids[i], false, false
	}
	s.connQ = nil
	return nil
}

func (s *Store) saveConnsOrLog(all bool) {
	if err := s.saveConns(all); err != nil {
		log.Println("historia połączeń:", err)
	}
}

// dropConns kończy połączenia maszyny usuniętej z listy.
func (s *Store) dropConns(agent string) {
	for _, x := range s.conns[agent] {
		if x.Ended == 0 {
			x.end(x.Last)
			x.Lost = true
		}
		s.connQ = append(s.connQ, x)
	}
	delete(s.conns, agent)
	s.saveConnsOrLog(true)
}

func (s *Store) scanConns(where string, args ...any) ([]*ConnRow, error) {
	rows, err := s.db.Query(`SELECT `+connCols+` FROM conns WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ConnRow{}
	for rows.Next() {
		x := &ConnRow{}
		if err := rows.Scan(&x.ID, &x.Agent, &x.Dir, &x.Proc, &x.Container, &x.IP, &x.Port, &x.Class, &x.First, &x.Last, &x.Ended, &x.N, &x.Peak, &x.Down, &x.Up, &x.Lost); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) loadConns() error {
	l, err := s.scanConns("ended=0")
	for _, x := range l {
		if s.conns[x.Agent] == nil {
			s.conns[x.Agent] = map[string]*ConnRow{}
		}
		s.conns[x.Agent][connKey(&x.Conn)] = x
	}
	return err
}

/* ---------- Odczyt ---------- */

// Conns czyta historię i nakłada na nią najświeższy stan z pamięci.
func (s *Store) Conns(where string, args ...any) ([]*ConnRow, error) {
	l, err := s.scanConns(where, args...)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dressConns(l), nil
}

// livePeers: torrenty znane tylko z pamięci, bo nie mają własnego wiersza.
func (s *Store) livePeers(from int64) []*ConnRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	var l []*ConnRow
	for _, m := range s.conns {
		for _, x := range m {
			if x.Class == "p2p" && x.ID == 0 && x.Last >= from {
				c := *x
				l = append(l, &c)
			}
		}
	}
	return s.dressConns(l)
}

// dressConns dokłada nazwy, oceny i stan. Wywołujący trzyma blokadę.
func (s *Store) dressConns(l []*ConnRow) []*ConnRow {
	fresh := map[int64]*ConnRow{}
	for _, m := range s.conns {
		for _, x := range m {
			fresh[x.ID] = x
		}
	}
	now := time.Now().UnixMilli()
	info := map[string]*IPInfo{}
	for i, x := range l {
		if f := fresh[x.ID]; f != nil && x.ID > 0 {
			c := *f
			x, l[i] = &c, &c
		}
		v := info[x.IP]
		if v == nil {
			p := s.ips[x.IP]
			if p == nil {
				p = &IPInfo{IP: x.IP}
			}
			w := s.view(p)
			v = &w
			info[x.IP] = v
		}
		x.Name, x.Verdict, x.Private, x.Geo, x.lists = v.Name, v.Verdict, v.Private, v.Geo, v.Lists
		x.Label, _, _ = classInfo(x.Class)
		x.State = "ended"
		if x.Ended == 0 {
			x.State = "live"
			if a := s.agents[x.Agent]; a == nil || now-a.Last > connGap {
				x.State = "unknown" // agent milczy, więc nie wiemy, co jest otwarte
			}
		}
	}
	return l
}

func (x *ConnRow) until() int64 {
	if x.Ended > 0 {
		return x.Ended
	}
	return max(x.Last, time.Now().UnixMilli())
}

// loginFor: czy zdarzenie logowania mogło pójść tym połączeniem.
func (x *ConnRow) loginFor(e *Event) bool {
	const slack = 30000 // zegary maszyn trochę się różnią
	if e.IP != x.IP || e.Ts < x.First-slack || e.Ts > x.until()+slack {
		return false
	}
	system := e.Service == "ssh" || e.Service == "rdp" || e.Service == "windows" || e.Service == "vnc"
	switch x.Class {
	case "web":
		return !system // aplikacja za serwerem WWW może działać na innej maszynie
	case "ssh":
		return e.Service == "ssh" && e.Agent == x.Agent
	case "rdp":
		return (e.Service == "rdp" || e.Service == "windows") && e.Agent == x.Agent
	case "smb":
		return e.Service == "windows" && e.Agent == x.Agent
	case "vnc":
		return e.Service == "vnc" && e.Agent == x.Agent
	case "p2ppanel":
		if x.isQB() {
			return e.Service == "qbittorrent" && e.Agent == x.Agent
		}
	}
	return !system && e.Agent == x.Agent && e.Service != "" && strings.EqualFold(e.Service, x.Who())
}

func (x *ConnRow) isQB() bool {
	return strings.Contains(strings.ToLower(x.Proc+" "+x.Container), "qbittorrent")
}

func (s *Store) fillLogins(l []*ConnRow) error {
	var ips []string
	from, to := int64(1<<62), int64(0)
	for _, x := range l {
		if x.Dir == "in" && x.Class != "p2p" {
			ips = append(ips, x.IP)
			from, to = min(from, x.First), max(to, x.until())
		}
	}
	by := map[string][]*Event{}
	if len(ips) > 0 {
		rows, err := s.db.Query(`SELECT id,ts,agent,service,ip,user,outcome FROM events WHERE ip IN (SELECT value FROM json_each(?)) AND ts>=? AND ts<=? AND kind='login' ORDER BY ts`, jsonList(ips), from-60000, to+60000)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e := &Event{}
			if err := rows.Scan(&e.ID, &e.Ts, &e.Agent, &e.Service, &e.IP, &e.User, &e.Outcome); err != nil {
				return err
			}
			by[e.IP] = append(by[e.IP], e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for _, x := range l {
		x.Login = x.login(by[x.IP])
	}
	return nil
}

func (x *ConnRow) login(evs []*Event) *connLogin {
	if x.Dir != "in" {
		return &connLogin{State: "na", Text: "Nie dotyczy", Why: "To Twoja maszyna połączyła się na zewnątrz, więc nikt się do niej nie logował."}
	}
	if x.Class == "p2p" {
		return &connLogin{State: "na", Text: "Nie dotyczy", Why: "Port torrentów służy do wymiany plików i nie ma w nim logowania."}
	}
	var ok, fail *Event
	fails := 0
	for _, e := range evs {
		if !x.loginFor(e) {
			continue
		}
		switch e.Outcome {
		case "ok":
			ok = e
		case "fail":
			fail = e
			fails++
		}
	}
	switch {
	case ok != nil:
		if ok.User == "" {
			return &connLogin{State: "ok", Text: "Tak", Event: ok.ID, Why: "W czasie tego połączenia log usługi " + serviceLabel(ok.Service) + " zapisał udane logowanie z tego adresu, ale bez nazwy konta."}
		}
		return &connLogin{State: "ok", Text: "Tak, konto " + ok.User, Event: ok.ID, Why: "W czasie tego połączenia log usługi " + serviceLabel(ok.Service) + " zapisał udane logowanie z tego adresu."}
	case fail != nil:
		return &connLogin{State: "fail", Text: "Nie, " + plural(fails, "nieudana próba", "nieudane próby", "nieudanych prób"), Event: fail.ID, Why: "W czasie tego połączenia log zapisał tylko nieudane próby z tego adresu."}
	case x.Class == "ssh" || x.Class == "rdp" || x.Class == "smb":
		return &connLogin{State: "none", Text: "Brak śladu w logach", Why: "W tym czasie nie ma w logach ani udanego, ani nieudanego logowania z tego adresu. Zwykle to skaner, który rozłączył się przed podaniem hasła."}
	case x.Class == "vnc":
		return &connLogin{State: "unknown", Text: "Brak śladu w logach", Why: "Portier nie znalazł logowania VNC z tego adresu w tym czasie. Samo połączenie nie oznacza, że ktoś wszedł. Wynik logowania Portier zna tylko na Windows, z programów TightVNC, UltraVNC i RealVNC. Inne nie zapisują go razem z adresem."}
	case x.Class == "p2ppanel" && x.isQB():
		return &connLogin{State: "unknown", Text: "Brak śladu w logach", Why: "W logu qBittorrenta nie ma w tym czasie logowania z tego adresu. Mogło trwać wcześniejsze zalogowanie, logowanie może być wyłączone dla sieci lokalnej albo log jest wyłączony lub leży w nietypowym miejscu."}
	case x.Class == "web":
		return &connLogin{State: "unknown", Text: "Brak śladu w logach", Why: "Zwykłe oglądanie strony nie zostawia śladu logowania. Logowanie do aplikacji widać tylko wtedy, gdy zapisuje je ona w logach z adresem gościa."}
	}
	return &connLogin{State: "unknown", Text: "Nie wiadomo", Why: "Portier widzi samo połączenie, ale nie zna logów logowania tego programu. Sprawdź je w samym programie."}
}

type p2pGroup struct {
	Agent string `json:"agent"`
	Who   string `json:"who"`
	Live  int    `json:"live"`
	Ended int    `json:"ended"`
	IPs   int    `json:"ips"`
	Down  int64  `json:"down"`
	Up    int64  `json:"up"`
	Last  int64  `json:"last"`
	seen  map[string]bool
}

func (x *ConnRow) side() string {
	switch {
	case x.Private:
		return "lan"
	case x.Dir == "in":
		return "in"
	}
	return "out"
}

func (s *Server) connList(r *http.Request) (any, error) {
	most := 300
	if r.URL.Query().Get("all") == "1" {
		most = exportMax
	}
	f, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	side, state, group := q.Get("side"), q.Get("state"), q.Get("group")
	all, err := s.st.Conns("last>=? OR ended=0", f.from)
	if err != nil {
		return nil, err
	}
	all = append(all, s.st.livePeers(f.from)...)
	var out []*ConnRow
	groups := map[string]*p2pGroup{}
	sides, states := map[string]int{}, map[string]int{}
	info := &IPInfo{}
	for _, x := range all {
		*info = IPInfo{IP: x.IP, Name: x.Name, Verdict: x.Verdict, Private: x.Private, Geo: x.Geo, Lists: x.lists}
		if !f.row(info, x.Agent, x.Who(), x.Proc, strconv.Itoa(x.Port), x.Label) {
			continue
		}
		st := "ended"
		if x.State == "live" {
			st = "live"
		}
		if x.Class == "p2p" {
			k := x.Agent + "|" + x.Who()
			g := groups[k]
			if g == nil {
				g = &p2pGroup{Agent: x.Agent, Who: x.Who(), Down: -1, Up: -1, seen: map[string]bool{}}
				groups[k] = g
			}
			if st == "live" {
				g.Live++
			} else {
				g.Ended++
			}
			g.seen[x.IP], g.Last = true, max(g.Last, x.Last)
			if x.Down >= 0 {
				g.Down, g.Up = max(g.Down, 0)+x.Down, max(g.Up, 0)+x.Up
			}
			if group == k && (state == "" || state == st) {
				out = append(out, x)
			}
			continue
		}
		if group != "" {
			continue
		}
		okSide, okState := side == "" || side == x.side(), state == "" || state == st
		if okState {
			sides[x.side()]++
		}
		if okSide {
			states[st]++
		}
		if okSide && okState {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if (x.State == "live") != (y.State == "live") {
			return x.State == "live"
		}
		if x.State == "live" && x.First != y.First {
			return x.First > y.First
		}
		if x.Last != y.Last {
			return x.Last > y.Last
		}
		return x.ID > y.ID
	})
	total := len(out)
	out = out[:min(total, most)]
	if err := s.st.fillLogins(out); err != nil {
		return nil, err
	}
	for _, g := range groups {
		g.IPs = len(g.seen)
	}
	if !f.hasIPTerms() && f.q == "" { // sumy nie znają adresów, więc przy takim filtrze zostają same wiersze
		sums, err := s.st.p2pGroups(f.from)
		if err != nil {
			return nil, err
		}
		clear(groups)
		for k, g := range sums {
			if f.row(info, g.Agent, g.Who) {
				groups[k] = g
			}
		}
	}
	gl := []*p2pGroup{}
	for _, g := range groups {
		gl = append(gl, g)
	}
	sort.Slice(gl, func(a, b int) bool { return gl[a].Agent+gl[a].Who < gl[b].Agent+gl[b].Who })
	return map[string]any{"rows": append([]*ConnRow{}, out...), "total": total, "groups": gl, "sides": sides, "states": states}, nil
}

func (s *Server) connOne(r *http.Request) (any, error) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	l, err := s.st.Conns("id=?", id)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, fmt.Errorf("tego połączenia nie ma już w historii")
	}
	if err := s.st.fillLogins(l); err != nil {
		return nil, err
	}
	x := l[0]
	s.st.mu.Lock()
	metered := s.st.metered[x.Agent]
	s.st.mu.Unlock()
	return map[string]any{"conn": x, "metered": metered}, nil
}
