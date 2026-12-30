package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
	_ "modernc.org/sqlite"
)

// IPInfo to podsumowanie wszystkiego, co wiemy o jednym adresie.
type IPInfo struct {
	IP        string             `json:"ip"`
	First     int64              `json:"first"`
	Last      int64              `json:"last"`
	Web       int                `json:"web"`
	WebErr    int                `json:"web_err"`
	LoginFail int                `json:"login_fail"`
	LoginOK   int                `json:"login_ok"`
	Conns     int                `json:"conns"`
	Tags      map[string]int     `json:"tags"`
	Geo       Geo                `json:"geo"`
	W         map[string]float64 `json:"w,omitempty"` // wagi do oceny, słabną z czasem
	WAt       int64              `json:"wat,omitempty"`
	LastBad   int64              `json:"last_bad,omitempty"`

	LastIn  int64 `json:"last_in,omitempty"`  // ostatnio łączył się z nami
	LastOut int64 `json:"last_out,omitempty"` // ostatnio łączyła się z nim nasza maszyna
	In      bool  `json:"in,omitempty"`       // w wybranym okresie
	Out     bool  `json:"out,omitempty"`

	Name     string   `json:"name"`
	Trusted  bool     `json:"trusted"`
	Labelled bool     `json:"labelled"`
	Lists    []string `json:"lists,omitempty"` // listy zagrożeń, liczone na nowo przy każdym użyciu
	Private  bool     `json:"private"`
	Verdict  string   `json:"verdict"`
	Score    int      `json:"score"`
	Manual   bool     `json:"manual"` // ocenę ustawił człowiek
	dirty    bool
}

type Alert struct {
	ID    int64  `json:"id"`
	Ts    int64  `json:"ts"`
	Key   string `json:"-"`
	IP    string `json:"ip"`
	Sev   int    `json:"sev"`
	Title string `json:"title"`
	Text  string `json:"text"`

	Urg   int    `json:"urg"` // pilność, uzupełnia dress
	Where string `json:"where"`
	Todo  string `json:"todo"`
}

type SourceStat struct {
	Box      bool `json:"-"`     // agent widzi ten kontener
	On       bool `json:"on"`    // włączone w panelu
	Offer    bool `json:"offer"` // można czytać po włączeniu w panelu
	probes   map[string]*probe
	Had      bool   `json:"had"`  // w bazie są zdarzenia z tego źródła
	Read     int64  `json:"read"` // linie bez adresu IP, których agent nie wysłał
	Agent    string `json:"agent"`
	Name     string `json:"name"`
	Format   string `json:"format"`
	Lines    int    `json:"lines"`
	Events   int    `json:"events"`
	Known    int    `json:"known"`
	Dup      int    `json:"dup"` // żądania WWW pominięte, bo zwykle widać je w proxy
	Last     int64  `json:"last"`
	Sample   string `json:"sample"` // ostatnia nierozpoznana linia
	patterns map[string]*pattern
	other    int // linie ponad limit wzorów
}

type AgentStat struct {
	Name       string `json:"name"`
	OS         string `json:"os"`
	Last       int64  `json:"last"`
	Shared     bool   `json:"shared,omitempty"` // używa wspólnego tokenu
	Version    string `json:"version,omitempty"`
	Plain      bool   `json:"plain,omitempty"` // wysyła dane bez szyfrowania
	Update     string `json:"update,omitempty"`
	UpdateFor  string `json:"update_for,omitempty"`
	UpdateNote string `json:"update_note,omitempty"`
	UpdateBack bool   `json:"update_back,omitempty"`
}

type Store struct {
	skipMu    sync.Mutex
	busy      atomic.Bool // trwa porządkowanie bazy
	devMu     sync.Mutex
	portMu    sync.Mutex
	muteMu    sync.RWMutex
	link      linkState
	self      map[string]bool // nazwy, pod którymi działa ten Portier
	unifiLog  atomic.Int64    // kiedy przyszedł ostatni log z UniFi
	topo      atomic.Pointer[unifiMap]
	mutes     map[string]int64 // sprawa → do kiedy (0 = na stałe)
	mu        sync.Mutex
	db        *sql.DB
	book      *Book
	geo       *GeoDB
	parser    *Parser
	ips       map[string]*IPInfo
	sources   map[string]*SourceStat
	agents    map[string]*AgentStat
	conns     map[string]map[string]*ConnRow // agent → klucz → połączenie, także niedawno zakończone
	connQ     []*ConnRow                     // zastąpione nowszymi, czekają na zapis
	agentIPs  map[string]map[string]bool
	metered   map[string]bool  // agent sam mierzy ruch
	seen      map[string]int64 // ostatnie zgłoszenie połączenia
	logins    map[string]bool  // ip|konto, z których już się logowano
	onLive    func([]*Event, []*Alert)
	started   time.Time
	net       *NetLive
	p2p       map[p2pKey]*p2pHour          // połączenia torrentów, zbiorczo
	boxes     map[string]map[string]string // maszyna → adres w sieci Dockera → kontener
	held      []*Event                     // logowania z adresem proxy, szukamy gościa
	hadEvents map[string]bool              // „maszyna|źródło” ze zdarzeniami w bazie
	proxies   map[string]*proxySeen
	p2pTop    int64    // ostatni wiersz połączeń sprzed uruchomienia
	lists     *Threats // nil w testach
}

const schema = `
CREATE TABLE IF NOT EXISTS events(
 id INTEGER PRIMARY KEY, ts INTEGER, agent TEXT, source TEXT, kind TEXT, service TEXT, ip TEXT, user TEXT,
 outcome TEXT, target TEXT, method TEXT, path TEXT, status INTEGER, ua TEXT, text TEXT, tag TEXT, sev INTEGER, raw TEXT);
DROP INDEX IF EXISTS ev_ts;
CREATE INDEX IF NOT EXISTS ev_stat ON events(ts,kind,status,sev,ip,agent,outcome,service,target,tag,user,source,method);
CREATE INDEX IF NOT EXISTS ev_ip ON events(ip,ts);
CREATE INDEX IF NOT EXISTS ev_kind ON events(kind,ts);
CREATE TABLE IF NOT EXISTS ips(ip TEXT PRIMARY KEY, last INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts INTEGER, key TEXT UNIQUE, ip TEXT, sev INTEGER, title TEXT, text TEXT, ack INTEGER DEFAULT 0, ack_by TEXT DEFAULT '', ack_ts INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
`

func OpenStore(path string, book *Book, geo *GeoDB) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(10000)")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(allSchemas); err != nil {
		return nil, err
	}
	// bazy założone przed dodaniem tych kolumn
	for _, c := range []string{"ack_by TEXT DEFAULT ''", "ack_ts INTEGER DEFAULT 0"} {
		if _, err := db.Exec(`ALTER TABLE alerts ADD COLUMN ` + c); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return nil, err
		}
	}
	if _, err := db.Exec(`ALTER TABLE devices ADD COLUMN watch INTEGER DEFAULT 0`); err != nil && !strings.Contains(err.Error(), "duplicate column") {
		return nil, err
	}
	if _, err := db.Exec(`ALTER TABLE adguards ADD COLUMN kind TEXT DEFAULT ''`); err != nil && !strings.Contains(err.Error(), "duplicate column") {
		return nil, err
	}
	s := &Store{db: db, book: book, geo: geo, parser: NewParser(), ips: map[string]*IPInfo{}, sources: map[string]*SourceStat{},
		agents: map[string]*AgentStat{}, conns: map[string]map[string]*ConnRow{}, agentIPs: map[string]map[string]bool{}, metered: map[string]bool{}, seen: map[string]int64{}, logins: map[string]bool{},
		onLive: func([]*Event, []*Alert) {}, started: time.Now(), net: NewNetLive(), p2p: map[p2pKey]*p2pHour{}, boxes: map[string]map[string]string{}}
	if err := s.loadGeneral(); err != nil {
		return nil, err
	}
	s.loadMutesOrLog()
	s.loadSelf()
	s.parser.web = s.marks(webKey)
	if _, err := db.Exec(`PRAGMA optimize=0x10002`); err != nil { // statystyki dla planisty zapytań
		return nil, err
	}
	rows, err := db.Query(`SELECT data FROM ips`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		i := &IPInfo{}
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(d), i) == nil {
			if i.Tags == nil {
				i.Tags = map[string]int{}
			}
			i.adopt()
			s.ips[i.IP] = i
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.fixUsers(); err != nil {
		return nil, err
	}
	if err := s.loadHad(); err != nil {
		return nil, err
	}
	lr, err := db.Query(`SELECT DISTINCT ip,user FROM events WHERE kind='login' AND outcome='ok'`)
	if err != nil {
		return nil, err
	}
	defer lr.Close()
	for lr.Next() {
		var a, b string
		if err := lr.Scan(&a, &b); err != nil {
			return nil, err
		}
		s.logins[a+"|"+b] = true
	}
	if err := lr.Err(); err != nil {
		return nil, err
	}
	if v := s.getKV("agents"); v != "" {
		if err := json.Unmarshal([]byte(v), &s.agents); err != nil {
			log.Println("agenci:", err)
		}
	}
	if err := db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM conns`).Scan(&s.p2pTop); err != nil {
		return nil, err
	}
	if err := s.loadSides(); err != nil {
		return nil, err
	}
	if err := s.loadConns(); err != nil {
		return nil, err
	}
	return s, s.loadDeviceNames()
}

func (s *Store) KV(k string, make func() string) string {
	var v string
	if s.db.QueryRow(`SELECT v FROM kv WHERE k=?`, k).Scan(&v) == nil {
		return v
	}
	v = make()
	if _, err := s.db.Exec(`INSERT INTO kv VALUES(?,?)`, k, v); err != nil {
		log.Fatal(err)
	}
	return v
}

func (s *Store) getKV(k string) string {
	var v string
	if err := s.db.QueryRow(`SELECT v FROM kv WHERE k=?`, k).Scan(&v); err != nil {
		return ""
	}
	return v
}

func (s *Store) setKV(k, v string) error {
	_, err := s.db.Exec(`INSERT INTO kv VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

func likePrefix(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

func (s *Store) info(ip string, ts int64) *IPInfo {
	i := s.ips[ip]
	if i == nil {
		i = &IPInfo{IP: ip, First: ts, Last: ts, Tags: map[string]int{}, Geo: s.geo.Lookup(ip)}
		s.ips[ip] = i
	}
	i.First, i.Last, i.dirty = min(i.First, ts), max(i.Last, ts), true
	return i
}

// adopt przenosi liczniki ze starszej wersji bazy na wagi, które słabną.
func (i *IPInfo) adopt() {
	if i.W != nil {
		return
	}
	i.W, i.WAt = map[string]float64{}, i.Last
	for t, n := range i.Tags {
		i.W[t] = float64(n)
	}
	i.W[wFail], i.W[wWeb], i.W[wWebErr] = float64(i.LoginFail), float64(i.Web), float64(i.WebErr)
	if len(i.Tags)+i.LoginFail > 0 {
		i.LastBad = i.Last
	}
}

// view dokłada nazwę i ocenę według aktualnej książki adresowej.
func (s *Store) view(i *IPInfo) IPInfo {
	v := *i
	v.Tags = make(map[string]int, len(i.Tags))
	for k, n := range i.Tags {
		v.Tags[k] = n
	}
	v.Name, v.Trusted, v.Labelled = s.book.Find(i.IP)
	v.Lists = s.lists.hits(i.IP)
	now, manual := time.Now().UnixMilli(), s.book.Rating(i.IP)
	v.Private, v.Score, v.Manual = isPrivate(i.IP), score(&v, now), manual != ""
	v.Verdict, v.W = verdict(&v, manual, now), nil
	if v.Geo.CC == "" && !v.Private {
		v.Geo = s.geo.Lookup(i.IP)
	}
	return v
}

func orTime(ms int64, now time.Time) int64 {
	if ms == 0 {
		return now.UnixMilli()
	}
	return ms
}

func (s *Store) decorate(e *Event) {
	e.Self = e.Kind == "web" && e.Tag == "" && e.Status < 400 && s.self[e.Target]
	if e.Status > 0 && e.Path != "" && (e.Kind == "web" || e.Kind == "login") {
		e.Code = codeName(e.Status)
	}
	if e.IP == "" {
		return
	}
	if i := s.ips[e.IP]; i != nil {
		v := s.view(i)
		e.Name, e.Verdict, e.CC = v.Name, v.Verdict, v.Geo.CC
	}
	if box := s.boxes[e.Agent][e.IP]; box != "" && isDockerIP(e.IP) {
		e.Name = box
	}
}

// Ingest przyjmuje paczkę od agenta. Zapis jest w jednej transakcji: przy
// błędzie agent dostaje odmowę i wyśle to samo jeszcze raz.
func (s *Store) Ingest(p *Payload) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, ip := range p.IPs {
		s.book.SetAuto(ip, p.Agent)
	}
	if len(p.IPs) > 0 {
		own := map[string]bool{}
		for _, ip := range p.IPs {
			own[cleanIP(ip)] = true
		}
		s.agentIPs[p.Agent] = own
	}
	s.agents[p.Agent] = &AgentStat{Name: p.Agent, OS: p.OS, Last: now.UnixMilli(), Shared: p.Shared, Version: clip(p.Version, 60), Plain: p.Plain,
		Update: clip(p.Update, 10), UpdateFor: clip(p.UpdateFor, 60), UpdateNote: clip(p.UpdateNote, 300), UpdateBack: p.UpdateBack}

	type res struct {
		stat   *SourceStat
		format string
		event  bool
		sample string
	}
	var evs []*Event
	var alerts []*Alert
	var results []res
	cef := false
	s.setBoxes(p.Agent, p.Boxes)
	for bi := range p.Batches {
		b := &p.Batches[bi]
		k := p.Agent + "|" + b.Name
		st := s.sources[k]
		if st == nil {
			st = &SourceStat{Agent: p.Agent, Name: b.Name}
			s.sources[k] = st
		}
		for _, ln := range b.Lines {
			if strings.TrimSpace(ln.S) == "" {
				continue
			}
			e, f := s.parser.Parse(p.Agent, b, ln, p.TZ, now)
			if s.viaProxy(p.Agent, b, e) {
				e, f = nil, webDup
			}
			if e == nil && f == "SSH" {
				st.probe(ln.S, orTime(ln.T, now))
			}
			if e != nil && b.Source == "container" && strings.Contains(ln.S, "Auth-") && s.sources[p.Agent+"|"+appSource+e.Service] != nil {
				e = nil // to samo logowanie jest w pliku aplikacji
			}
			if e != nil {
				if box := s.boxes[p.Agent][e.IP]; box != "" && isDockerIP(e.IP) && e.Kind == "login" {
					e.Text += ", z kontenera " + box
				}
				e.Held = s.hidden(p.Agent, b, e)
			}
			s.ownLogin(e)
			if s.ownNoise(e) {
				e = nil
			}
			if f == "CEF: UniFi Network" {
				cef = true
			}
			r := res{stat: st, format: f, event: e != nil}
			if f == "" {
				r.sample = clip(strings.ToValidUTF8(ln.S, "?"), 300)
			}
			results = append(results, r)
			if e != nil {
				evs = append(evs, e)
			}
		}
	}
	for _, q := range p.Quiet[:min(len(p.Quiet), 300)] {
		if q.Name = clip(q.Name, 200); q.Name == "" || q.N < 0 {
			continue
		}
		k := p.Agent + "|" + q.Name
		if s.sources[k] == nil {
			if len(s.sources) > 5000 {
				break
			}
			s.sources[k] = &SourceStat{Agent: p.Agent, Name: q.Name}
		}
		s.sources[k].Read += int64(q.N)
		s.sources[k].Box = true
	}
	for _, n := range p.Offers[:min(len(p.Offers), 20)] {
		k := p.Agent + "|" + clip(n, 200)
		if s.sources[k] == nil {
			s.sources[k] = &SourceStat{Agent: p.Agent, Name: clip(n, 200)}
		}
		s.sources[k].Offer = true
	}
	if p.HasConn {
		var ev []*Event
		ev, alerts = s.updateConns(p, now)
		evs = append(evs, ev...)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(evs) > 0 {
		st, err := tx.Prepare(`INSERT INTO events(ts,agent,source,kind,service,ip,user,outcome,target,method,path,status,ua,text,tag,sev,raw) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, e := range evs {
			r, err := st.Exec(e.Ts, e.Agent, e.Source, e.Kind, e.Service, e.IP, e.User, e.Outcome, e.Target, e.Method, e.Path, e.Status, e.UA, e.Text, e.Tag, e.Sev, e.Raw)
			if err != nil {
				return err
			}
			e.ID, _ = r.LastInsertId()
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if cef {
		s.noteUnifiLog(now)
	}
	for _, r := range results {
		r.stat.Lines++
		r.stat.Last = now.UnixMilli()
		if r.format != "" {
			r.stat.Known++
			if r.format == webDup {
				r.stat.Dup++
			}
			r.stat.Format = r.format
		} else {
			r.stat.Sample = r.sample
			r.stat.note(r.sample, now.UnixMilli())
		}
		if r.event {
			s.hadEvents[r.stat.Agent+"|"+r.stat.Name] = true
			r.stat.Events++
		}
	}
	for _, e := range evs {
		if e.Held {
			s.hold(e)
			continue
		}
		alerts = append(alerts, s.judge(e)...)
	}
	alerts = s.saveAlerts(alerts)

	live := []*Event{}
	for _, e := range evs {
		if now.UnixMilli()-e.Ts < 120000 {
			s.decorate(e)
			live = append(live, e)
		}
	}
	s.net.setSocks(p.IPs, p.Socks, now)
	if p.Net != nil {
		s.net.Add(p.Agent, p.Net, now)
		if s.metered[p.Agent] = p.Net.Error == ""; s.metered[p.Agent] {
			s.creditConns(p.Agent, p.Net, now)
		}
	} else if p.HasConn {
		s.metered[p.Agent] = false
	}
	if p.HasConn {
		s.saveConnsOrLog(false)
	}
	if len(live) > 100 {
		live = live[len(live)-100:]
	}
	if len(live) > 0 || len(alerts) > 0 {
		s.onLive(live, alerts)
	}
	return nil
}

// judge aktualizuje obraz adresu i decyduje, czy warto kogoś obudzić.
func (s *Store) judge(e *Event) []*Alert {
	if e.IP == "" {
		return nil
	}
	i := s.info(e.IP, e.Ts)
	i.side(e)
	i.Lists = s.lists.hits(e.IP)
	name, trusted, labelled := s.book.Find(e.IP)
	manual := s.book.Rating(e.IP)
	before := verdict(i, manual, e.Ts)
	failsBefore := int(i.W[wFail]*fade(e.Ts-i.WAt) + 0.5) // świeże próby, nie te sprzed miesiąca
	outTo := e.Kind == "conn" && e.Method == "out"
	if e.Status > 0 && (e.Kind == "web" || (e.Kind == "login" && e.Path != "")) {
		i.Web++
		i.weigh(wWeb, e.Ts)
		if e.Status >= 400 && e.Status < 500 {
			i.WebErr++
			i.weigh(wWebErr, e.Ts)
		}
	}
	if e.Kind == "conn" {
		i.Conns++
	}
	if e.Tag != "" && e.Tag != "auto" && e.Tag != "bot" {
		if e.Kind != "login" || e.Tag == "no_user" {
			i.Tags[e.Tag]++
			i.weigh(e.Tag, e.Ts)
			i.LastBad = max(i.LastBad, e.Ts)
		}
	}
	if e.Kind == "login" {
		switch e.Outcome {
		case "fail":
			i.LoginFail++
			i.weigh(wFail, e.Ts)
			i.LastBad = max(i.LastBad, e.Ts)
		case "ok":
			i.LoginOK++
		}
	}
	if a := s.dockerCtl(e, orHost(name, e.IP), time.UnixMilli(e.Ts).Format("2006-01-02")); a != nil {
		return []*Alert{a}
	}
	if trusted {
		if e.Kind == "login" && e.Outcome == "ok" {
			s.logins[e.IP+"|"+e.User] = true
		}
		return nil
	}
	day := time.UnixMilli(e.Ts).Format("2006-01-02")
	who := e.IP
	if name != "" {
		who = name + " (" + e.IP + ")"
	}
	if c := countryPL(i.Geo.CC); c != "" {
		who += ", " + c
	}
	if l := threatNames(i.Lists); l != "" {
		who += ", na liście: " + l
	}
	var out []*Alert
	add := func(sev int, key, title, text string) {
		out = append(out, &Alert{Ts: e.Ts, Key: key, IP: e.IP, Sev: sev, Title: title, Text: text})
	}
	if e.Kind == "login" && e.Outcome == "ok" {
		k := e.IP + "|" + e.User
		svc := serviceLabel(e.Service)
		if manual == "attack" || manual == "watch" {
			add(3, "marked|"+k+"|"+day, "Zalogował się adres, który uważasz za groźny", fmt.Sprintf("%s: konto %s, %s na %s. Jeśli to nie Ty, zmień hasło i zakończ sesję.", who, orHost(e.User, "nieznane"), svc, e.Agent))
		} else if failsBefore >= 5 {
			add(3, "guess|"+k+"|"+day, "Udane logowanie po serii nieudanych prób", fmt.Sprintf("%s: konto %s, %s na %s. Wcześniej z tego adresu: %s. Jeśli to nie Ty, zmień hasło i zakończ sesję.", who, orHost(e.User, "nieznane"), svc, e.Agent, plural(failsBefore, "nieudana próba", "nieudane próby", "nieudanych prób")))
		} else if !s.logins[k] && !isPrivate(e.IP) && !labelled && !s.book.Own(e.IP) {
			add(2, "newlogin|"+k, "Logowanie z nowego miejsca", fmt.Sprintf("%s: konto %s, %s na %s. Jeśli to Ty, oznacz ten adres jako zaufany.", who, orHost(e.User, "nieznane"), svc, e.Agent))
		}
		s.logins[k] = true
		if s.oddHour(e, time.Now()) {
			add(2, "hour|"+k+"|"+day, "Logowanie o nietypowej porze", fmt.Sprintf("%s: konto %s, %s na %s o %s. Dotąd to konto nie logowało się o tej porze.", who, e.User, svc, e.Agent, time.UnixMilli(e.Ts).Format("15:04")))
		}
	}
	if r := ruleBy[e.Tag]; r != nil && r.leak && e.Status == 200 {
		p, _, _ := strings.Cut(e.Path, "?")
		add(3, "leak|"+e.Target+"|"+p, "Serwer mógł wydać poufny plik", fmt.Sprintf("%s: adres %s%s odpowiedział powodzeniem. Otwórz go i sprawdź. Jeśli widzisz zwykłą stronę aplikacji, to fałszywy alarm.", who, e.Target, clip(p, 100)))
	}
	if outTo && manual == "" && threatPoints(i.Lists) > 0 && score(&IPInfo{W: i.W, WAt: i.WAt}, e.Ts) < 20 {
		// Zły jest tylko wpis na liście. Wśród partnerów torrentów to codzienność,
		// więc gdy nie znamy programu, a na maszynie działają torrenty, milczymy.
		if known := e.Service != "" && !strings.HasPrefix(e.Service, "PID "); known || !s.torrents(e.Agent) {
			add(2, "outbad|"+e.Agent+"|"+e.IP+"|"+day, "Twój serwer łączy się z adresem z listy zagrożeń", fmt.Sprintf("%s na %s połączył się z adresem %s. Sprawdź, czy znasz ten program i czy ma powód się tam łączyć.", orHost(e.Service, "Program"), e.Agent, who))
		}
	} else if outTo && (before == "attack" || before == "watch") {
		add(3, "outbad|"+e.Agent+"|"+e.IP+"|"+day, "Twój serwer łączy się z podejrzanym adresem", fmt.Sprintf("%s na %s połączył się z adresem %s, który wcześniej zachowywał się jak napastnik.", orHost(e.Service, "Program"), e.Agent, who))
	}
	if e.Tag == "threat" {
		// Zapora zatrzymuje dziesiątki takich prób dziennie. Budzić warto dopiero wtedy,
		// gdy coś przeszło, zaczęło się u nas albo ten adres już się gdzieś zalogował.
		switch {
		case e.Outcome != "fail":
			add(2, "threat|"+e.IP+"|"+day, "UniFi wykryło zagrożenie", who+": "+e.Text)
		case isPrivate(e.IP):
			add(2, "threat|"+e.IP+"|"+day, "Zapora zatrzymała zagrożenie z Twojej sieci", who+": "+e.Text)
		case i.LoginOK > 0:
			add(3, "threat|"+e.IP+"|"+day, "Atakuje adres, który wcześniej się zalogował", who+": "+e.Text)
		}
	}
	if after := verdict(i, manual, e.Ts); after == "attack" && before != "attack" && isPrivate(e.IP) {
		add(3, "inside|"+e.IP+"|"+day, "Podejrzane zachowanie w Twojej sieci", who+" zachowuje się jak napastnik. Sprawdź to urządzenie.")
	}
	return out
}

func (s *Store) saveAlerts(in []*Alert) []*Alert {
	var out []*Alert
	for _, a := range in {
		r, err := s.db.Exec(`INSERT OR IGNORE INTO alerts(ts,key,ip,sev,title,text) VALUES(?,?,?,?,?,?)`, a.Ts, a.Key, a.IP, a.Sev, a.Title, a.Text)
		if err != nil {
			log.Println("alert:", err)
			continue
		}
		if n, _ := r.RowsAffected(); n > 0 {
			a.ID, _ = r.LastInsertId()
			if now := time.Now().UnixMilli(); s.muted(a.Key, now) {
				if _, err := s.db.Exec(`UPDATE alerts SET ack=1,ack_by=?,ack_ts=? WHERE id=?`, muteBy, now, a.ID); err != nil {
					log.Println("alert:", err)
				}
				continue
			}
			out = append(out, a)
		}
	}
	return out
}

// Flush zapisuje zmienione podsumowania adresów i usuwa stare dane.
func (s *Store) Flush(retention time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cut := time.Now().Add(-retention).UnixMilli()
	var saved []*IPInfo
	for k, i := range s.ips {
		if i.Last < cut {
			if _, err := tx.Exec(`DELETE FROM ips WHERE ip=?`, k); err != nil {
				return err
			}
			delete(s.ips, k)
			continue
		}
		if !i.dirty {
			continue
		}
		d, _ := json.Marshal(i)
		if _, err := tx.Exec(`INSERT INTO ips VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET last=excluded.last,data=excluded.data`, k, i.Last, string(d)); err != nil {
			return err
		}
		saved = append(saved, i)
	}
	if _, err := tx.Exec(`DELETE FROM events WHERE ts<?`, cut); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM alerts WHERE ts<?`, cut); err != nil {
		return err
	}
	if _, err := tx.Exec(auditTrim); err != nil {
		return err
	}
	now := time.Now()
	if _, err := tx.Exec(`DELETE FROM own_addrs WHERE last<?`, now.Add(-30*24*time.Hour).UnixMilli()); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM conns WHERE last<?1 OR (last<?2 AND class='p2p') OR (last<?3 AND lan=1)`, cut, now.Add(-keepP2P).UnixMilli(), now.Add(-keepLAN).UnixMilli()); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM p2phour WHERE hour<?`, cut); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM ports WHERE gone>0 AND gone<? AND ok_by=''`, cut); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, i := range saved {
		i.dirty = false
	}
	s.saveConnsOrLog(true)
	for k, t := range s.seen {
		if time.Now().UnixMilli()-t > 3600000 {
			delete(s.seen, k)
		}
	}
	return nil
}

const evCols = `id,ts,agent,source,kind,service,ip,user,outcome,target,method,path,status,ua,text,tag,sev,raw`

func (s *Store) Events(where string, limit int, args ...any) ([]*Event, error) {
	rows, err := s.db.Query(`SELECT `+evCols+` FROM events WHERE `+where+` ORDER BY ts DESC, id DESC LIMIT `+fmt.Sprint(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Event{}
	for rows.Next() {
		e := &Event{}
		if err := rows.Scan(&e.ID, &e.Ts, &e.Agent, &e.Source, &e.Kind, &e.Service, &e.IP, &e.User, &e.Outcome, &e.Target, &e.Method, &e.Path, &e.Status, &e.UA, &e.Text, &e.Tag, &e.Sev, &e.Raw); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range out {
		s.decorate(e)
	}
	return out, rows.Err()
}

func (s *Store) Alerts() ([]Alert, error) {
	rows, err := s.db.Query(`SELECT id,ts,key,ip,sev,title,text FROM alerts WHERE ack=0 ORDER BY sev DESC, ts DESC LIMIT 50`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.ID, &a.Ts, &a.Key, &a.IP, &a.Sev, &a.Title, &a.Text); err != nil {
			return nil, err
		}
		// adres oznaczony później jako zaufany przestaje alarmować
		if _, trusted, _ := s.book.Find(a.IP); strings.HasPrefix(a.Key, "newlogin|") && s.book.Own(a.IP) {
			continue // własny adres domu poznaliśmy dopiero po alarmie
		} else if !trusted || strings.HasPrefix(a.Key, ownAlert) {
			out = append(out, a)
		}
	}
	rows.Close()
	for i := range out {
		s.dress(&out[i])
	}
	byUrgency(out)
	return out, rows.Err()
}

// IPs zwraca adresy widziane od podanej chwili, najgroźniejsze i najświeższe najpierw.
func (s *Store) IPs(since int64) []IPInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []IPInfo{}
	for _, i := range s.ips {
		if i.Last >= since {
			v := s.view(i)
			v.Out = v.LastOut >= since && v.LastOut > 0
			v.In = v.LastIn >= since && v.LastIn > 0 || !v.Out
			out = append(out, v)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Last > out[b].Last })
	return out
}

func (s *Store) IP(ip string) *IPInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.ips[ip]
	if i == nil {
		i = &IPInfo{IP: ip, Tags: map[string]int{}, Geo: s.geo.Lookup(ip)}
	}
	v := s.view(i)
	return &v
}

func (s *Store) Sources() ([]SourceStat, []AgentStat) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ag := []SourceStat{}, []AgentStat{}
	for _, x := range s.sources {
		src = append(src, *x)
	}
	for _, x := range s.agents {
		ag = append(ag, *x)
	}
	sort.Slice(src, func(a, b int) bool { return src[a].Agent+src[a].Name < src[b].Agent+src[b].Name })
	sort.Slice(ag, func(a, b int) bool { return ag[a].Name < ag[b].Name })
	return src, ag
}

var regionsPL = display.Regions(language.Polish)

func countryPL(cc string) string {
	if len(cc) != 2 {
		return ""
	}
	r, err := language.ParseRegion(cc)
	if err != nil {
		return ""
	}
	return regionsPL.Name(r)
}

// story opisuje adres dwoma, trzema zdaniami.
func story(i *IPInfo, users []string) []string {
	var out []string
	from := "Adres z Twojej sieci lokalnej"
	if !i.Private {
		from = "Adres o nieznanym położeniu"
		if c := countryPL(i.Geo.CC); c != "" {
			from = "Kraj: " + c
			if i.Geo.City != "" {
				from += ", okolice: " + i.Geo.City
			}
		}
		if i.Geo.Org != "" {
			from += ". Sieć należy do: " + i.Geo.Org
		}
	}
	out = append(out, strings.TrimSuffix(from, ".")+".")
	switch {
	case i.LoginFail > 0 && i.LoginOK == 0:
		t := plural(i.LoginFail, "nieudana próba logowania", "nieudane próby logowania", "nieudanych prób logowania")
		if len(users) > 0 {
			t += ", konta: " + strings.Join(users[:min(4, len(users))], ", ")
			if len(users) > 4 {
				t += " i inne"
			}
		}
		out = append(out, titleCase(t)+". Żadna udana.")
	case i.LoginOK > 0:
		t := "Udane logowania: " + fmt.Sprint(i.LoginOK)
		if i.LoginFail > 0 {
			t += ", nieudane: " + fmt.Sprint(i.LoginFail)
		}
		out = append(out, t+".")
	}
	type kv struct {
		n string
		c int
	}
	var tags []kv
	for t, c := range i.Tags {
		if n := tagName(t); n != "" {
			tags = append(tags, kv{n, c})
		}
	}
	sort.Slice(tags, func(a, b int) bool { return tags[a].c > tags[b].c })
	if len(tags) > 0 {
		var p []string
		for _, t := range tags[:min(4, len(tags))] {
			p = append(p, fmt.Sprintf("%s (%d×)", t.n, t.c))
		}
		out = append(out, "Zauważone: "+strings.Join(p, ", ")+".")
	}
	if days := int(time.Since(time.UnixMilli(i.LastBad)).Hours() / 24); i.LastBad > 0 && days >= 1 && !i.Manual && !i.Trusted {
		out = append(out, "Od "+plural(days, "dnia", "dni", "dni")+" nic podejrzanego, więc ocena słabnie.")
	}
	if len(tags) == 0 && i.Web > 0 {
		out = append(out, "Zwykły ruch na stronach: "+plural(i.Web, "żądanie", "żądania", "żądań")+".")
	}
	return out
}
