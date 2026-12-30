package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

/* ---------- Logowania do aplikacji ---------- */

// 2026-09-24 22:33:47.9|Warn|Auth|Auth-Failure ip 192.168.1.52 username 'admin'
var reArrAuth = regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\|\w+\|Auth\|Auth-(Success|Failure|Logout) ip (\S+) username '(.*)'\s*$`)

const appSource = "Logowania "

func parseArr(s, service string, tz int) *Event {
	m := reArrAuth.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	e := &Event{Kind: "login", Service: service, IP: usableIP(m[3]), User: m[4], Outcome: map[string]string{"Success": "ok", "Failure": "fail"}[m[2]]}
	if m[2] == "Logout" {
		e.Kind = "logout"
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05.999999999", m[1], time.FixedZone("", tz)); err == nil {
		e.Ts = t.UnixMilli()
	}
	return e
}

func parseNexterm(s string) *Event {
	var r struct{ Account, Action, Resource, RID, IP, UA string }
	if json.Unmarshal([]byte(s), &r) != nil {
		return nil
	}
	act := strings.ToLower(r.Action)
	e := &Event{Kind: "login", Service: "nexterm", IP: usableIP(r.IP), UA: r.UA, Outcome: "ok", Method: act}
	if r.Account != "" {
		e.User = "nexterm#" + r.Account
	}
	if r.RID != "" {
		e.Target = "#" + r.RID
	}
	if strings.Contains(act, "disconnect") || strings.Contains(act, "logout") {
		e.Kind, e.Outcome = "logout", ""
	} else if reFailWord.MatchString(act) {
		e.Outcome = "fail"
	} else if !strings.Contains(act, "connect") && !strings.Contains(act, "login") {
		return nil
	}
	return e
}

func nextermText(e *Event) string {
	what := "Logowanie do Nexterm"
	for _, x := range []string{"ssh", "rdp", "vnc", "telnet", "sftp"} {
		if strings.Contains(e.Method, x) {
			what = "Sesja " + strings.ToUpper(x) + " przez Nexterm"
		}
	}
	if e.Outcome == "fail" {
		what += ", nieudane"
	}
	if e.User != "" {
		what += ", konto nr " + strings.TrimPrefix(e.User, "nexterm#")
	}
	if e.Target != "" {
		what += ", serwer nr " + strings.TrimPrefix(e.Target, "#")
	}
	return what
}

/* ---------- Zgoda na czytanie ---------- */

const readKey = "cfg|read" // „maszyna|źródło”

func (s *Store) setRead(agent, name string, on bool) error {
	_, err := s.mark(readKey, agent, name, on)
	return err
}

func (s *Store) readFor(agent string) []string {
	out := []string{}
	for k := range s.marks(readKey) {
		if a, n, ok := strings.Cut(k, "|"); ok && a == agent {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

/* ---------- Prawdziwy adres gościa ---------- */

// Aplikacja za proxy widzi adres proxy albo kontenera. Prawdziwy adres jest w
// logu proxy, więc szukamy tam wysłanego w tej samej chwili formularza do
// strony o nazwie tej aplikacji. To domysł, dlatego zapisujemy, skąd się wziął.

const (
	heldSlack = 5000 // ms różnicy między dwoma logami
	heldWait  = 3 * time.Minute
	heldMost  = 500
)

// hidden: adres należy do proxy na innej maszynie albo do kontenera.
func (s *Store) hidden(agent string, b *Batch, e *Event) bool {
	if e == nil || e.Kind != "login" || e.Outcome == "" || e.Status > 0 || e.IP == "" || b.Source != "container" && b.Source != "file" && b.Source != "nexterm" {
		return false
	}
	if isDockerIP(e.IP) {
		return true
	}
	for a, p := range s.proxies {
		if p != nil && s.agentIPs[a][e.IP] {
			return true
		}
	}
	return false
}

func (s *Store) hold(e *Event) {
	if len(s.held) < heldMost {
		s.held = append(s.held, e)
	}
}

func (s *Store) guestOf(e *Event) (string, error) {
	name := strings.ToLower(e.Service) // Nexterm otwiera sesje przez WebSocket, więc bez formularza
	if len(name) < 3 {
		return "", nil
	}
	rows, err := s.db.Query(`SELECT DISTINCT ip FROM events WHERE ts BETWEEN ? AND ? AND kind IN('web','login') AND status>0 AND (method='POST' OR ?) AND ip!='' AND lower(target) LIKE ? ESCAPE '\' LIMIT 3`,
		e.Ts-heldSlack, e.Ts+heldSlack, e.Service == "nexterm", "%"+likePrefix(name))
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var l []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return "", err
		}
		l = append(l, ip)
	}
	if len(l) != 1 { // dwoje naraz: nie zgadujemy, który to był
		return "", rows.Err()
	}
	return l[0], rows.Err()
}

func (s *Store) findGuests(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keep, live []*Event
	var al []*Alert
	for _, e := range s.held {
		ip, err := s.guestOf(e)
		if err != nil {
			log.Println("adres gościa:", err)
		}
		if ip == "" || ip == e.IP {
			if now.UnixMilli()-e.Ts < heldWait.Milliseconds() {
				keep = append(keep, e)
			}
			continue
		}
		e.Text += ", adres gościa dopasowany po czasie do logu proxy"
		if _, err := s.db.Exec(`UPDATE events SET ip=?,text=? WHERE id=?`, ip, e.Text, e.ID); err != nil {
			log.Println("adres gościa:", err)
			keep = append(keep, e)
			continue
		}
		e.IP, e.Held = ip, false
		al = append(al, s.judge(e)...)
		s.decorate(e)
		live = append(live, e)
	}
	s.held = keep
	if al = s.saveAlerts(al); len(live) > 0 {
		s.onLive(live, al)
	}
}

/* ---------- Regularne sprawdzanie SSH ---------- */

// Program do monitorowania co chwilę otwiera port 22 i go zamyka. To nie są
// logowania, ale setki takich linii warto nazwać po imieniu.
var reProbe = regexp.MustCompile(`(?:Connection (?:closed|reset) by|Did not receive identification string from|banner exchange: Connection from|Received disconnect from) (\S+)`)

type probe struct{ n, first, last int64 }

type probeView struct {
	IP    string `json:"ip"`
	Name  string `json:"name"`
	N     int64  `json:"n"`
	Every int64  `json:"every"` // średnio co ile sekund
}

func (s *SourceStat) probe(line string, ts int64) {
	m := reProbe.FindStringSubmatch(line)
	if m == nil || strings.Contains(line, "user ") {
		return
	}
	ip := usableIP(m[1])
	if ip == "" {
		return
	}
	if s.probes == nil {
		s.probes = map[string]*probe{}
	}
	p := s.probes[ip]
	if p == nil {
		if len(s.probes) >= 200 {
			return
		}
		p = &probe{first: ts}
		s.probes[ip] = p
	}
	p.n, p.last = p.n+1, max(p.last, ts)
}

// probeViews: tylko adresy, które wracają regularnie i często.
func (s *Store) probeViews(x *SourceStat) []probeView {
	out := []probeView{}
	for ip, p := range x.probes {
		if p.n < 20 {
			continue
		}
		if every := (p.last - p.first) / 1000 / (p.n - 1); every <= 600 {
			name, _, _ := s.book.Find(ip)
			if strings.HasPrefix(name, "Sieć lokalna") {
				name = ""
			}
			out = append(out, probeView{ip, name, p.n, every})
		}
	}
	slices.SortFunc(out, func(a, b probeView) int { return int(b.N - a.N) })
	return out
}

/* ---------- Kontenery i Docker ---------- */

func (s *Store) setBoxes(agent string, m map[string]string) {
	if len(m) == 0 || len(m) > 2000 {
		return
	}
	out := map[string]string{}
	for ip, n := range m {
		if a, err := netip.ParseAddr(ip); err == nil && n != "" {
			out[a.String()] = clip(n, 100)
		}
	}
	s.boxes[agent] = out
}

// dockerCtl: ktoś przez pośrednika do Dockera zrobił coś więcej niż odczyt.
func (s *Store) dockerCtl(e *Event, who, day string) *Alert {
	if e.Target != dockerAPI || e.Method == "GET" || e.Method == "HEAD" || e.Method == "OPTIONS" || e.Status >= 400 {
		return nil
	}
	path, _, _ := strings.Cut(e.Path, "?")
	return &Alert{Ts: e.Ts, Key: ownAlert + "dockerctl|" + e.Agent + "|" + e.IP + "|" + day, IP: e.IP, Sev: 2, Title: "Ktoś steruje Dockerem przez sieć",
		Text: fmt.Sprintf("%s wysłał do Dockera na %s polecenie %s %s i zostało przyjęte. Kto steruje Dockerem, może przejąć cały serwer.", who, e.Agent, e.Method, clip(path, 100))}
}

const dockerAPI = "Docker API"
