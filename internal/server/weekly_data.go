package server

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Dane do raportu tygodniowego. Wszystko dotyczy okresu [from, to), a stan
// maszyn i to, co niesprawdzone, chwili utworzenia raportu.

// suspicious: to samo, co podnosi ocenę adresu w judge.
const suspicious = `((kind='login' AND outcome='fail') OR (tag NOT IN('','auto','bot') AND (kind!='login' OR tag='no_user')))`

const (
	weekStep   = 2 * 3600 * 1000 // słupek wykresu
	alertLimit = 1000            // tyle najwyżej oddaje alertRows
	dayMs      = 24 * 3600 * 1000
)

type weekNums struct {
	Events, IPs, BadIPs, OK, Fail, Web, Broken, Alerts int
	bad                                                map[string]int // podejrzane zdarzenia według adresu
}

type weekLogin struct {
	Ts                                 int64
	User, Service, Agent, IP, Name, CC string
	Kind                               string
	Ack                                bool
}

type weekThreat struct {
	IPInfo
	N   int // podejrzane zdarzenia w okresie
	Why string
}

type weekExposed struct {
	Ts          int64
	Name, Agent string
	Advice      string
	Port        string
	IPs         int // ile obcych adresów w okresie
	Ack         bool
}

type weekMachine struct {
	Name, State, Note string
	Last              int64
	Events            int
	Bad               bool
}

type weekTodo struct{ Title, Text string }

type week struct {
	From, To, Made time.Time
	Mood           string // spokój | uwaga | alarm | brak
	Head, Sub      string
	Gaps           []string // czego w danych brakuje
	Cur, Prev      weekNums
	HasPrev        bool
	All, Bad       []int
	Todo           []weekTodo
	Alerts         []alertRow
	Open, Crit     int // niesprawdzone, w tym krytyczne
	Old            int // niesprawdzone sprzed tego okresu
	Kinds          []topRow
	Logins         []weekLogin
	LoginN         int
	Threats        []weekThreat
	AttackN        int
	WatchN         int
	Exposed        []weekExposed
	Usage          []usageRow
	Machines       []weekMachine
	GeoOK          bool
}

func (s *Server) weekNums(from, to int64) (weekNums, error) {
	n := weekNums{bad: map[string]int{}}
	rows, err := s.st.db.Query(`SELECT ip,COUNT(*),SUM(kind='login' AND outcome='ok'),SUM(kind='login' AND outcome='fail'),SUM(`+isWeb+`),SUM(`+isWeb+` AND status>=500),SUM(`+suspicious+`) FROM events WHERE ts>=? AND ts<? GROUP BY ip`, from, to)
	if err != nil {
		return n, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		var all, ok, fail, web, broken, bad int
		if err := rows.Scan(&ip, &all, &ok, &fail, &web, &broken, &bad); err != nil {
			return n, err
		}
		n.Events, n.OK, n.Fail, n.Web, n.Broken = n.Events+all, n.OK+ok, n.Fail+fail, n.Web+web, n.Broken+broken
		if ip == "" {
			continue
		}
		n.IPs++
		if bad > 0 {
			if _, trusted, _ := s.book.Find(ip); !trusted { // literówka domownika to nie atak
				n.bad[ip] = bad
			}
		}
	}
	n.BadIPs = len(n.bad)
	return n, rows.Err()
}

// weekReady: czy dane obejmują cały okres. Same najstarsze zdarzenie nie
// wystarczy, bo agent czyta też stare logi sprzed instalacji.
func (s *Store) weekReady(from, to int64) (bool, error) {
	var oldest int64
	var days int
	if err := s.db.QueryRow(`SELECT COALESCE(MIN(ts),0) FROM events`).Scan(&oldest); err != nil {
		return false, err
	}
	err := s.db.QueryRow(`SELECT COUNT(DISTINCT (ts-?1)/86400000) FROM events WHERE ts>=?1 AND ts<?2`, from, to).Scan(&days)
	return oldest > 0 && oldest <= from && days >= 7, err
}

func (s *Server) week(from, to, now time.Time) (*week, error) {
	a, b := from.UnixMilli(), to.UnixMilli()
	w := &week{From: from, To: to, Made: now, GeoOK: s.st.geo.Ready()}
	var err error
	if w.Cur, err = s.weekNums(a, b); err != nil {
		return nil, err
	}
	before := from.AddDate(0, 0, -7)
	if w.HasPrev, err = s.st.weekReady(before.UnixMilli(), a); err != nil {
		return nil, err
	}
	if w.HasPrev {
		if w.Prev, err = s.weekNums(before.UnixMilli(), a); err != nil {
			return nil, err
		}
	}
	for _, step := range []func(*week, int64, int64) error{s.weekChart, s.weekAlerts, s.weekThreats, s.weekExposed, s.weekUsage, s.weekMachines} {
		if err := step(w, a, b); err != nil {
			return nil, err
		}
	}
	if err := s.weekTodo(w, a, b); err != nil {
		return nil, err
	}
	w.judge()
	return w, nil
}

func (s *Server) weekChart(w *week, from, to int64) error {
	n := int(min(chartBuckets, (to-from+weekStep-1)/weekStep))
	for _, x := range []struct {
		dst  *[]int
		cond string
	}{{&w.All, ""}, {&w.Bad, " AND " + suspicious}} {
		c, err := s.st.chart("ts>=? AND ts<?"+x.cond, []any{from, to}, from, weekStep)
		if err != nil {
			return err
		}
		for _, v := range c[:n] {
			*x.dst = append(*x.dst, v[0]+v[1]+v[2]+v[3])
		}
	}
	if w.Cur.Events == 0 {
		w.Gaps = append(w.Gaps, "W tym okresie Portier nie zapisał ani jednego zdarzenia. To nie znaczy, że nic się nie działo.")
		return nil
	}
	// cisza od pół doby wzwyż: przed pierwszym zdarzeniem albo w środku
	at := func(i int) string { return stampPL(time.UnixMilli(min(to, from+int64(i)*weekStep))) }
	for i := 0; i < n; {
		j := i
		for j < n && w.All[j] == 0 {
			j++
		}
		switch {
		case j-i < 6:
		case i == 0:
			w.Gaps = append(w.Gaps, "Zdarzenia są dopiero od "+at(j)+", więc raport nie obejmuje całego okresu.")
		default:
			w.Gaps = append(w.Gaps, fmt.Sprintf("Od %s do %s nie ma żadnych zdarzeń. To mogła być cisza albo przerwa w zbieraniu danych.", at(i), at(j)))
		}
		i = j + 1
	}
	if len(w.Gaps) > 3 {
		w.Gaps = append(w.Gaps[:2], fmt.Sprintf("Takich przerw było więcej, razem %d.", len(w.Gaps)))
	}
	return nil
}

func (s *Server) weekAlerts(w *week, from, to int64) error {
	in, err := s.st.alertRows("ts>=? AND ts<?", from, to)
	if err != nil {
		return err
	}
	open, err := s.st.alertRows("ack=0 AND ts<?", from)
	if err != nil {
		return err
	}
	w.Cur.Alerts, w.Old = len(in), 0
	kinds := map[string]int{}
	for _, a := range in {
		kinds[a.Kind]++
	}
	for k, n := range kinds {
		w.Kinds = append(w.Kinds, topRow{Name: k, N: n})
	}
	slices.SortFunc(w.Kinds, func(a, b topRow) int { return cmp.Or(b.N-a.N, strings.Compare(a.Name, b.Name)) })
	for _, a := range open {
		if !a.Muted {
			w.Old++
			in = append(in, a)
		}
	}
	for i := range in {
		a := &in[i]
		a.Ack = a.Ack || a.Muted
		if !a.Ack {
			w.Open++
			if a.Sev >= 3 {
				w.Crit++
			}
		}
	}
	slices.SortStableFunc(in, func(a, b alertRow) int {
		if a.Ack != b.Ack {
			return map[bool]int{false: -1, true: 1}[a.Ack]
		}
		return cmp.Or(b.Sev-a.Sev, cmp.Compare(b.Ts, a.Ts))
	})
	w.Alerts = in
	for _, a := range in {
		if a.Ts < from || a.IP == "" || !(strings.HasPrefix(a.Key, "newlogin|") || strings.HasPrefix(a.Key, "guess|") || strings.HasPrefix(a.Key, "marked|")) {
			continue
		}
		w.LoginN++
		if len(w.Logins) == rowsLogins {
			continue
		}
		l := weekLogin{Ts: a.Ts, IP: a.IP, Kind: a.Kind, Ack: a.Ack}
		ev, err := s.st.Events("ip=? AND ts=? AND kind='login' AND outcome='ok'", 1, a.IP, a.Ts)
		if err != nil {
			return err
		}
		if len(ev) > 0 {
			l.User, l.Service, l.Agent = ev[0].User, serviceLabel(ev[0].Service), ev[0].Agent
		}
		i := s.st.IP(a.IP)
		l.Name, l.CC = i.Name, i.Geo.CC
		w.Logins = append(w.Logins, l)
	}
	if w.HasPrev {
		return s.st.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE ts>=? AND ts<?`, w.From.AddDate(0, 0, -7).UnixMilli(), from).Scan(&w.Prev.Alerts)
	}
	return nil
}

// weekThreats ocenia adres w chwili jego ostatniej aktywności. Bieżąca ocena
// słabnie z czasem, więc atak z początku tygodnia zniknąłby z raportu.
func (s *Server) weekThreats(w *week, _, _ int64) error {
	st := s.st
	st.mu.Lock()
	defer st.mu.Unlock()
	for ip, n := range w.Cur.bad {
		i := st.ips[ip]
		if i == nil {
			continue
		}
		t := weekThreat{IPInfo: st.view(i), N: n}
		t.Verdict = verdict(i, st.book.Rating(ip), i.WAt)
		switch t.Verdict {
		case "attack":
			w.AttackN++
		case "watch":
			w.WatchN++
		default:
			continue
		}
		var why []string
		for _, p := range i.why(i.WAt) {
			why = append(why, p.Text)
		}
		t.Why = strings.Join(why[:min(3, len(why))], "; ")
		if t.Manual {
			t.Why = strings.TrimSuffix("Ocena ustawiona ręcznie. "+t.Why, " ")
		}
		w.Threats = append(w.Threats, t)
	}
	slices.SortFunc(w.Threats, func(a, b weekThreat) int {
		if a.Verdict != b.Verdict {
			return strings.Compare(a.Verdict, b.Verdict) // attack przed watch
		}
		return cmp.Or(b.N-a.N, strings.Compare(a.IP, b.IP))
	})
	w.Threats = w.Threats[:min(rowsThreats, len(w.Threats))]
	return nil
}

// weekExposed: każda usługa alarmuje tylko raz, więc bierzemy całą historię
// alarmów i dopisujemy, ile obcych adresów połączyło się w tym okresie.
func (s *Server) weekExposed(w *week, from, to int64) error {
	rows, err := s.st.db.Query(`SELECT agent,class,port,ip FROM conns WHERE dir='in' AND lan=0 AND class NOT IN('','p2p','web','ssh') AND last>=? AND first<? GROUP BY 1,2,3,4`, from, to)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := map[string]int{}
	for rows.Next() {
		var agent, class, ip string
		var port int
		if err := rows.Scan(&agent, &class, &port, &ip); err != nil {
			return err
		}
		if _, trusted, _ := s.book.Find(ip); !trusted {
			n[fmt.Sprintf("%s|%s|%d", agent, class, port)]++
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	const pre = ownAlert + "exposed|"
	l, err := s.st.alertRows(`key LIKE ? ESCAPE '\' AND ts<?`, likePrefix(pre), to)
	if err != nil {
		return err
	}
	for _, a := range l {
		k := strings.TrimPrefix(a.Key, pre)
		p := strings.Split(k, "|") // nazwa maszyny może zawierać kreskę, więc czytamy od końca
		if len(p) < 3 {
			continue
		}
		x := weekExposed{Ts: a.Ts, Agent: strings.Join(p[:len(p)-2], "|"), Port: p[len(p)-1], IPs: n[k], Ack: a.Ack}
		x.Name, x.Advice, _ = classInfo(p[len(p)-2])
		w.Exposed = append(w.Exposed, x)
	}
	slices.SortStableFunc(w.Exposed, func(a, b weekExposed) int { return b.IPs - a.IPs })
	return nil
}

func (s *Server) weekUsage(w *week, from, to int64) (err error) {
	w.Usage, err = s.usageBetween(from, to)
	w.Usage = w.Usage[:min(rowsUsage, len(w.Usage))]
	return err
}

func (s *Server) weekMachines(w *week, from, to int64) error {
	top, err := s.st.top("agent", "agent", "ts>=? AND ts<?", []any{from, to}, 1000)
	if err != nil {
		return err
	}
	n := map[string]int{}
	for _, t := range top {
		n[t.Name] = t.N
	}
	const pre = ownAlert + "silent|"
	quiet, err := s.st.alertRows(`key LIKE ? ESCAPE '\' AND ts>=? AND ts<?`, likePrefix(pre), from, to)
	if err != nil {
		return err
	}
	breaks := map[string]int{}
	for _, a := range quiet {
		k := strings.TrimPrefix(a.Key, pre)
		breaks[k[:max(0, strings.LastIndex(k, "|"))]]++
	}
	fresh := w.Made.Sub(s.st.started) < silentAfter()
	_, agents := s.st.Sources()
	for _, a := range agents {
		m := weekMachine{Name: a.Name, Last: a.Last, Events: n[a.Name], State: "Działa"}
		own := a.OS == "linux" || a.OS == "windows"
		if w.Made.Sub(time.UnixMilli(a.Last)) > silentAfter() {
			switch {
			case fresh:
				m.State = "Nie wiadomo" // serwer dopiero wstał
				m.Note = "serwer dopiero się uruchomił, maszyna jeszcze się nie zgłosiła"
			case own:
				m.State, m.Bad = "Milczy", true
			default:
				m.State = "Bez agenta"
			}
		}
		if b := breaks[a.Name]; b > 0 {
			m.Note = strings.TrimPrefix(m.Note+", "+plural(b, "przerwa", "przerwy", "przerw")+" w łączności, dane mogą być niepełne", ", ")
			m.Bad = true
		}
		if m.Events == 0 {
			m.Note = strings.TrimPrefix(m.Note+", brak zdarzeń w tym okresie", ", ")
		}
		w.Machines = append(w.Machines, m)
	}
	slices.SortStableFunc(w.Machines, func(a, b weekMachine) int {
		if a.Bad != b.Bad {
			return map[bool]int{true: -1, false: 1}[a.Bad]
		}
		return b.Events - a.Events
	})
	return nil
}

// weekTodo: tylko wnioski, za którymi stoją konkretne dane z tego raportu.
func (s *Server) weekTodo(w *week, from, to int64) error {
	add := func(title, f string, a ...any) { w.Todo = append(w.Todo, weekTodo{title, fmt.Sprintf(f, a...)}) }
	if w.Crit > 0 { // niesprawdzone krytyczne są na początku listy
		add("Sprawdź krytyczne alarmy", "Niesprawdzonych: %s. Najnowszy: „%s”. Szczegóły są w panelu, w widoku Alarmy.", thou(w.Crit), clip(tr(w.Alerts[0].Title), 80))
	}
	var open []weekExposed
	for _, x := range w.Exposed {
		if !x.Ack || x.IPs > 0 {
			open = append(open, x)
		}
	}
	if n := len(open); n > 0 {
		x := open[0]
		t := fmt.Sprintf("%s, port %s na maszynie %s.", x.Name, x.Port, clip(x.Agent, 50))
		if n > 1 {
			t = strings.TrimSuffix(t, ".") + " i " + pl(n-1, "inna usługa", "inne usługi", "innych usług") + "."
		}
		add("Zamknij dostęp z internetu", "%s Jeśli dostęp nie jest celowy, usuń przekierowanie portu w routerze i łącz się przez VPN.", t)
	}
	var who []string
	for _, l := range w.Logins {
		if !l.Ack {
			who = append(who, fmt.Sprintf("konto %s z adresu %s", clip(orHost(l.User, "nieznane"), 40), l.IP))
		}
	}
	if n := len(who); n > 0 {
		t := strings.Join(who[:min(2, n)], ", ")
		if n > 2 {
			t += fmt.Sprintf(" i %d więcej", n-2)
		}
		add("Potwierdź, że to znajome logowania", "%s. Jeśli to nikt od Was, zmień hasło i zakończ sesję.", titleCase(t))
	}
	var quiet []string
	for _, m := range w.Machines {
		if m.State == "Milczy" {
			quiet = append(quiet, clip(m.Name, 50))
		}
	}
	if n := len(quiet); n > 0 {
		t := strings.Join(quiet[:min(3, n)], ", ")
		if n > 3 {
			t += fmt.Sprintf(" i %d więcej", n-3)
		}
		add("Sprawdź milczące maszyny", "Nie przysyłają danych: %s. Sprawdź, czy działają i czy działa na nich agent.", t)
	}
	var sv, ag string
	var n int
	err := s.st.db.QueryRow(`SELECT service,agent,COUNT(*) FROM events WHERE kind='login' AND outcome='fail' AND ts>=? AND ts<? GROUP BY 1,2 ORDER BY 3 DESC,1,2 LIMIT 1`, from, to).Scan(&sv, &ag, &n)
	if err == nil && n >= 100 {
		how := "Włącz drugi składnik logowania albo ogranicz dostęp do VPN."
		switch sv {
		case "ssh":
			how = "Wyłącz logowanie hasłem i zostaw klucze albo ogranicz dostęp do VPN."
		case "rdp", "windows":
			how = "Udostępnij zdalny pulpit tylko przez VPN."
		}
		add("Utrudnij zgadywanie haseł", "Najwięcej nieudanych logowań (%s) trafiło w %s na maszynie %s. %s", thou(n), clip(serviceLabel(sv), 40), clip(ag, 50), how)
	}
	sites, err := s.st.top("site", "target", "ts>=? AND ts<? AND "+isWeb+" AND status>=500", []any{from, to}, 1)
	if err != nil {
		return err
	}
	if len(sites) > 0 && sites[0].N >= 50 {
		add("Sprawdź aplikację, która zwraca błędy", "%s: %s w tym okresie. Zwykle znaczy to, że program za serwerem WWW nie działa.", clip(sites[0].Name, 80), pl(sites[0].N, "błąd serwera", "błędy serwera", "błędów serwera"))
	}
	devs, err := s.st.Devices()
	if err != nil {
		return err
	}
	var fresh []string
	for _, d := range devs {
		if !d.Known && d.First >= from && d.First < to {
			fresh = append(fresh, clip(d.title(), 50))
		}
	}
	if n := len(fresh); n > 0 {
		add("Rozpoznaj nowe urządzenia w sieci", "%s: %s. Potwierdź je w panelu, w widoku Urządzenia.", pl(n, "nieznane urządzenie", "nieznane urządzenia", "nieznanych urządzeń"), strings.Join(fresh[:min(3, n)], ", ")+map[bool]string{true: " i inne"}[n > 3])
	}
	if rest := w.Open - w.Crit; rest > 0 && len(w.Todo) == 0 {
		add("Przejrzyj alarmy", "%s na sprawdzenie w panelu, w widoku Alarmy.", pl(rest, "alarm czeka", "alarmy czekają", "alarmów czeka"))
	}
	return nil
}

func (w *week) judge() {
	bad := ""
	if w.AttackN > 0 {
		bad = pl(w.AttackN, "adres próbował ataku", "adresy próbowały ataku", "adresów próbowało ataku") + ". "
	}
	switch {
	case w.Crit > 0:
		w.Mood, w.Head = "alarm", "Potrzebna reakcja: "+pl(w.Crit, "niesprawdzony krytyczny alarm", "niesprawdzone krytyczne alarmy", "niesprawdzonych krytycznych alarmów")+"."
		w.Sub = bad + "Zacznij od listy „Co warto zrobić”."
	case w.Open > 0:
		w.Mood, w.Head = "uwaga", "Nie ma nic krytycznego, ale "+pl(w.Open, "alarm czeka", "alarmy czekają", "alarmów czeka")+" na sprawdzenie."
		w.Sub = bad + "Zacznij od listy „Co warto zrobić”."
	case w.Cur.Events == 0:
		w.Mood, w.Head, w.Sub = "brak", "Brak danych, więc tego tygodnia nie da się ocenić.", "Sprawdź, czy maszyny są podłączone: w panelu, w widoku Źródła."
	case w.AttackN > 0:
		w.Mood, w.Head = "spokój", "Były próby ataku, ale nic nie wskazuje, żeby się udały."
		w.Sub = titleCase(strings.TrimSpace(bad)) + " Wszystkie alarmy są sprawdzone."
	default:
		w.Mood, w.Head, w.Sub = "spokój", "Spokojny tydzień, bez oznak ataku.", "Żaden alarm nie czeka na sprawdzenie."
	}
	if len(w.Gaps) > 0 && w.Cur.Events > 0 {
		w.Sub += " Dane są niepełne, więc obraz też może być niepełny."
	}
}

/* ---------- Zapis po polsku ---------- */

var monthsPL = []string{"stycznia", "lutego", "marca", "kwietnia", "maja", "czerwca", "lipca", "sierpnia", "września", "października", "listopada", "grudnia"}
var daysPL = []string{"nd", "pn", "wt", "śr", "cz", "pt", "sb"}

func datePL(t time.Time) string { return fmt.Sprintf("%d %s", t.Day(), monthsPL[t.Month()-1]) }
func stampPL(t time.Time) string {
	return datePL(t) + ", " + t.Format("15:04")
}

// spanPL: „od 21 do 27 grudnia 2026”. Koniec okresu jest wyłączny.
func spanPL(from, to time.Time) string {
	last := to.Add(-time.Millisecond)
	a := fmt.Sprint(from.Day())
	switch {
	case from.Year() != last.Year():
		a = datePL(from) + from.Format(" 2006")
	case from.Month() != last.Month():
		a = datePL(from)
	}
	return "od " + a + " do " + datePL(last) + last.Format(" 2006")
}

// thou rozdziela tysiące twardą spacją.
func thou(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "\u00a0" + s[i:]
	}
	return s
}

func pl(n int, one, few, many string) string {
	_, word, _ := strings.Cut(plural(n, one, few, many), " ")
	return thou(n) + " " + word
}

func sizeText(b int64) string {
	f, u := float64(b), 0
	units := []string{"B", "kB", "MB", "GB", "TB"}
	for f >= 999.5 && u < 4 {
		f, u = f/1000, u+1
	}
	s := strconv.FormatFloat(f, 'f', map[bool]int{true: 1, false: 0}[u > 0 && f < 99.95], 64)
	return strings.Replace(strings.TrimSuffix(s, ".0"), ".", ",", 1) + "\u00a0" + units[u]
}

// change opisuje różnicę do poprzedniego tygodnia. Przy małych liczbach
// procenty mylą, więc podajemy samą poprzednią wartość.
func change(cur, prev int) string {
	switch p := math.Round(float64(cur-prev) * 100 / float64(max(prev, 1))); {
	case cur == prev:
		return "bez zmian"
	case prev < 10 || p > 500:
		return "wcześniej " + thou(prev)
	case p == 0:
		return "prawie bez zmian"
	case p > 0:
		return fmt.Sprintf("o %.0f%% więcej", p)
	default:
		return fmt.Sprintf("o %.0f%% mniej", -p)
	}
}
