package server

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

const chartBuckets = 96

// chart: zdarzenia w czasie, [zwykłe, warte uwagi, ostrzeżenia, krytyczne].
func (s *Store) chart(where string, args []any, from, step int64) ([][4]int, error) {
	out := make([][4]int, chartBuckets)
	rows, err := s.db.Query(`SELECT (ts-?)/?,sev,COUNT(*) FROM events WHERE `+where+` GROUP BY 1,2`, append([]any{from, step}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b, sev, n int
		if err := rows.Scan(&b, &sev, &n); err != nil {
			return nil, err
		}
		if b >= 0 {
			out[min(b, chartBuckets-1)][max(0, min(sev, 3))] += n
		}
	}
	return out, rows.Err()
}

func chartStep(r *http.Request) int64 { return int64(hours(r)) * 3600000 / chartBuckets }

// eventList: pełny rejestr z filtrem, stronicowany po czasie i numerze.
// exportMax: tyle najnowszych wierszy trafia najwyżej do jednego pliku.
const exportMax = 20000

func (s *Server) eventList(r *http.Request) (any, error) {
	f, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	w, args := f.where()
	out := map[string]any{"from": f.from, "step": chartStep(r)}
	if r.URL.Query().Get("all") == "1" { // eksport
		ev, err := s.st.Events(w, exportMax, args...)
		return map[string]any{"events": ev}, err
	}
	if a, b, ok := strings.Cut(r.URL.Query().Get("before"), "-"); ok {
		ts, e1 := strconv.ParseInt(a, 10, 64)
		id, e2 := strconv.ParseInt(b, 10, 64)
		if e1 != nil || e2 != nil {
			return nil, errors.New("niepoprawna strona")
		}
		w, args = w+" AND (ts<? OR (ts=? AND id<?))", append(args, ts, ts, id)
	} else {
		var c [][4]int
		var ev []*Event
		var g errgroup.Group
		g.Go(func() (err error) { c, err = s.st.chart(w, args, f.from, chartStep(r)); return })
		g.Go(func() (err error) { ev, err = s.st.Events(w, 100, args...); return })
		if err := g.Wait(); err != nil {
			return nil, err
		}
		n := 0
		for _, b := range c {
			n += b[0] + b[1] + b[2] + b[3]
		}
		out["total"], out["chart"], out["events"] = n, c, ev
		return out, nil
	}
	ev, err := s.st.Events(w, 100, args...)
	out["events"] = ev
	return out, err
}

// explain mówi zwykłym językiem, skąd wzięło się zdarzenie i jego waga.
func explain(e *Event) []string {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	switch e.Source {
	case "Połączenia":
		add("Agent na %s zobaczył otwarte połączenie w systemie operacyjnym.", e.Agent)
	default:
		add("Wpis pochodzi ze źródła „%s” na maszynie %s.", e.Source, e.Agent)
	}
	if r := ruleBy[e.Tag]; r != nil {
		add("Adres żądania pasuje do reguły „%s”. Każde takie zdarzenie podnosi ocenę adresu (waga %.0f).", r.what, r.weight)
	}
	switch e.Tag {
	case "scanner":
		add("Program przedstawia się jako znane narzędzie do skanowania (waga 22).")
	case "bot":
		add("Program przedstawia się jako robot. Portier nie sprawdza, czy to prawda.")
	case "no_user":
		add("System odpowiedział, że takie konto nie istnieje, więc ktoś zgaduje nazwy.")
	case "crowdsec":
		add("CrowdSec uznał ten adres za groźny i zablokował go (waga 40).")
	case "threat":
		add("Zagrożenie rozpoznało UniFi, a nie Portier (waga 45).")
	case "fw_block":
		add("Zapora zatrzymała ten ruch, więc nie dotarł do celu.")
	case "auto":
		add("Portier nie zna formatu tego logu. Adres, konto i wynik odczytał ze słów w treści, więc sprawdź oryginalny wpis.")
	case "bad_password":
		add("Windows zgłosił złe hasło do istniejącego konta.")
	}
	if e.Kind == "login" {
		switch {
		case e.Service == "windows-local":
			add("Windows odrzucił logowanie, które zaczęło się na tej samej maszynie albo bez podanego adresu. Tak wyglądają pomyłki przy klawiaturze, usługi i zadania ze starym hasłem, ale też próba przejęcia wyższych uprawnień.")
		case e.Outcome == "fail":
			if e.Service == "vnc" {
				add("Program VNC odrzucił hasło lub konto. Samo połączenie bez podania hasła nie jest liczone jako logowanie.")
			}
			add("Nieudane logowanie. Od 5 świeżych prób adres dostaje ocenę „Podejrzany”, od 20 „Atakuje”.")
		case e.Outcome == "ok":
			if e.Service == "qbittorrent" || e.Service == "vnc" {
				add("Program %s zapisał udane logowanie.", serviceLabel(e.Service))
			} else {
				add("System potwierdził udane logowanie.")
			}
		case e.Path != "":
			add("To wysłany formularz logowania. Serwer WWW nie wie, czy hasło było dobre, wie to tylko aplikacja.")
		}
	}
	if e.Code != "" && e.Path != "" {
		add("Serwer odpowiedział kodem %d (%s).", e.Status, e.Code)
	}
	return out
}

func (s *Server) event(r *http.Request) (any, error) {
	l, err := s.st.Events("id=?", 1, r.URL.Query().Get("id"))
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, errors.New("tego zdarzenia nie ma już w historii")
	}
	e := l[0]
	out := map[string]any{"event": e, "why": explain(e), "near": []*Event{}, "kind": orHost(kindNames[e.Kind], e.Kind), "service": serviceLabel(e.Service), "tag": titleCase(tagName(e.Tag))}
	if e.IP != "" {
		out["info"] = s.st.IP(e.IP)
		near, err := s.st.Events("ip=? AND ts BETWEEN ? AND ? AND id!=?", 20, e.IP, e.Ts-600000, e.Ts+600000, e.ID)
		if err != nil {
			return nil, err
		}
		out["near"] = near
	}
	if e.Kind == "conn" {
		l, err := s.st.scanConns("ip=? AND agent=? AND port=? AND dir=? AND first<=? ORDER BY first DESC LIMIT 1", e.IP, e.Agent, e.Status, e.Method, e.Ts+5000)
		if err != nil {
			return nil, err
		}
		if len(l) > 0 {
			out["conn"] = l[0].ID
		}
	}
	return out, nil
}

type topRow struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	N       int    `json:"n"`
	OK      int    `json:"ok"`
	Fail    int    `json:"fail"`
	Last    int64  `json:"last"`
	Verdict string `json:"verdict,omitempty"`
}

func (s *Store) top(field, col, where string, args []any, limit int) ([]topRow, error) {
	rows, err := s.db.Query(`SELECT `+col+`,COUNT(*),SUM(outcome='ok'),SUM(outcome='fail'),MAX(ts) FROM events WHERE `+where+` AND `+col+`!='' GROUP BY 1 ORDER BY 2 DESC LIMIT `+fmt.Sprint(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []topRow{}
	for rows.Next() {
		var t topRow
		if err := rows.Scan(&t.Name, &t.N, &t.OK, &t.Fail, &t.Last); err != nil {
			return nil, err
		}
		t.Label = facetLabel(field, t.Name)
		out = append(out, t)
	}
	return out, rows.Err()
}

// entity: szczegóły czegokolwiek, co da się opisać filtrem (konto, strona,
// maszyna, usługa, kraj, kod). Jeden widok zamiast osobnego dla każdego.
func (s *Server) entity(r *http.Request) (any, error) {
	f, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	if f.empty() {
		return nil, errors.New("brak wskazanego elementu")
	}
	w, args := f.where()
	var t struct {
		N, OK, Fail, IPs, Err int
		First, Last           int64
	}
	if err := s.st.db.QueryRow(`SELECT COUNT(*),COALESCE(SUM(outcome='ok'),0),COALESCE(SUM(outcome='fail'),0),COUNT(DISTINCT ip),COALESCE(SUM(`+isWeb+` AND status>=500),0),COALESCE(MIN(ts),0),COALESCE(MAX(ts),0) FROM events WHERE `+w, args...).Scan(&t.N, &t.OK, &t.Fail, &t.IPs, &t.Err, &t.First, &t.Last); err != nil {
		return nil, err
	}
	// każde zestawienie to osobne przejście po danych, więc liczymy je równolegle
	tops := map[string][]topRow{}
	var mu sync.Mutex
	var codes []codeStat
	var c [][4]int
	var ev []*Event
	var g errgroup.Group
	for _, x := range [][2]string{{"ip", "ip"}, {"user", "user"}, {"agent", "agent"}, {"service", "service"}, {"site", "target"}, {"tag", "tag"}, {"path", "path"}} {
		g.Go(func() error {
			cond := w
			if x[0] == "path" {
				cond += " AND " + isWeb
			}
			l, err := s.st.top(x[0], x[1], cond, args, 12)
			mu.Lock()
			tops[x[0]] = l
			mu.Unlock()
			return err
		})
	}
	g.Go(func() (err error) { codes, err = s.st.codes(w, args...); return })
	g.Go(func() (err error) { c, err = s.st.chart(w, args, f.from, chartStep(r)); return })
	g.Go(func() (err error) { ev, err = s.st.Events(w, 60, args...); return })
	if err := g.Wait(); err != nil {
		return nil, err
	}
	for i := range tops["ip"] {
		x := &tops["ip"][i]
		v := s.st.IP(x.Name)
		x.Label, x.Verdict = orHost(v.Name, x.Name), v.Verdict
	}
	return map[string]any{"n": t.N, "ok": t.OK, "fail": t.Fail, "ips": t.IPs, "errors": t.Err, "first": t.First, "last": t.Last,
		"top": tops, "codes": codes, "chart": c, "from": f.from, "step": chartStep(r), "events": ev}, nil
}

// graph: kto łączy się z którą maszyną. Groźni mają pierwszeństwo, żeby nie
// zniknęli w tłumie zwykłych gości.
func (s *Server) graph(r *http.Request) (any, error) {
	f, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	w, args := f.where()
	rows, err := s.st.db.Query(`SELECT agent,ip,COUNT(*),MAX(ts) FROM events WHERE ip!='' AND `+w+` GROUP BY agent,ip ORDER BY 3 DESC LIMIT 3000`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type link struct {
		Agent string `json:"agent"`
		IP    string `json:"ip"`
		N     int    `json:"n"`
		Last  int64  `json:"last"`
	}
	var all []link
	for rows.Next() {
		var l link
		if err := rows.Scan(&l.Agent, &l.IP, &l.N, &l.Last); err != nil {
			return nil, err
		}
		all = append(all, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	info := map[string]*IPInfo{}
	n := map[string]int{}
	for _, l := range all {
		n[l.IP] += l.N
		if info[l.IP] == nil {
			info[l.IP] = s.st.IP(l.IP)
		}
	}
	ips := make([]string, 0, len(info))
	for ip := range info {
		ips = append(ips, ip)
	}
	rank := map[string]int{"attack": 0, "watch": 1, "known": 2, "normal": 3}
	sort.Slice(ips, func(a, b int) bool {
		x, y := rank[info[ips[a]].Verdict], rank[info[ips[b]].Verdict]
		if x != y {
			return x < y
		}
		if n[ips[a]] != n[ips[b]] {
			return n[ips[a]] > n[ips[b]]
		}
		return ips[a] < ips[b]
	})
	const most = 140
	keep := map[string]bool{}
	nodes := []map[string]any{}
	for _, ip := range ips[:min(most, len(ips))] {
		keep[ip] = true
		i := info[ip]
		nodes = append(nodes, map[string]any{"id": ip, "name": i.Name, "v": i.Verdict, "n": n[ip], "last": i.Last, "cc": i.Geo.CC, "city": i.Geo.City})
	}
	links := []link{}
	for _, l := range all {
		if keep[l.IP] {
			links = append(links, l)
		}
	}
	return map[string]any{"nodes": nodes, "links": links, "hidden": max(0, len(ips)-most)}, nil
}

// alarmy: na czym polega każdy rodzaj i kiedy się włącza.
var alertKinds = []struct{ prefix, name, why string }{
	{"guess|", "Udane logowanie po próbach", "Z tego adresu było co najmniej 5 świeżych nieudanych logowań, a potem jedno udane. Tak wygląda odgadnięte hasło, ale też zwykła pomyłka właściciela konta."},
	{"newlogin|", "Logowanie z nowego miejsca", "To pierwsze udane logowanie na to konto z tego publicznego adresu, a adres nie jest opisany w książce adresowej."},
	{"marked|", "Logowanie z groźnego adresu", "Zalogowano się z adresu, który ktoś ręcznie oznaczył jako podejrzany lub atakujący."},
	{"hour|", "Nietypowa pora logowania", "Konto ma co najmniej 20 logowań z ostatnich dwóch tygodni lub dłużej i żadne nie było w tych godzinach (z dokładnością do 2 godzin)."},
	{"leak|", "Możliwy wyciek pliku", "Ktoś poprosił o plik, który zwykle zawiera sekrety, a serwer odpowiedział kodem 200. Aplikacje, które na każdy adres zwracają stronę główną, wywołują fałszywy alarm."},
	{"outbad|", "Połączenie z podejrzanym adresem", "Program na Twojej maszynie sam otworzył połączenie do adresu ocenionego jako podejrzany lub atakujący, także z powodu wpisu na liście zagrożeń. Torrenty nie wywołują tego alarmu."},
	{outflowKey, "Dane do nieznanego adresu", "Urządzenie wysłało w ciągu doby do jednego adresu w internecie więcej niż ustawiony próg. Nieznany adres to taki, którego nie ma w książce adresowej i do którego to urządzenie wcześniej tyle nie wysyłało. Duże chmury, np. Google albo Microsoft, rozpoznajemy po nazwie firmy. Pewne torrenty nie wywołują alarmu. Przy 10-krotnym przekroczeniu progu alarm pojawi się drugi raz. Próg zmienisz w Ustawieniach, w „Ocena i alarmy”."},
	{"threat|", "Zagrożenie z UniFi", "Alarm przekazało UniFi w swoich logach."},
	{"inside|", "Zagrożenie w sieci lokalnej", "Adres z sieci lokalnej przekroczył próg oceny „Atakuje”."},
	{ownAlert + "exposed|", "Usługa otwarta na internet", "Z publicznego adresu ktoś połączył się z usługą, która zwykle nie powinna być dostępna z internetu: VNC, RDP, baza danych, udziały plików, Docker, WinRM, RPC, Telnet, FTP albo panel programu do torrentów. Decyduje nazwa programu, a dopiero potem numer portu. Każda usługa na danej maszynie zgłasza się raz, dopóki alarm jest w historii. Adresy zaufane nie wywołują alarmu."},
	{ownAlert + "port|", "Nowy otwarty port", "Na maszynie pojawił się port usługi wysokiego ryzyka, którego wcześniej na niej nie było, i jest dostępny spoza niej. Przez pierwszą dobę po zgłoszeniu się maszyny Portier zapamiętuje porty bez alarmu. Każdy port zgłasza się raz, a oznaczony „Tak ma być” wcale."},
	{ownAlert + "ports|", "Wiele nowych portów", "Naraz pojawiło się więcej niż 5 nowych portów wysokiego ryzyka."},
	{ownAlert + "agentupd|", "Nieudana aktualizacja agenta", "Nowa wersja agenta nie uruchomiła się poprawnie albo maszyna nie odezwała się w ciągu 20 minut. Agent wraca wtedy sam do poprzedniej wersji, a pozostałe maszyny czekają."},
	{ownAlert + "silent|", "Milcząca maszyna", "Agent nie odezwał się dłużej niż ustawiony czas. Próg zmienisz w Ustawieniach."},
	{ownAlert + "upload|", "Nietypowe wysyłanie", "W tej godzinie urządzenie wysłało więcej niż ustawiony próg, co najmniej 10 razy więcej niż typowo i 2 razy więcej niż dotychczasowy rekord z 14 dni."},
	{ownAlert + "link|", "Przerwa w internecie", "Przez co najmniej minutę nie odpowiedział żaden z adresów kontrolnych. Listę adresów zmienisz w Ustawieniach, w „Ocena i alarmy”. Alarm zamyka się sam, gdy łącze wróci."},
	{ownAlert + "linkok|", "Koniec przerwy w internecie", "Po przerwie trwającej co najmniej minutę adresy kontrolne znów odpowiadają. Ta wiadomość dociera także wtedy, gdy w czasie przerwy nie dało się wysłać powiadomienia."},
	{ownAlert + "gone|", "Zniknęło pilnowane urządzenie", "Urządzenia, które każesz pilnować, nie widać od 10 minut ani w UniFi, ani u agentów, i nie odpowiada na próbę połączenia, chociaż inne urządzenia widać. Alarm zamyka się sam, gdy urządzenie wróci."},
	{ownAlert + "newcc|", "Nowy kraj", "Urządzenie, które Portier obserwuje co najmniej tydzień i które dotąd łączyło się najwyżej z 5 krajami, wysłało lub odebrało co najmniej 100 kB od adresu w nowym kraju. Duże chmury, np. Google, i maszyny z torrentami nie wywołują alarmu."},
	{ownAlert + "dockerctl|", "Sterowanie Dockerem", "Przez docker-socket-proxy przeszło polecenie inne niż odczyt, np. uruchomienie albo usunięcie kontenera, i Docker je przyjął."},
	{ownAlert + "scan|", "Skanowanie sieci", "Jedno urządzenie z Twojej sieci w ciągu 10 minut sprawdziło co najmniej 20 portów na innym, 15 urządzeń na tym samym porcie albo 50 adresów w internecie na porcie, którego szukają wirusy, i prawie nic przy tym nie przesłało. Ruch w sieci lokalnej widzą tylko agenci oraz router, gdy ruch przez niego przechodzi."},
	{ownAlert + "device|", "Nowe urządzenie", "Adresu sprzętowego (MAC) nie było wcześniej na liście urządzeń, a doba uczenia już minęła."},
	{ownAlert + "devices|", "Wiele nowych urządzeń", "Naraz pojawiło się więcej niż 5 urządzeń, których nie było na liście."},
	{ownAlert + "cert|", "Certyfikat strony", "Portier raz na dobę czyta certyfikat strony. Alarmuje 21, 7 i 1 dzień przed końcem, po wygaśnięciu oraz gdy certyfikat jest wystawiony na inną nazwę. Przy certyfikatach krótszych niż 84 dni progi są odpowiednio mniejsze. Każdy próg zgłasza się raz, a alarm zamyka się sam po odnowieniu."},
	{ownAlert + "backup|", "Nieudana kopia", "Codzienna kopia ustawień zakończyła się błędem."},
	{ownAlert + "weekly|", "Nieudany raport", "Raport tygodniowy nie powstał z powodu błędu. Portier próbuje ponownie co 15 minut."},
}

func alertKind(key string) (name, why string) {
	for _, k := range alertKinds {
		if strings.HasPrefix(key, k.prefix) {
			return k.name, k.why
		}
	}
	return "Inny", ""
}

type alertRow struct {
	Alert
	Kind  string `json:"kind"`
	Ack   bool   `json:"ack"`
	AckBy string `json:"ack_by"`
	AckTs int64  `json:"ack_ts"`
	Muted bool   `json:"muted"` // adres oznaczono później jako zaufany
}

func (s *Store) alertRows(where string, args ...any) ([]alertRow, error) {
	rows, err := s.db.Query(`SELECT id,ts,key,ip,sev,title,text,ack,ack_by,ack_ts FROM alerts WHERE `+where+` ORDER BY ts DESC,id DESC LIMIT 1000`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []alertRow{}
	for rows.Next() {
		var a alertRow
		if err := rows.Scan(&a.ID, &a.Ts, &a.Key, &a.IP, &a.Sev, &a.Title, &a.Text, &a.Ack, &a.AckBy, &a.AckTs); err != nil {
			return nil, err
		}
		a.Kind, _ = alertKind(a.Key)
		if a.AckBy == muteBy {
			a.Muted = true
		}
		if _, trusted, _ := s.book.Find(a.IP); trusted && !strings.HasPrefix(a.Key, ownAlert) {
			a.Muted = true
		}
		out = append(out, a)
	}
	rows.Close()
	for i := range out {
		s.dress(&out[i].Alert)
	}
	return out, rows.Err()
}

func (s *Server) alertList(r *http.Request) (any, error) {
	f, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	l, err := s.st.alertRows("ts>=? OR ack=0", f.from)
	if err != nil {
		return nil, err
	}
	out := []alertRow{}
	for _, a := range l {
		i := &IPInfo{}
		if a.IP != "" {
			i = s.st.IP(a.IP)
		} else if f.hasIPTerms() {
			continue
		}
		if f.matchIP(i) && (f.q == "" || has(f.q, a.Title, a.Text, a.IP) || i.textMatch(f.q)) {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *Server) alertOne(r *http.Request) (any, error) {
	l, err := s.st.alertRows("id=?", r.URL.Query().Get("id"))
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, errors.New("tego alarmu nie ma już w historii")
	}
	a := l[0]
	_, why := alertKind(a.Key)
	out := map[string]any{"alert": a, "why": why, "events": []*Event{}, "port": portOfAlert(a.Key), "flow": flowOfAlert(a.Key)}
	if scope, critical := muteScope(a.Key); scope != "" {
		out["mute"] = map[string]bool{"short": critical}
	}
	if x, ok := strings.CutPrefix(a.Key, ownAlert+"cert|"); ok {
		out["cert"], _, _ = strings.Cut(x, "|")
	}
	if a.IP != "" {
		out["info"] = s.st.IP(a.IP)
		ev, err := s.st.Events("ip=? AND ts BETWEEN ? AND ?", 40, a.IP, a.Ts-3600000, a.Ts+60000)
		if err != nil {
			return nil, err
		}
		out["events"] = ev
	}
	return out, nil
}

type scorePart struct {
	Text   string  `json:"text"`
	Count  int     `json:"count"`  // ile razy w całej historii
	Weight float64 `json:"weight"` // ile z tego jeszcze się liczy
	Points float64 `json:"points"`
}

// why rozkłada ocenę adresu na składniki; suma punktów to wynik.
func (i *IPInfo) why(at int64) []scorePart {
	f := fade(at - i.WAt)
	out := []scorePart{}
	for t, raw := range i.W {
		n := raw * f
		p := scorePart{Weight: math.Round(n*10) / 10, Points: math.Round(tagPoints(t, n)*10) / 10}
		switch t {
		case wFail:
			p.Text, p.Count = "Nieudane logowania", i.LoginFail
		case wWeb, wWebErr:
			continue
		default:
			p.Text, p.Count = titleCase(orHost(tagName(t), t)), i.Tags[t]
		}
		if p.Points >= 0.1 {
			out = append(out, p)
		}
	}
	if manyErrors(i, f) {
		out = append(out, scorePart{"Większość żądań o strony, których nie ma", i.WebErr, math.Round(i.W[wWebErr] * f), 20})
	}
	for _, id := range i.Lists {
		if l := threatByID(id); l != nil && l.points > 0 {
			out = append(out, scorePart{"Jest na liście zagrożeń " + l.name, 1, 1, l.points})
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Points > out[b].Points })
	return out
}

func (s *Store) why(ip string) []scorePart {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := IPInfo{}
	if x := s.ips[ip]; x != nil {
		i = *x
	}
	i.Lists = s.lists.hits(ip)
	return i.why(time.Now().UnixMilli())
}

func ago(ts int64) time.Duration { return time.Since(time.UnixMilli(ts)) }
