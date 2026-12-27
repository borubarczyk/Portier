package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"
)

type Report struct {
	Title string   `json:"title"`
	Lines []string `json:"lines"`
}

func (r *Report) text() string { return "• " + strings.Join(r.Lines, "\n• ") }

// report streszcza ostatnią dobę zwykłym językiem.
func (s *Server) report(now time.Time) (*Report, error) {
	from := now.Add(-24 * time.Hour).UnixMilli()
	r := &Report{Title: "Portier: spokojna doba"}
	add := func(f string, a ...any) { r.Lines = append(r.Lines, fmt.Sprintf(f, a...)) }

	alerts, err := s.st.Alerts()
	if err != nil {
		return nil, err
	}
	if n := len(alerts); n > 0 {
		r.Title = "Portier: " + plural(n, "sprawa do sprawdzenia", "sprawy do sprawdzenia", "spraw do sprawdzenia")
		for _, a := range alerts[:min(3, n)] {
			add("Do sprawdzenia: %s", a.Title)
		}
	}

	rows, err := s.st.db.Query(`SELECT user,service,ip,COUNT(*) FROM events WHERE kind='login' AND outcome='ok' AND ts>=? GROUP BY user,service,ip ORDER BY 4 DESC`, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var in []string
	for rows.Next() {
		var u, sv, ip string
		var n int
		if err := rows.Scan(&u, &sv, &ip, &n); err != nil {
			return nil, err
		}
		// tylko nazwy nadane przez Ciebie lub sieć; domena z DNS myliłaby co do tego, kto wszedł
		who, _, _ := s.book.Find(ip)
		if who == "" || strings.HasPrefix(who, "Sieć lokalna") {
			who = ip
			if c := countryPL(s.st.IP(ip).Geo.CC); c != "" {
				who += ", " + c
			}
		}
		in = append(in, fmt.Sprintf("%s przez %s (%s)", orHost(u, "nieznane konto"), serviceLabel(sv), who))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(in) == 0 {
		add("Nikt się nie logował.")
	} else {
		t := strings.Join(in[:min(5, len(in))], ", ")
		if len(in) > 5 {
			t += fmt.Sprintf(" i %d więcej", len(in)-5)
		}
		add("Zalogowali się: %s.", t)
	}

	var fails, web, broken int
	if err := s.st.db.QueryRow(`SELECT COALESCE(SUM(kind='login' AND outcome='fail'),0),COALESCE(SUM(`+isWeb+`),0),COALESCE(SUM(`+isWeb+` AND status>=500),0) FROM events WHERE ts>=?`, from).Scan(&fails, &web, &broken); err != nil {
		return nil, err
	}
	bad, land := 0, map[string]int{}
	for _, i := range s.st.IPs(from) {
		if i.Verdict == "attack" {
			bad++
			if c := countryPL(i.Geo.CC); c != "" {
				land[c]++
			}
		}
	}
	if fails+bad > 0 {
		t := fmt.Sprintf("Próby włamania: %s, atakujących adresów: %d", plural(fails, "nieudane logowanie", "nieudane logowania", "nieudanych logowań"), bad)
		var c []string
		for x := range land {
			c = append(c, x)
		}
		sort.Slice(c, func(a, b int) bool {
			if land[c[a]] != land[c[b]] {
				return land[c[a]] > land[c[b]]
			}
			return c[a] < c[b]
		})
		if len(c) > 0 {
			t += ", najwięcej: " + strings.Join(c[:min(3, len(c))], ", ")
		}
		add("%s.", t)
	} else {
		add("Nikt nie próbował się włamać.")
	}
	if web > 0 {
		t := "Strony: " + plural(web, "żądanie", "żądania", "żądań")
		if broken > 0 {
			t += ", w tym " + plural(broken, "błąd serwera", "błędy serwera", "błędów serwera")
		}
		add("%s.", t)
	}
	use, err := s.usage(from)
	if err != nil {
		return nil, err
	}
	var top []string
	for _, u := range use[:min(3, len(use))] {
		top = append(top, fmt.Sprintf("%s %s", orHost(u.Name, u.IP), sizePL(u.Down+u.Up)))
	}
	if len(top) > 0 {
		add("Najwięcej danych: %s.", strings.Join(top, ", "))
	}
	devs, err := s.st.Devices()
	if err != nil {
		return nil, err
	}
	var fresh []string
	for _, d := range devs {
		if !d.Known && d.First >= from {
			fresh = append(fresh, d.title())
		}
	}
	if n := len(fresh); n > 0 {
		add("Nowe urządzenia w sieci: %s.", strings.Join(fresh[:min(5, n)], ", ")+map[bool]string{true: " i inne"}[n > 5])
	}
	var q, blocked int
	if err := s.st.db.QueryRow(`SELECT COALESCE(SUM(n),0),COALESCE(SUM(blocked),0) FROM dns WHERE hour>=?`, from).Scan(&q, &blocked); err != nil {
		return nil, err
	}
	if q > 0 {
		add("AdGuard: %s, zablokowane %d%%.", plural(q, "zapytanie", "zapytania", "zapytań"), blocked*100/q)
	}
	return r, nil
}

// reportTime czyta PORTIER_REPORT (GG:MM); ok=false oznacza wyłączony raport.
func reportTime() (h, m int, ok bool, err error) {
	v := env("PORTIER_REPORT", "08:00")
	if v == "off" {
		return 0, 0, false, nil
	}
	t, err := time.Parse("15:04", v)
	if err != nil {
		return 0, 0, false, errors.New("PORTIER_REPORT: podaj godzinę, np. 08:00, albo off")
	}
	return t.Hour(), t.Minute(), true, nil
}

// dueReport: czy pora na dzisiejszy raport. Spóźniony do trzech godzin
// (np. przez restart) jeszcze wyślemy, późniejszy już nie ma sensu.
func dueReport(now time.Time, h, m int, last string) bool {
	at := time.Date(now.Year(), now.Month(), now.Day(), h, m, 0, 0, now.Location())
	return !now.Before(at) && now.Sub(at) < 3*time.Hour && last != now.Format("2006-01-02")
}

func (s *Server) dailyReport(ctx context.Context, h, m int) {
	for {
		now := time.Now()
		if dueReport(now, h, m, s.st.getKV("report")) {
			r, err := s.report(now)
			if err == nil {
				err = s.ntfy.Push(r.Title, r.text(), 3)
			}
			if err != nil {
				log.Println("raport dzienny, ponowię:", err)
			} else if err := s.st.setKV("report", now.Format("2006-01-02")); err != nil {
				log.Println("raport dzienny:", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// Ntfy wysyła ważne alarmy i raport na telefon.
type Ntfy struct {
	url, token string
	http       *http.Client
	ch         chan *Alert
}

func NewNtfy() *Ntfy {
	n := &Ntfy{url: env("NTFY_URL", ""), token: env("NTFY_TOKEN", ""), http: &http.Client{Timeout: 10 * time.Second}, ch: make(chan *Alert, 50)}
	if n.url != "" {
		go func() {
			for a := range n.ch {
				prio := 3
				if a.Sev >= 3 {
					prio = 5
				}
				if err := n.Push("Portier: "+a.Title, a.Text, prio); err != nil {
					log.Println(err)
				}
			}
		}()
	}
	return n
}

func (n *Ntfy) Push(title, text string, prio int) error {
	if n.url == "" {
		return errors.New("ustaw NTFY_URL w pliku .env")
	}
	rq, err := http.NewRequest("POST", n.url, bytes.NewReader([]byte(text)))
	if err != nil {
		return errors.New("NTFY_URL jest niepoprawny")
	}
	// tytuł w parametrze, bo nagłówki HTTP nie przenoszą polskich znaków
	q := rq.URL.Query()
	q.Set("title", title)
	q.Set("priority", fmt.Sprint(prio))
	rq.URL.RawQuery = q.Encode()
	if n.token != "" {
		rq.Header.Set("Authorization", "Bearer "+n.token)
	}
	rs, err := n.http.Do(rq)
	if err != nil {
		return errors.New("ntfy nie odpowiada")
	}
	defer rs.Body.Close()
	if rs.StatusCode >= 300 {
		return fmt.Errorf("ntfy odpowiedziało %s", rs.Status)
	}
	return nil
}

func (n *Ntfy) Send(al []*Alert) {
	if n.url == "" {
		return
	}
	for _, a := range al {
		if a.Sev < 2 || time.Now().UnixMilli()-a.Ts > 3600000 { // historia z pierwszego uruchomienia nie dzwoni
			continue
		}
		select {
		case n.ch <- a:
		default:
		}
	}
}
