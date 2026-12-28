package server

import (
	"context"
	"fmt"
	"log"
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

// dueReport: czy pora na dzisiejszy raport. Spóźniony do trzech godzin
// (np. przez restart) jeszcze wyślemy, późniejszy już nie ma sensu.
func dueReport(now time.Time, h, m int, last string) bool {
	at := time.Date(now.Year(), now.Month(), now.Day(), h, m, 0, 0, now.Location())
	return !now.Before(at) && now.Sub(at) < 3*time.Hour && last != now.Format("2006-01-02")
}

func (s *Server) dailyReport(ctx context.Context) {
	for {
		now := time.Now()
		c, _ := s.ntfy.config() // godzina może zmienić się w panelu
		at, err := time.Parse("15:04", c.Report)
		if err == nil && c.URL != "" && dueReport(now, at.Hour(), at.Minute(), s.st.getKV("report")) {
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
		s.channelReports(now)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
