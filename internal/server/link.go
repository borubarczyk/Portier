package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Stan łącza. Co 10 sekund Portier otwiera i zamyka połączenie z kilkoma
// dużymi serwerami. Mierzy czas odpowiedzi, a gdy milczą wszystkie, uznaje, że
// internet nie działa. Niczego przy tym nie wysyła.

const linkSchema = `CREATE TABLE IF NOT EXISTS linkmin(ts INTEGER PRIMARY KEY, ms INTEGER, worst INTEGER, sent INTEGER, lost INTEGER);
CREATE TABLE IF NOT EXISTS linkout(start INTEGER PRIMARY KEY, last INTEGER, stop INTEGER);`

const (
	linkEvery  = 10 * time.Second
	linkWait   = 3 * time.Second
	linkRounds = 3           // tyle nieudanych prób z rzędu to przerwa
	linkAlarm  = time.Minute // krótsze przerwy widać tylko w historii
	linkHosts  = "1.1.1.1, 8.8.8.8, 9.9.9.9"
)

type linkState struct {
	mu        sync.Mutex
	known     bool
	up        bool
	since     int64 // od kiedy obecny stan
	ms        int64
	fails     int
	firstFail int64
	told      bool
	minute    int64
	sum, n    int64
	worst     int64
	sent      int64
	lost      int64
}

// cleanLinkHosts przyjmuje adresy IP albo nazwy, opcjonalnie z portem.
func cleanLinkHosts(raw string) (string, error) {
	var out []string
	for _, h := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		host, port := h, ""
		if a, err := netip.ParseAddr(h); err != nil || !a.IsValid() {
			if x, p, err := net.SplitHostPort(h); err == nil {
				host, port = x, p
			}
		}
		n, perr := strconv.Atoi(orHost(port, "443"))
		if host == "" || strings.ContainsAny(host, "/?#@") || len(host) > 200 || perr != nil || n < 1 || n > 65535 {
			return "", errors.New("adresy do sprawdzania łącza: wpisz adresy IP lub nazwy po przecinku")
		}
		if port != "" {
			host = net.JoinHostPort(host, port)
		}
		out = append(out, host)
	}
	if len(out) == 0 || len(out) > 6 {
		return "", errors.New("adresy do sprawdzania łącza: podaj od 1 do 6")
	}
	return strings.Join(out, ", "), nil
}

func linkTarget(h string) string {
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	return net.JoinHostPort(h, "443")
}

// reach mierzy czas otwarcia połączenia. Odmowa też jest odpowiedzią.
func reach(ctx context.Context, addr string, wait time.Duration) (time.Duration, bool) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	t := time.Now()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err == nil {
		c.Close()
	}
	return time.Since(t), err == nil || errors.Is(err, syscall.ECONNREFUSED)
}

func (s *Store) linkRound(ctx context.Context, hosts []string) (best time.Duration, ok int) {
	type res struct {
		d  time.Duration
		ok bool
	}
	ch := make(chan res, len(hosts))
	for _, h := range hosts {
		go func() {
			d, ok := reach(ctx, linkTarget(h), linkWait)
			ch <- res{d, ok}
		}()
	}
	for range hosts {
		if r := <-ch; r.ok {
			if ok == 0 || r.d < best {
				best = r.d
			}
			ok++
		}
	}
	return
}

// linkNote przyjmuje wynik jednej rundy.
func (s *Store) linkNote(now time.Time, best time.Duration, ok, all int) error {
	l := &s.link
	l.mu.Lock()
	defer l.mu.Unlock()
	ms := now.UnixMilli()
	if m := ms - ms%60000; m != l.minute {
		if err := s.linkFlush(); err != nil {
			return err
		}
		l.minute, l.sum, l.n, l.worst, l.sent, l.lost = m, 0, 0, 0, 0, 0
	}
	l.sent, l.lost = l.sent+int64(all), l.lost+int64(all-ok)
	if ok > 0 {
		l.ms = max(1, best.Milliseconds())
		l.sum, l.n, l.worst = l.sum+l.ms, l.n+1, max(l.worst, l.ms)
		l.fails = 0
		if !l.known || !l.up {
			if err := s.linkBack(ms); err != nil {
				return err
			}
			l.known, l.up, l.since, l.told = true, true, ms, false
		}
		return nil
	}
	if l.fails++; l.fails == 1 {
		l.firstFail = ms
	}
	if l.fails < linkRounds {
		return nil
	}
	if !l.known || l.up {
		l.known, l.up, l.since = true, false, l.firstFail
	}
	if _, err := s.db.Exec(`INSERT INTO linkout VALUES(?,?,0) ON CONFLICT(start) DO UPDATE SET last=excluded.last`, l.since, ms); err != nil {
		return err
	}
	if !l.told && ms-l.since >= linkAlarm.Milliseconds() {
		l.told = true
		s.raise(&Alert{Ts: ms, Key: fmt.Sprintf("%slink|%d", ownAlert, l.since), Sev: 2, Title: "Internet nie działa",
			Text: "Od " + time.UnixMilli(l.since).Format("15:04") + " żaden z adresów kontrolnych nie odpowiada. Przyczyną może być dostawca, router albo sieć serwera, na którym działa Portier."})
	}
	return nil
}

// linkBack zamyka przerwę, także tę sprzed restartu serwera.
func (s *Store) linkBack(ms int64) error {
	var start, last int64
	if s.db.QueryRow(`SELECT start,last FROM linkout WHERE stop=0 ORDER BY start DESC LIMIT 1`).Scan(&start, &last) != nil {
		return nil
	}
	stop := ms
	if ms-last > 5*60000 { // Portier w tym czasie nie działał, więc liczymy tylko to, co widział
		stop = last
	}
	if _, err := s.db.Exec(`UPDATE linkout SET stop=? WHERE stop=0`, stop); err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE alerts SET ack=1,ack_ts=? WHERE ack=0 AND key LIKE ? ESCAPE '\'`, ms, likePrefix(ownAlert+"link|")); err != nil {
		return err
	}
	if stop-start >= linkAlarm.Milliseconds() {
		s.raise(&Alert{Ts: ms, Key: fmt.Sprintf("%slinkok|%d", ownAlert, start), Sev: 2, Title: "Internet wrócił",
			Text: fmt.Sprintf("Przerwa trwała %s, od %s do %s.", spanMin(stop-start), time.UnixMilli(start).Format("02.01 15:04"), time.UnixMilli(stop).Format("15:04"))})
	}
	return nil
}

func spanMin(ms int64) string {
	m := int((ms + 30000) / 60000)
	if m < 60 {
		return plural(max(m, 1), "minuta", "minuty", "minut")
	}
	return fmt.Sprintf("%d godz. %d min", m/60, m%60)
}

func (s *Store) linkFlush() error {
	l := &s.link
	if l.minute == 0 || l.sent == 0 {
		return nil
	}
	avg := int64(-1)
	if l.n > 0 {
		avg = l.sum / l.n
	}
	_, err := s.db.Exec(`INSERT OR REPLACE INTO linkmin VALUES(?,?,?,?,?)`, l.minute, avg, l.worst, l.sent, l.lost)
	return err
}

func (s *Store) linkWatch(ctx context.Context) {
	for {
		if g := cfg(); g.Link {
			hosts := strings.Split(g.LinkHosts, ", ")
			best, ok := s.linkRound(ctx, hosts)
			if ctx.Err() != nil {
				return
			}
			if err := s.linkNote(time.Now(), best, ok, len(hosts)); err != nil {
				log.Println("łącze:", err)
			}
		} else {
			s.link.mu.Lock()
			s.link.known = false
			s.link.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(linkEvery):
		}
	}
}

func (s *Store) trimLink(before int64) error {
	_, err := s.db.Exec(`DELETE FROM linkmin WHERE ts<?1; DELETE FROM linkout WHERE start<?1 AND stop>0`, before)
	return err
}

type linkGap struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"` // 0 = trwa
}

func (s *Server) linkView(r *http.Request) (any, error) {
	const most = 240
	from, now := since(r), time.Now().UnixMilli()
	step := max(int64(60000), (now-from)/most/60000*60000)
	from -= from % step
	type point struct {
		ms, n, worst, sent, lost int64
	}
	n := int((now-from)/step) + 1
	pts := make([]point, n)
	var t point
	rows, err := s.st.db.Query(`SELECT ts,ms,worst,sent,lost FROM linkmin WHERE ts>=?`, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	add := func(ts, ms, worst, sent, lost int64) {
		i := int((ts - from) / step)
		if i < 0 || i >= n {
			return
		}
		for _, p := range []*point{&pts[i], &t} {
			if ms >= 0 {
				p.ms, p.n = p.ms+ms, p.n+1
			}
			p.worst, p.sent, p.lost = max(p.worst, worst), p.sent+sent, p.lost+lost
		}
	}
	minutes := int64(0)
	for rows.Next() {
		var ts, ms, worst, sent, lost int64
		if err := rows.Scan(&ts, &ms, &worst, &sent, &lost); err != nil {
			return nil, err
		}
		minutes++
		add(ts, ms, worst, sent, lost)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	l := &s.st.link
	l.mu.Lock()
	if l.minute > 0 && l.sent > 0 { // bieżąca, jeszcze niezapisana minuta
		ms := int64(-1)
		if l.n > 0 {
			ms = l.sum / l.n
		}
		add(l.minute, ms, l.worst, l.sent, l.lost)
		minutes++
	}
	out := map[string]any{"on": cfg().Link || s.demo, "known": l.known, "up": l.up, "since": l.since, "ms": l.ms, "hosts": cfg().LinkHosts}
	l.mu.Unlock()
	gaps, down := []linkGap{}, int64(0)
	gr, err := s.st.db.Query(`SELECT start,stop FROM linkout WHERE stop=0 OR stop>=? ORDER BY start DESC LIMIT 200`, from)
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	for gr.Next() {
		var g linkGap
		if err := gr.Scan(&g.Start, &g.End); err != nil {
			return nil, err
		}
		gaps = append(gaps, g)
		end := g.End
		if end == 0 {
			end = now
		}
		down += end - max(g.Start, from)
	}
	if err := gr.Err(); err != nil {
		return nil, err
	}
	data := make([][3]int64, n) // średnia, najgorsza, procent straconych; -1 = brak pomiaru
	for i, p := range pts {
		data[i] = [3]int64{-1, -1, -1}
		if p.n > 0 {
			data[i][0], data[i][1] = p.ms/p.n, p.worst
		}
		if p.sent > 0 {
			data[i][2] = p.lost * 100 / p.sent
		}
	}
	out["from"], out["step"], out["data"], out["gaps"], out["down"] = from, step, data, gaps, down
	out["avg"], out["worst"], out["loss"], out["measured"] = int64(-1), t.worst, float64(0), minutes*60000
	if t.n > 0 {
		out["avg"] = t.ms / t.n
	}
	if t.sent > 0 {
		out["loss"] = float64(t.lost*1000/t.sent) / 10
	}
	return out, gr.Err()
}

func (s *Store) demoLink(now time.Time) {
	tx, err := s.db.Begin()
	if err != nil {
		log.Println(err)
		return
	}
	defer tx.Rollback()
	gap := now.Add(-5 * time.Hour).Truncate(time.Minute)
	for i := range 3 * 24 * 60 {
		t := now.Add(-time.Duration(i+1) * time.Minute).Truncate(time.Minute)
		ms, lost := int64(11+i%7), int64(0)
		if h := t.Hour(); h >= 19 && h < 23 {
			ms += int64(9 + i%13)
		}
		if !t.Before(gap) && t.Before(gap.Add(12*time.Minute)) {
			ms, lost = -1, 18
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO linkmin VALUES(?,?,?,18,?)`, t.UnixMilli(), ms, max(ms, 0)+int64(i%5)*6, lost); err != nil {
			log.Println(err)
			return
		}
	}
	for _, g := range [][2]time.Time{{gap, gap.Add(12 * time.Minute)}, {now.Add(-50 * time.Hour), now.Add(-50*time.Hour + 95*time.Second)}} {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO linkout VALUES(?,?,?)`, g[0].UnixMilli(), g[1].UnixMilli(), g[1].UnixMilli()); err != nil {
			log.Println(err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		log.Println(err)
	}
	s.link.mu.Lock()
	s.link.known, s.link.up, s.link.since, s.link.ms = true, true, gap.Add(12*time.Minute).UnixMilli(), 12
	s.link.mu.Unlock()
}
