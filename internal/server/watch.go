package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"time"
)

// Alarmy z tym przedrostkiem dotyczą Twoich własnych maszyn i urządzeń,
// więc zaufanie do adresu ich nie ucisza.
const ownAlert = "own|"

func silentAfter() time.Duration { return time.Duration(cfg().Silent) * time.Minute }

// raise zapisuje alarmy, które nie wynikają z pojedynczego zdarzenia.
func (s *Store) raise(al ...*Alert) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if al = s.saveAlerts(al); len(al) > 0 {
		s.onLive(nil, al)
	}
}

func (s *Store) saveAgents() error {
	s.mu.Lock()
	b, err := json.Marshal(s.agents)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.setKV("agents", string(b))
}

func (s *Store) forgetAgent(name string) error {
	s.mu.Lock()
	delete(s.agents, name)
	s.dropConns(name)
	for k, x := range s.sources {
		if x.Agent == name {
			delete(s.sources, k)
		}
	}
	s.mu.Unlock()
	if _, err := s.db.Exec(`UPDATE alerts SET ack=1 WHERE key LIKE ? ESCAPE '\'`, likePrefix(ownAlert+"silent|"+name+"|")); err != nil {
		return err
	}
	if err := s.dropPorts(name); err != nil {
		return err
	}
	return s.saveAgents()
}

// silent pilnuje, czy agenci się odzywają. Cisza to awaria albo ktoś ich wyłączył.
func (s *Store) silent(now time.Time) {
	if now.Sub(s.started) < silentAfter() {
		return // po restarcie serwera agenci mają czas wrócić
	}
	var quiet []*Alert
	var back []string
	s.mu.Lock()
	for _, a := range s.agents {
		if a.OS != "linux" && a.OS != "windows" {
			continue
		}
		if last := time.UnixMilli(a.Last); now.Sub(last) > silentAfter() {
			quiet = append(quiet, &Alert{Ts: now.UnixMilli(), Key: fmt.Sprintf("%ssilent|%s|%d", ownAlert, a.Name, a.Last), Sev: 2, Title: "Maszyna " + a.Name + " zamilkła",
				Text: "Ostatnio odezwała się " + last.Format("02.01 o 15:04") + ". Sprawdź, czy działa i czy nikt nie zatrzymał agenta. Jeśli już jej nie używasz, usuń ją w Ustawieniach."})
		} else {
			back = append(back, a.Name)
		}
	}
	s.mu.Unlock()
	s.raise(quiet...)
	for _, n := range back {
		if _, err := s.db.Exec(`UPDATE alerts SET ack=1 WHERE ack=0 AND key LIKE ? ESCAPE '\'`, likePrefix(ownAlert+"silent|"+n+"|")); err != nil {
			log.Println("alarmy:", err)
		}
	}
}

// Próg wysyłania: co najmniej tyle i wielokrotnie więcej niż zwykle.
const (
	upTimes   = 10
	upHistory = 48 // godzin obserwacji, zanim zaczniemy oceniać
)

// unusualUpload szuka urządzeń, które nagle wysyłają dużo więcej niż zwykle.
func (s *Store) unusualUpload(now time.Time) error {
	hour := now.Truncate(time.Hour).UnixMilli()
	rows, err := s.db.Query(`SELECT agent,inip,hour,SUM(up) FROM netflow WHERE hour>=? AND hour<=? GROUP BY agent,inip,hour`, now.Add(-14*24*time.Hour).UnixMilli(), hour)
	if err != nil {
		return err
	}
	defer rows.Close()
	type key struct{ agent, ip string }
	type hist struct {
		cur   int64
		first int64
		past  []int64
	}
	m := map[key]*hist{}
	for rows.Next() {
		var k key
		var h, up int64
		if err := rows.Scan(&k.agent, &k.ip, &h, &up); err != nil {
			return err
		}
		x := m[k]
		if x == nil {
			x = &hist{first: h}
			m[k] = x
		}
		x.first = min(x.first, h)
		if h == hour {
			x.cur = up
		} else {
			x.past = append(x.past, up)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var al []*Alert
	for k, x := range m {
		span := int((hour - x.first) / 3600000)
		if x.cur < int64(cfg().UploadMB)<<20 || span < upHistory {
			continue
		}
		// godziny bez wpisu to godziny bez ruchu
		for len(x.past) < span {
			x.past = append(x.past, 0)
		}
		sort.Slice(x.past, func(a, b int) bool { return x.past[a] < x.past[b] })
		usual, top := x.past[len(x.past)/2], x.past[len(x.past)-1]
		if x.cur < usual*upTimes || x.cur < top*2 {
			continue
		}
		name, _, _ := s.book.Find(k.ip)
		if name != "" {
			name += " (" + k.ip + ")"
		} else {
			name = k.ip
		}
		al = append(al, &Alert{Ts: now.UnixMilli(), Key: ownAlert + "upload|" + k.ip + "|" + now.Format("2006-01-02"), IP: k.ip, Sev: 2, Title: "Nietypowo dużo wysłanych danych",
			Text: fmt.Sprintf("%s: %s w tej godzinie, dotąd najwięcej %s. To może być kopia zapasowa, ale też wyciek. Zobacz w widoku Ruch sieciowy, dokąd to idzie.", name, sizePL(x.cur), sizePL(top))})
	}
	s.raise(al...)
	return nil
}

func sizePL(b int64) string {
	f, u := float64(b), 0
	units := []string{"B", "kB", "MB", "GB", "TB"}
	for f >= 1000 && u < 4 && (u != 2 || f >= 10000) { // do 10 GB w MB, bo „1 GB” zaokrąglało 1,4 GB
		f, u = f/1000, u+1
	}
	return fmt.Sprintf("%.0f %s", f, units[u])
}

// oddHour: czy konto loguje się o porze, o której nigdy wcześniej tego nie robiło.
// Wymaga co najmniej 20 logowań z dwóch tygodni, inaczej nie ma z czym porównać.
func (s *Store) oddHour(e *Event, now time.Time) bool {
	if e.User == "" || now.UnixMilli()-e.Ts > 3600000 {
		return false
	}
	rows, err := s.db.Query(`SELECT ts FROM events WHERE kind='login' AND outcome='ok' AND user=? AND service=? AND id!=? AND ts<?`, e.User, e.Service, e.ID, e.Ts)
	if err != nil {
		log.Println("pora logowania:", err)
		return false
	}
	defer rows.Close()
	n, first := 0, e.Ts
	at := time.UnixMilli(e.Ts).Hour()
	for rows.Next() {
		var ts int64
		if rows.Scan(&ts) != nil {
			return false
		}
		n++
		first = min(first, ts)
		d := (time.UnixMilli(ts).Hour() - at + 24) % 24
		if d <= 2 || d >= 22 {
			return false
		}
	}
	return rows.Err() == nil && n >= 20 && e.Ts-first >= 14*24*3600000
}

func (s *Store) watch(ctx context.Context) {
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		now := time.Now()
		s.silent(now)
		s.scans(now)
		s.goneOrLog(ctx, now)
		s.findGuests(now)
		if err := s.foldP2P(ctx); err != nil {
			log.Println("torrenty:", err)
		}
		if err := s.cleanSelf(ctx); err != nil {
			log.Println("własne żądania:", err)
		}
		if err := s.saveAgents(); err != nil {
			log.Println("agenci:", err)
		}
		if i%5 == 0 {
			if err := s.unusualUpload(now); err != nil {
				log.Println("nietypowy ruch:", err)
			}
			if err := s.newCountries(now); err != nil {
				log.Println("nowe kraje:", err)
			}
			if err := s.outflow(now); err != nil {
				log.Println("ruch wychodzący:", err)
			}
		}
	}
}
