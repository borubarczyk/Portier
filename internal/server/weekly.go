package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Raport tygodniowy: kiedy powstaje, gdzie leży i kto go może pobrać.
// Obejmuje siedem pełnych dni przed wybranym dniem tygodnia, więc spóźniony
// raport (np. po awarii) opisuje dokładnie ten sam okres.

type weeklyConfig struct {
	On     bool `json:"on"`
	Day    int  `json:"day"` // jak time.Weekday, 0 to niedziela
	Hour   int  `json:"hour"`
	Attach bool `json:"attach"` // wysyłaj PDF przez ntfy
}

const (
	weeklyKey  = "cfg|weekly"
	weeklyDone = "weekly|done" // koniec ostatniego gotowego okresu
	weeklySend = "weekly|send" // plik, o którym trzeba jeszcze powiadomić
	weeklyKeep = 12            // tyle z harmonogramu i osobno tyle zamówionych ręcznie
	isoDay     = "2006-01-02"
)

var reWeekly = regexp.MustCompile(`^portier-raport-(\d{4}-\d{2}-\d{2})(-\d{6})?\.pdf$`)

func (s *Store) weekly() weeklyConfig {
	c := weeklyConfig{On: true, Day: int(time.Monday), Hour: 8}
	if v := s.getKV(weeklyKey); v != "" {
		if err := json.Unmarshal([]byte(v), &c); err != nil {
			log.Println("raport tygodniowy, ustawienia:", err)
		}
	}
	return c
}

func (s *Store) saveWeekly(c weeklyConfig) error {
	if c.Day < 0 || c.Day > 6 || c.Hour < 0 || c.Hour > 23 {
		return errors.New("wybierz dzień tygodnia i godzinę od 0 do 23")
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return s.setKV(weeklyKey, string(b))
}

// weeklyAt: termin w danym dniu. Liczymy datami, nie godzinami, więc zmiana
// czasu niczego nie przesuwa.
func weeklyAt(day time.Time, hour int) time.Time {
	return time.Date(day.Year(), day.Month(), day.Day(), hour, 0, 0, 0, day.Location())
}

// weeklyDue zwraca koniec okresu ostatniego minionego terminu i czy ten raport
// jest jeszcze do zrobienia. done to koniec okresu poprzedniego raportu.
func weeklyDue(now time.Time, c weeklyConfig, done string) (end time.Time, due bool) {
	noon := weeklyAt(now, 12)
	for d := 0; d <= 7; d++ {
		day := noon.AddDate(0, 0, -d)
		if int(day.Weekday()) == c.Day && !weeklyAt(day, c.Hour).After(now) {
			end = weeklyAt(day, 0)
			break
		}
	}
	last, err := time.ParseInLocation(isoDay, done, now.Location())
	if err != nil || last.After(now) { // data z przyszłości to ślad po źle ustawionym zegarze
		return end, true
	}
	return end, !end.Before(last.AddDate(0, 0, 7)) // zmiana dnia w ustawieniach nie robi raportu drugi raz
}

func weeklyNext(now time.Time, c weeklyConfig) time.Time {
	for d := 0; ; d++ {
		day := weeklyAt(now, 12).AddDate(0, 0, d)
		if at := weeklyAt(day, c.Hour); int(day.Weekday()) == c.Day && at.After(now) {
			return at
		}
	}
}

func (s *Server) weeklyDir() string { return filepath.Join(filepath.Dir(s.book.path), "raporty") }

func (s *Server) saveReport(name string, data []byte) error {
	dir := s.weeklyDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".raport") // uprawnienia 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	kept := map[bool]int{}
	for _, x := range s.weeklyFiles() {
		if kept[x.Auto]++; kept[x.Auto] > weeklyKeep {
			if err := os.Remove(filepath.Join(dir, x.Name)); err != nil {
				log.Println("stary raport:", err)
			}
		}
	}
	return nil
}

type weeklyFile struct {
	Name   string `json:"name"`
	Period string `json:"period"`
	Bytes  int64  `json:"bytes"`
	Ts     int64  `json:"ts"`
	Auto   bool   `json:"auto"`
}

// weeklyFiles: tylko nasze pliki, od najnowszego.
func (s *Server) weeklyFiles() []weeklyFile {
	out := []weeklyFile{}
	l, _ := os.ReadDir(s.weeklyDir())
	for _, e := range l {
		m := reWeekly.FindStringSubmatch(e.Name())
		i, err := e.Info()
		if m == nil || err != nil || !i.Mode().IsRegular() {
			continue
		}
		x := weeklyFile{Name: e.Name(), Bytes: i.Size(), Ts: i.ModTime().UnixMilli(), Auto: m[2] == ""}
		if to, err := time.ParseInLocation(isoDay+"-150405", m[1]+orHost(m[2], "-000000"), time.Local); err == nil {
			x.Period = spanPL(to.AddDate(0, 0, -7), to)
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b weeklyFile) int { return strings.Compare(b.Name, a.Name) })
	return out
}

func (s *Server) weeklyView(now time.Time) (any, error) {
	c := s.st.weekly()
	out := map[string]any{"cfg": c, "files": s.weeklyFiles(), "keep": weeklyKeep, "next": 0, "ntfy": false}
	if c.On {
		out["next"] = weeklyNext(now, c).UnixMilli()
	}
	if s.ntfy != nil {
		_, from := s.ntfy.config()
		out["ntfy"] = from != ""
	}
	return out, nil
}

// weeklyNow: raport na życzenie, za ostatnie siedem dni do tej chwili.
func (s *Server) weeklyNow(now time.Time) (any, error) {
	if !s.weekMu.TryLock() {
		return nil, errors.New("inny raport właśnie powstaje, spróbuj za chwilę")
	}
	defer s.weekMu.Unlock()
	name := "portier-raport-" + now.Format(isoDay+"-150405") + ".pdf"
	b, _, err := s.weekFile(now.AddDate(0, 0, -7), now, now)
	if err == nil {
		err = s.saveReport(name, b)
	}
	if err != nil {
		log.Println("raport:", err)
		return nil, errors.New("raport się nie udał, szczegóły są w logach serwera")
	}
	return map[string]string{"name": name}, nil
}

func (s *Server) weeklyDownload(w http.ResponseWriter, r *http.Request) {
	if x := s.auth.session(r); x == nil || x.Setup {
		w.WriteHeader(401)
		return
	}
	name := r.PathValue("f")
	if !reWeekly.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(filepath.Join(s.weeklyDir(), name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil || !i.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, "", i.ModTime(), f)
}

// weeklyOnce robi zaległy raport i wysyła zaległe powiadomienie.
func (s *Server) weeklyOnce(now time.Time) error {
	c := s.st.weekly()
	if !c.On {
		return nil
	}
	if err := s.weeklyMake(now, c); err != nil {
		return err
	}
	return s.weeklyNotify(now, c)
}

func (s *Server) weeklyMake(now time.Time, c weeklyConfig) error {
	s.weekMu.Lock()
	defer s.weekMu.Unlock()
	done := s.st.getKV(weeklyDone)
	end, due := weeklyDue(now, c, done)
	if !due {
		return nil
	}
	from, day := end.AddDate(0, 0, -7), end.Format(isoDay)
	if done == "" { // świeża instalacja: nie ma o czym pisać
		var seen bool
		if err := s.st.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM events WHERE ts>=? AND ts<?)`, from.UnixMilli(), end.UnixMilli()).Scan(&seen); err != nil || !seen {
			return err
		}
	}
	name := "portier-raport-" + day + ".pdf"
	if _, err := os.Stat(filepath.Join(s.weeklyDir(), name)); err == nil {
		return s.st.setKV(weeklyDone, day) // program przerwano tuż po zapisie pliku
	}
	b, w, err := s.weekFile(from, end, now)
	if err == nil {
		err = s.saveReport(name, b)
	}
	if err != nil {
		s.st.raise(&Alert{Ts: now.UnixMilli(), Key: ownAlert + "weekly|" + day, Sev: 2, Title: "Raport tygodniowy się nie udał", Text: err.Error()})
		return err
	}
	if s.chans != nil {
		s.channelWeekly(name, fmt.Sprintf("Raport %s jest gotowy. %s", spanPL(from, end), w.Head))
	}
	if s.ntfy != nil {
		if _, on := s.ntfy.config(); on != "" {
			v, _ := json.Marshal(weeklyNote{name, fmt.Sprintf("Raport %s jest gotowy. %s", spanPL(from, end), w.Head), now.UnixMilli()})
			if err := s.st.setKV(weeklySend, string(v)); err != nil {
				return err
			}
		}
	}
	return s.st.setKV(weeklyDone, day)
}

type weeklyNote struct {
	Name, Text string
	Ts         int64
}

func (s *Server) weeklyNotify(now time.Time, c weeklyConfig) error {
	v := s.st.getKV(weeklySend)
	if v == "" || s.ntfy == nil {
		return nil
	}
	var n weeklyNote
	bad := json.Unmarshal([]byte(v), &n) != nil
	if _, on := s.ntfy.config(); !bad && on != "" && now.UnixMilli()-n.Ts < dayMs {
		const title, where = "Portier: raport tygodniowy", " Pobierzesz go w panelu: Ustawienia, Raporty."
		sent := false
		if b, err := os.ReadFile(filepath.Join(s.weeklyDir(), n.Name)); c.Attach && err == nil {
			if err = s.ntfy.PushFile(title, n.Text, n.Name, b); err != nil {
				log.Println("raport tygodniowy, załącznik:", err)
			}
			sent = err == nil
		}
		if !sent { // serwer ntfy może nie przyjmować załączników
			if err := s.ntfy.Push(title, n.Text+where, 3); err != nil {
				return err
			}
		}
	}
	return s.st.setKV(weeklySend, "")
}

func (s *Server) weeklyReports(ctx context.Context) {
	var next time.Time
	if !s.demo { // po restarcie maszyny muszą zdążyć się zgłosić, inaczej raport nazwie je milczącymi
		next = time.Now().Add(min(silentAfter(), 10*time.Minute))
	}
	for {
		if now := time.Now(); !now.Before(next) {
			if err := s.weeklyOnce(now); err != nil {
				log.Println("raport tygodniowy, ponowię za 15 minut:", err)
				next = now.Add(15 * time.Minute)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
