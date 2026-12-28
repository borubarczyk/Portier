package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"
)

func TestWeeklySchedule(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		t.Fatal(err)
	}
	c := weeklyConfig{On: true, Day: 1, Hour: 8}
	at := func(s string) time.Time {
		x, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	for _, x := range []struct {
		now, done, end string
		c              weeklyConfig
		due            bool
	}{
		{"2026-12-28 07:59", "2026-12-21", "2026-12-21", c, false},
		{"2026-12-28 08:00", "2026-12-21", "2026-12-28", c, true},
		{"2026-12-28 08:01", "2026-12-28", "2026-12-28", c, false}, // restart
		{"2026-12-31 23:00", "2026-12-21", "2026-12-28", c, true},  // nadrobienie, ten sam okres
		{"2026-12-31 23:00", "2026-11-02", "2026-12-28", c, true},
		{"2026-12-31 23:00", "2030-01-01", "2026-12-28", c, true}, // zegar cofnięty
		{"2026-12-31 23:00", "", "2026-12-28", c, true},
		{"2026-12-31 23:00", "2026-12-28", "2026-12-30", weeklyConfig{Day: 3, Hour: 8}, false}, // zmiana dnia
		{"2027-01-06 08:00", "2026-12-28", "2027-01-06", weeklyConfig{Day: 3, Hour: 8}, true},
		{"2026-03-29 03:00", "2026-03-22", "2026-03-29", weeklyConfig{Day: 0, Hour: 2}, true}, // godziny 2:00 tego dnia nie ma
		{"2026-10-25 02:30", "2026-10-18", "2026-10-25", weeklyConfig{Day: 0, Hour: 2}, true}, // ta godzina jest dwa razy
		{"2026-10-26 08:00", "2026-10-19", "2026-10-26", c, true},
	} {
		end, due := weeklyDue(at(x.now), x.c, x.done)
		if end.Format("2006-01-02 15:04") != x.end+" 00:00" || due != x.due {
			t.Errorf("%+v: %v %v", x, end, due)
		}
	}
	if n := weeklyNext(at("2026-12-28 08:00"), c); !n.Equal(at("2027-01-04 08:00")) {
		t.Error(n)
	}
	for _, x := range [][3]string{{"2026-12-21", "2026-12-28", "od 21 do 27 grudnia 2026"}, {"2026-11-30", "2026-12-07", "od 30 listopada do 6 grudnia 2026"}, {"2026-12-28", "2027-01-04", "od 28 grudnia 2026 do 3 stycznia 2027"}, {"2026-10-19", "2026-10-26", "od 19 do 25 października 2026"}} {
		if s := spanPL(at(x[0]+" 00:00"), at(x[1]+" 00:00")); s != x[2] {
			t.Error(s)
		}
	}
}

func TestWeeklyText(t *testing.T) {
	for _, x := range [][2]string{{thou(1234567), "1\u00a0234\u00a0567"}, {thou(999), "999"}, {pl(1200, "a", "b", "c"), "1\u00a0200 c"}, {sizeText(0), "0\u00a0B"}, {sizeText(1430e6), "1,4\u00a0GB"}, {sizeText(999.7e6), "1\u00a0GB"}, {sizeText(250e6), "250\u00a0MB"},
		{change(10, 10), "bez zmian"}, {change(150, 100), "o 50% więcej"}, {change(50, 100), "o 50% mniej"}, {change(5, 0), "wcześniej 0"}, {change(100000, 100), "wcześniej 100"},
		{clean("a\n😀\u202eb\x00 Zażółć кот"), "a\u00a0??b? Zażółć ???"}} {
		if x[0] != x[1] {
			t.Errorf("%q, ma być %q", x[0], x[1])
		}
	}
}

// weekEvents dopisuje zdarzenia wprost do bazy.
func weekEvents(t *testing.T, s *Store, n int, f func(i int) Event) {
	t.Helper()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range n {
		e := f(i)
		if _, err := tx.Exec(`INSERT INTO events(ts,agent,source,kind,service,ip,user,outcome,target,method,path,status,ua,text,tag,sev,raw) VALUES(?,?,'x',?,?,?,?,?,?,'','',?,'','',?,?,'')`, e.Ts, e.Agent, e.Kind, e.Service, e.IP, e.User, e.Outcome, e.Target, e.Status, e.Tag, e.Sev); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// wynik do obejrzenia: PORTIER_PDF=katalog go test -run TestWeekly
func keepPDF(t *testing.T, name string, b []byte) {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("%PDF-")) || !bytes.Contains(b[len(b)-10:], []byte("%%EOF")) {
		t.Fatal(name, "to nie jest PDF")
	}
	if n := bytes.Count(b, []byte("/Type /Page\n")); n < 2 || n > 4 {
		t.Errorf("%s: %d stron", name, n)
	}
	if d := os.Getenv("PORTIER_PDF"); d != "" {
		if err := os.WriteFile(filepath.Join(d, name+".pdf"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWeeklyEmpty(t *testing.T) {
	s, _ := panel(t)
	to := time.Date(2026, 12, 28, 0, 0, 0, 0, time.Local)
	b, w, err := s.weekFile(to.AddDate(0, 0, -7), to, to.Add(8*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if w.Mood != "brak" || len(w.Todo) > 0 || w.HasPrev {
		t.Fatalf("%+v", w)
	}
	keepPDF(t, "pusty", b)
	if err := s.weeklyOnce(time.Now()); err != nil || len(s.weeklyFiles()) != 0 {
		t.Fatal("świeża instalacja nie powinna robić pustego raportu", err)
	}
}

func TestWeeklyNumbers(t *testing.T) {
	s, _ := panel(t)
	to := time.Date(2026, 12, 28, 0, 0, 0, 0, time.Local)
	from := to.AddDate(0, 0, -7)
	put := func(ts time.Time, k, out, ip string) {
		weekEvents(t, s.st, 1, func(int) Event {
			return Event{Ts: ts.UnixMilli(), Agent: "srv", Kind: k, Service: "ssh", IP: ip, Outcome: out}
		})
	}
	put(from, "login", "fail", "203.0.113.9")
	put(to.Add(-time.Millisecond), "login", "ok", "192.168.1.4")
	put(to, "login", "ok", "192.168.1.4") // już następny tydzień
	put(from.Add(-time.Millisecond), "login", "ok", "192.168.1.4")
	w, err := s.week(from, to, to)
	if err != nil || w.Cur.Events != 2 || w.Cur.OK != 1 || w.Cur.Fail != 1 || w.Cur.BadIPs != 1 || w.HasPrev {
		t.Fatalf("%v %+v", err, w)
	}
	if len(w.Gaps) != 1 || !strings.Contains(w.Gaps[0], "przerwa") {
		t.Fatal(w.Gaps)
	}
	for d := range 9 { // komplet dni poprzedniego tygodnia
		put(from.AddDate(0, 0, -d-1).Add(time.Hour), "login", "fail", "203.0.113.9")
	}
	if w, err = s.week(from, to, to); err != nil || !w.HasPrev || w.Prev.Fail != 7 || w.Prev.OK != 1 {
		t.Fatalf("%v %+v", err, w)
	}
	if err := s.book.Put(Address{IP: "203.0.113.9", Name: "Biuro", Trusted: true}); err != nil {
		t.Fatal(err)
	}
	if w, err = s.week(from, to, to); err != nil || w.Cur.BadIPs != 0 || w.Cur.Fail != 1 {
		t.Fatalf("zaufany liczony jako podejrzany: %v %+v", err, w)
	}
}

func TestWeeklyHuge(t *testing.T) {
	s, _ := panel(t)
	to := time.Date(2026, 12, 28, 0, 0, 0, 0, time.Local)
	from := to.AddDate(0, 0, -7)
	a := from.UnixMilli()
	long := strings.Repeat("bardzo-długa-nazwa.", 12) + "example.com"
	v6 := func(i int) string {
		return fmt.Sprintf("2001:db8:85a3:8d3:1319:8a2e:%x:%x", 0x1000+i/60000, 0x1000+i%60000)
	}
	const n = 60000
	weekEvents(t, s.st, n, func(i int) Event {
		e := Event{Ts: a - 8*dayMs + int64(i)*15*dayMs/n, Agent: fmt.Sprintf("%s-%d", long, i%40), Kind: "login", Service: "ssh", IP: v6(i % 5000), User: long, Outcome: "fail", Sev: 1}
		if i%3 == 0 {
			e.Kind, e.Outcome, e.Target, e.Status, e.Tag, e.Sev = "web", "", long, 502, "env", 2
		}
		return e
	})
	s.st.mu.Lock()
	for i := range 5000 {
		x := s.st.info(v6(i), a+1000)
		x.Geo = Geo{CC: "VC", Org: long}
		x.W = map[string]float64{wFail: 200, "env": 9, "scanner": 3, "no_user": 80}
		x.WAt, x.LastBad, x.LoginFail = a+1000, a+1000, 200
	}
	for i := range 40 {
		name := fmt.Sprintf("%s-%d", long, i)
		s.st.agents[name] = &AgentStat{Name: name, OS: "linux", Last: a}
	}
	s.st.mu.Unlock()
	var al []*Alert
	for i := range 1500 {
		ts := a + int64(i)*60000
		ip := v6(i)
		al = append(al, &Alert{Ts: ts, Key: fmt.Sprintf("newlogin|%s|%d", ip, i), IP: ip, Sev: 2 + i%2, Title: "Logowanie: " + long, Text: strings.Repeat(long+" 😀 кот ", 4)})
		if i < 60 {
			al = append(al, &Alert{Ts: ts, Key: fmt.Sprintf("%sexposed|%s|x|db|%d", ownAlert, long, i), IP: ip, Sev: 2, Title: "Baza danych: usługa dostępna z internetu", Text: long})
		}
	}
	s.st.raise(al...)
	for i := range 30 {
		if _, err := s.st.db.Exec(`INSERT INTO netflow VALUES(?,?,?,'192.0.2.1',443,0,'',?,?)`, a+3600000, "srv", v6(i), int64(i)*9e12, 5); err != nil {
			t.Fatal(err)
		}
	}
	weekEvents(t, s.st, 5000, func(i int) Event {
		return Event{Ts: a + int64(i)*60000, Agent: "srv", Kind: "login", Service: "ssh", IP: v6(i), User: long, Outcome: "ok"}
	})
	made := to.Add(8 * time.Hour)
	// tuż po starcie serwera raport nie nazywa maszyn milczącymi, więc układ jest inny
	for _, started := range []time.Time{made.Add(-time.Minute), made.Add(-24 * time.Hour)} {
		s.st.started = started
		b, w, err := s.weekFile(from, to, made)
		if err != nil {
			t.Fatal(err)
		}
		if fresh := made.Sub(started) < time.Hour; strings.Contains(fmt.Sprint(w.Todo), "milczące") == fresh {
			t.Fatal(started, w.Todo)
		}
		if n := bytes.Count(b, []byte("/Type /Page\n")); n > 5 {
			t.Fatal(n, "stron")
		}
	}
	b, w, err := s.weekFile(from, to, made)
	if err != nil {
		t.Fatal(err)
	}
	if !w.HasPrev || w.Mood != "alarm" || w.AttackN < 4900 || len(w.Threats) != rowsThreats || len(w.Exposed) != 60 || len(w.Logins) != rowsLogins {
		t.Fatalf("%v %s %d %d %d %d", w.HasPrev, w.Mood, w.AttackN, len(w.Threats), len(w.Exposed), len(w.Logins))
	}
	keepPDF(t, "ogromny", b)
}

func TestWeeklyFilesAndNtfy(t *testing.T) {
	s, h := panel(t)
	now := time.Now()
	end, _ := weeklyDue(now, s.st.weekly(), "")
	weekEvents(t, s.st, 50, func(i int) Event {
		return Event{Ts: end.Add(-time.Duration(i+1) * time.Hour).UnixMilli(), Agent: "srv", Kind: "login", Service: "ssh", IP: "203.0.113.9", Outcome: "fail"}
	})
	type msg struct {
		q    url.Values
		body []byte
	}
	var got []msg
	refuse := false
	n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if refuse && r.URL.Query().Get("filename") != "" {
			w.WriteHeader(400)
			return
		}
		got = append(got, msg{r.URL.Query(), b})
		io.WriteString(w, `{"id":"x"}`)
	}))
	defer n.Close()
	var err error
	if s.ntfy, err = NewNtfy(s.st); err != nil {
		t.Fatal(err)
	}
	if err := s.ntfy.Save(ntfyConfig{URL: n.URL + "/portier", Report: "off"}, false); err != nil {
		t.Fatal(err)
	}
	got = nil
	for range 3 { // kolejne minuty i restart
		if err := s.weeklyOnce(now); err != nil {
			t.Fatal(err)
		}
	}
	l := s.weeklyFiles()
	if len(l) != 1 || !l[0].Auto || l[0].Period != spanPL(end.AddDate(0, 0, -7), end) {
		t.Fatalf("%+v", l)
	}
	if len(got) != 1 || got[0].q.Has("filename") || !strings.Contains(string(got[0].body), "jest gotowy") || strings.Contains(string(got[0].body), "203.0.113.9") {
		t.Fatalf("%+v", got)
	}
	if i, err := os.Stat(filepath.Join(s.weeklyDir(), l[0].Name)); err != nil || i.Mode().Perm() != 0o600 {
		t.Fatal(i.Mode(), err)
	}
	// przerwany zapis znacznika nie robi drugiego raportu ani powiadomienia
	if err := s.st.setKV(weeklyDone, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.weeklyOnce(now); err != nil || len(got) != 1 || s.st.getKV(weeklyDone) != end.Format(isoDay) {
		t.Fatal(err, len(got))
	}
	// tydzień później z załącznikiem
	if err := s.st.saveWeekly(weeklyConfig{On: true, Day: 1, Hour: 8, Attach: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.weeklyOnce(now.AddDate(0, 0, 7)); err != nil || len(got) != 2 || !bytes.HasPrefix(got[1].body, []byte("%PDF")) || !reWeekly.MatchString(got[1].q.Get("filename")) {
		t.Fatal(err, len(got))
	}
	refuse = true
	if err := s.weeklyOnce(now.AddDate(0, 0, 14)); err != nil || len(got) != 3 || got[2].q.Has("filename") {
		t.Fatal(err, len(got))
	}
	for i := range weeklyKeep + 3 {
		if _, err := s.weeklyNow(now.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if l = s.weeklyFiles(); len(l) != weeklyKeep+3 {
		t.Fatal(len(l))
	}

	// dostęp przez HTTP
	name := l[0].Name
	if c, _ := newBrowser(t, h.URL).do("GET", "/api/reports/"+name, ""); c != 401 {
		t.Fatal("bez logowania:", c)
	}
	secret := filepath.Join(filepath.Dir(s.book.path), "a.yaml")
	if err := os.WriteFile(secret, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{roleAdmin, "podglad"} {
		b := weekLoginAs(t, s, h.URL, role)
		rs, err := b.c.Get(h.URL + "/api/reports/" + name)
		if err != nil {
			t.Fatal(err)
		}
		rs.Body.Close()
		if rs.StatusCode != 200 || rs.Header.Get("Content-Type") != "application/pdf" || rs.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(rs.Header.Get("Content-Disposition"), name) {
			t.Fatal(role, rs.StatusCode, rs.Header)
		}
		for _, bad := range []string{"..%2fa.yaml", "a.yaml", "portier-raport-2026-12-28.pdf%00", "..%2fraporty%2f" + name, "portier-raport-1999-01-01.pdf"} {
			if c, x := b.do("GET", "/api/reports/"+bad, ""); c == 200 {
				t.Fatal(bad, x)
			}
		}
		var v struct{ Files []weeklyFile }
		if c, x := b.do("GET", "/api/reports", ""); c != 200 || json.Unmarshal([]byte(x), &v) != nil || len(v.Files) != weeklyKeep+3 {
			t.Fatal(c, x)
		}
		want := map[bool]int{true: 200, false: 403}[role == roleAdmin]
		if c, x := b.do("POST", "/api/config/reports", `{"on":true,"day":5,"hour":17}`); c != want {
			t.Fatal(role, c, x)
		}
		if c, x := b.do("POST", "/api/reports", ""); c != want {
			t.Fatal(role, c, x)
		}
		if c, _ := b.do("POST", "/api/config/reports", `{"on":true,"day":9,"hour":17}`); c == 200 {
			t.Fatal("przyjęto zły dzień")
		}
	}
	if c := s.st.weekly(); c.Day != 5 || c.Hour != 17 || c.Attach {
		t.Fatalf("%+v", c)
	}
}

func weekLoginAs(t *testing.T, s *Server, u, role string) *browser {
	t.Helper()
	id := randHex(16)
	if _, err := s.st.db.Exec(`INSERT INTO sessions VALUES(?,?,?,?,?,?)`, sessionKey(id), role, role, true, false, time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.st.db.Exec(`INSERT INTO session_info VALUES(?,0,?,'','',0)`, sessionKey(id), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, u)
	x, _ := url.Parse(u)
	b.c.Jar.SetCookies(x, []*http.Cookie{{Name: "portier", Value: id, Path: "/"}})
	return b
}
