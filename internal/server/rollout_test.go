package server

import (
	"strings"
	"testing"
	"time"
)

func TestRollout(t *testing.T) {
	st := testStore(t)
	v, old := strings.Repeat("b", 40), strings.Repeat("a", 40)
	r := NewRollout(st)
	t0 := time.Now()
	r.version, r.started = v, t0
	p := func(name string) *Payload { return &Payload{Agent: name, Version: old, Update: "self"} }
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	want := func(what string, x *Payload, m int, ok bool) {
		t.Helper()
		if got := r.offer(x, at(m)); (got == v) != ok || (got != "" && got != v) {
			t.Fatalf("%s: %q", what, got)
		}
	}
	want("tuż po starcie serwera", p("a"), 1, false)
	want("kontener aktualizuje Docker", &Payload{Agent: "k", Version: old, Update: "image"}, 6, false)
	want("stary agent nie umie", &Payload{Agent: "s", Version: old}, 6, false)
	want("pierwsza maszyna", p("a"), 6, true)
	want("druga czeka", p("b"), 7, false)
	want("pierwsza gotowa", &Payload{Agent: "a", Version: v, Update: "self"}, 8, false)
	want("chwila przerwy", p("b"), 9, false)
	want("druga", p("b"), 11, true)
	x := p("b")
	x.UpdateFor, x.UpdateNote = v, "nie mogę sprawdzić wersji na GitHubie"
	want("bez internetu: pomijamy tę maszynę", x, 12, false)
	want("i idziemy dalej", p("c"), 13, true)
	x = p("c")
	x.UpdateFor, x.UpdateNote, x.UpdateBack = v, "nie uruchomiła się poprawnie", true
	want("powrót do starej wersji zatrzymuje resztę", x, 14, false)
	want("pozostałe stoją", p("d"), 60, false)
	if a, err := st.Alerts(); err != nil || len(a) != 1 || !strings.Contains(a[0].Title, "Aktualizacja agenta") {
		t.Fatalf("%v %+v", err, a)
	}
	r2 := NewRollout(st) // restart serwera pamięta o zatrzymaniu
	if r2.version = v; r2.stop.Version != v {
		t.Fatalf("%+v", r2.stop)
	}
	if err := r.resume(); err != nil {
		t.Fatal(err)
	}
	want("po wznowieniu", p("d"), 61, true)
	want("d zamilkła, więc stop", p("e"), 90, false)
	if r.stop.Agent != "d" {
		t.Fatalf("%+v", r.stop)
	}
	r.version = "dev"
	r.stop = rolloutStop{}
	if r.offer(p("e"), at(500)) != "" {
		t.Fatal("własnej wersji nie rozsyłamy")
	}
}
