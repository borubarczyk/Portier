package server

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAlertsByUrgency(t *testing.T) {
	st := testStore(t)
	now := time.Now().UnixMilli()
	for i, x := range []struct {
		key string
		sev int
	}{{ownAlert + "device|aa", 2}, {ownAlert + "cert|www.example.com:443|abc|21", 2}, {ownAlert + "exposed|win|vnc|5900", 2}, {ownAlert + "silent|srv|1", 2}, {ownAlert + "cert|nas.example.com:5001|abc|1", 3}} {
		st.raise(&Alert{Ts: now + int64(i), Key: x.key, Sev: x.sev, Title: x.key})
	}
	l, err := st.Alerts()
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, a := range l {
		if a.Todo == "" {
			t.Errorf("%s: brak rady", a.Key)
		}
		got += fmt.Sprintf("%d %s, ", a.Urg, a.Where)
	}
	if got != "3 nas.example.com:5001, 3 win, 2 srv, 1 www.example.com, 1 , " {
		t.Fatal(got)
	}
	for _, k := range alertKinds { // nowy rodzaj alarmu musi mieć radę i pilność
		a := &Alert{Key: k.prefix + "x|y", Sev: 2}
		if st.dress(a); a.Todo == "" {
			t.Errorf("%s: dopisz w alertTodo", k.prefix)
		}
	}
}

func TestAddressCountsFollowPeriod(t *testing.T) {
	st := testStore(t)
	add := func(ago time.Duration, n int) {
		for i := range n {
			line := fmt.Sprintf("%s srv sshd[1]: Failed password for root from 203.0.113.9 port %d ssh2", time.Now().Add(-ago).Format(time.RFC3339), 40000+i)
			if err := st.Ingest(&Payload{Agent: "srv", Batches: []Batch{{Source: "journal", Name: "ssh", Lines: []Line{{S: line, T: time.Now().Add(-ago).UnixMilli()}}}}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(50*time.Hour, 3)
	add(time.Minute, 2)
	f, err := st.newFilter(httptest.NewRequest("GET", "/api/ips?h=24", nil))
	if err != nil {
		t.Fatal(err)
	}
	l, err := f.listPeriod()
	if err != nil || len(l) != 1 || l[0].LoginFail != 2 {
		t.Fatalf("%v %+v", err, l)
	}
}
