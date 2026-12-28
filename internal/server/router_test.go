package server

import (
	"testing"
	"time"
)

func TestRouterState(t *testing.T) {
	st := testStore(t)
	now := time.Now()
	want := func(w string, at time.Time) {
		t.Helper()
		if g := st.routerState(at)["state"]; g != w {
			t.Fatalf("%v, ma być %s", g, w)
		}
	}
	want("none", now)
	n := &NetFlowIn{exp: map[string]*exporter{}}
	rec := nfRec("192.168.1.20", "203.0.113.9", 50000, 443, 5000, 1000, "192.168.1.20")
	n.packet("192.168.1.1", ipfix(false, rec), now) // najpierw dane bez opisu pól
	n.flush(st, now)
	want("waiting", now)
	n.packet("192.168.1.1", ipfix(true, rec), now)
	n.flush(st, now)
	want("live", now)
	want("silent", now.Add(11*time.Minute))
}
