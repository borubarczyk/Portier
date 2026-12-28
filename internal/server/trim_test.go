package server

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFlowsFolded(t *testing.T) {
	st := testStore(t)
	now := time.Now()
	fresh, old := now.Truncate(time.Hour), now.Add(-72*time.Hour).Truncate(time.Hour)
	tx, err := st.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	sum := map[int64]int64{}
	put := func(h time.Time, i int, down, up int64) {
		if _, err := tx.Exec(`INSERT INTO netflow VALUES(?,'r',?,?,443,0,'',?,?)`, h.UnixMilli(), fmt.Sprintf("192.168.1.%d", 2+i%5), fmt.Sprintf("45.%d.%d.%d", i>>16, i>>8&255, i&255), down, up); err != nil {
			t.Fatal(err)
		}
		sum[h.UnixMilli()] += down + up
	}
	for i := range flowsFresh*2 + 500 {
		put(fresh, i, int64(1000000+i), 1000)
	}
	put(fresh, 900001, 0, 900000) // mała, ale za mała także na alarm: do sumy
	for i := range flowsOld*2 + 500 {
		put(old, i, int64(1000000+i), 1000)
	}
	put(old, 900002, 10, 10)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveGeneral(General{Days: 30, Fade: 3, UploadMB: 200, OutMB: 12, Silent: 5}); err != nil { // 0,5 MB na godzinę
		t.Fatal(err)
	}
	defer general.Store(nil)
	for range 2 { // drugi raz nic nie zmienia
		if err := st.net.trim(st, now); err != nil {
			t.Fatal(err)
		}
	}
	for h, want := range map[int64]int{fresh.UnixMilli(): flowsFresh + 1, old.UnixMilli(): flowsOld} {
		var n, rest int
		var all int64
		if err := st.db.QueryRow(`SELECT SUM(peer!='*'),SUM(peer='*'),SUM(down+up) FROM netflow WHERE hour=?`, h).Scan(&n, &rest, &all); err != nil {
			t.Fatal(err)
		}
		if n != want || rest != 5 || all != sum[h] {
			t.Fatalf("par %d, ma być %d; sum %d; bajtów %d, ma być %d", n, want, rest, all, sum[h])
		}
	}
	srv := &Server{st: st, book: st.book}
	get := func(q string) map[string]any {
		t.Helper()
		v, err := srv.paths(httptest.NewRequest("GET", "/api/paths?agent=r&h=1&"+q, nil))
		if err != nil {
			t.Fatal(err)
		}
		return v.(map[string]any)
	}
	for _, by := range []string{"ip", "country", "site"} {
		d, in := get("by="+by), 0.0
		for _, x := range d["dests"].([]*pathNode) {
			in += x.V
		}
		if int64(d["total"].(float64)) != sum[fresh.UnixMilli()] || int64(in) != sum[fresh.UnixMilli()] {
			t.Fatalf("%s: %v %v, ma być %d", by, d["total"], in, sum[fresh.UnixMilli()])
		}
	}
	if l, err := st.outPairs(0, now.UnixMilli()+1, 1); err != nil || len(l) == 0 {
		t.Fatal(err)
	} else {
		for _, p := range l {
			if p.peer == restPeer {
				t.Fatal("suma drobnych rozmów to nie adres")
			}
		}
	}
}

func TestFlowBatchFolded(t *testing.T) {
	use := map[useKey]*useVal{}
	var all int64
	for i := range flowsWrite + 3000 {
		v := &useVal{down: int64(i), up: 1}
		use[useKey{hour: 1, agent: "r", in: fmt.Sprint(i % 7), peer: fmt.Sprint(i), port: 443}] = v
		all += v.down + v.up
	}
	small := useKey{hour: 1, agent: "r", in: "0", peer: "wysylka", port: 443}
	use[small] = &useVal{up: 5000} // mało danych, ale samo wysyłanie: zostaje osobno
	all += 5000
	out := foldBatch(use)
	got := int64(0)
	for _, v := range out {
		got += v.down + v.up
	}
	if len(out) != flowsWrite+7 || got != all || out[small] == nil {
		t.Fatal(len(out), got, all, out[small])
	}
}
