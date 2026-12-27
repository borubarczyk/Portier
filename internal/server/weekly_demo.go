package server

import (
	"fmt"
	"log"
	"math/rand/v2"
	"time"
)

// demoWeeks dopisuje ponad dwa tygodnie historii, żeby było z czego zrobić
// raport tygodniowy razem z porównaniem.
func demoWeeks(st *Store, now time.Time) {
	warn := func(err error) {
		if err != nil {
			log.Println("demo:", err)
		}
	}
	end, _ := weeklyDue(now, st.weekly(), "")
	by := map[string][]Batch{}
	for day := 23; day >= 1; day-- {
		for _, d := range demoIPs {
			if d.role == "new" || rand.IntN(5) == 0 {
				continue
			}
			for v := 0; v < 1+rand.IntN(3); v++ {
				t := now.AddDate(0, 0, -day).Add(-time.Duration(rand.IntN(1400)) * time.Minute)
				for i := 1; i < 10+rand.IntN(30); i++ { // i%23 to udane logowania, tu niepotrzebne
					t = t.Add(time.Duration(5+rand.IntN(200)) * time.Second)
					if i < 23 {
						b, agent := demoLines(d, t, i)
						by[agent] = append(by[agent], b)
					}
				}
			}
		}
	}
	ssh := func(t time.Time, msg string) {
		by["serwer-dom"] = append(by["serwer-dom"], Batch{Source: "auth", Name: "Logowania systemowe", Lines: []Line{{S: t.Format(time.RFC3339) + " serwer sshd[77]: " + msg}}})
	}
	login := end.Add(-61 * time.Hour)
	ssh(login, "Accepted password for kopia from 203.0.113.77 port 50122 ssh2")
	for i := range 40 {
		ssh(end.Add(-time.Duration(30+i)*time.Hour), "Failed password for root from 2001:db8:85a3:8d3:1319:8a2e:370:7348 port 41022 ssh2")
	}
	for agent, b := range by {
		os := "linux"
		if agent == "serwer-win" {
			os = "windows"
		}
		warn(st.Ingest(&Payload{Agent: agent, OS: os, Batches: b}))
	}
	_, err := st.db.Exec(`UPDATE alerts SET ack=1,ack_by='admin',ack_ts=? WHERE ts<?`, login.Add(5*time.Hour).UnixMilli(), end.UnixMilli())
	warn(err)

	st.mu.Lock()
	c := &ConnRow{Conn: Conn{Dir: "in", Proc: "postgres", Container: "baza", IP: "198.51.100.33", Port: 5432}, Agent: "serwer-www", Class: "db", N: 1, Peak: 1, Down: 900, Up: 1400}
	c.First = end.Add(-40 * time.Hour).UnixMilli()
	c.Last, c.Ended = c.First+4000, c.First+4000
	st.connQ = append(st.connQ, c)
	st.saveConnsOrLog(false)
	a := st.exposed(c, c.First)
	st.mu.Unlock()
	st.raise(a, &Alert{Ts: end.Add(-90 * time.Hour).UnixMilli(), Key: fmt.Sprintf("%ssilent|serwer-win|%d", ownAlert, end.Add(-91*time.Hour).UnixMilli()), Sev: 2, Title: "Maszyna serwer-win zamilkła", Text: "Ostatnio odezwała się " + stampPL(end.Add(-91*time.Hour)) + "."})
	_, err = st.db.Exec(`UPDATE alerts SET ack=1 WHERE key LIKE 'own|silent|%'`)
	warn(err)

	tx, err := st.db.Begin()
	if err != nil {
		warn(err)
		return
	}
	defer tx.Rollback()
	for h := 24; h < 21*24; h++ {
		hour := now.Truncate(time.Hour).Add(-time.Duration(h) * time.Hour).UnixMilli()
		for i, ip := range []string{"192.168.1.20", "192.168.1.31", "192.168.1.57"} {
			v := int64(rand.IntN(900e6)) / int64(i+1)
			_, err := tx.Exec(`INSERT OR IGNORE INTO netflow VALUES(?,'serwer-dom',?,'192.0.2.15',443,0,'video.example.com',?,?)`, hour, ip, v, v/int64(9-3*i))
			warn(err)
		}
	}
	warn(tx.Commit())
}
