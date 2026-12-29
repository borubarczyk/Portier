package server

import (
	"time"
)

// Który program prowadził rozmowę UDP. Router i licznik pakietów znają port po
// naszej stronie, a agent wie, który program go zajmuje. Zapisujemy to od razu,
// bo po godzinie programu może już nie być.

const progSchema = `CREATE TABLE IF NOT EXISTS flowprog(inip TEXT, peer TEXT, proc TEXT, container TEXT, port INTEGER, first INTEGER, last INTEGER, down INTEGER, up INTEGER, PRIMARY KEY(inip,peer,proc,container)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS progpath(agent TEXT, prog TEXT, path TEXT, PRIMARY KEY(agent,prog)) WITHOUT ROWID;`

const (
	sockFor  = 10 * time.Minute // router potrafi zgłosić rozmowę kilka minut po niej
	progSmal = 1000000          // bajtów; mniejszych rozmów nikt nie będzie wyjaśniał
	progMost = 20000
	progDays = 14
)

type sockSeen struct {
	Sock
	at int64
}

type progKey struct{ in, peer, proc, container string }

type progUse struct {
	port              int
	first, last       int64
	down, up          int64
	wroteDown, wroteU int64
}

// setSocks zapamiętuje, które porty UDP zajmują programy maszyny o tych adresach.
func (n *NetLive) setSocks(ips []string, l []Sock, now time.Time) {
	if len(l) == 0 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	ms := now.UnixMilli()
	for _, ip := range ips {
		if ip = cleanIP(ip); ip == "" {
			continue
		}
		m := n.socks[ip]
		if m == nil {
			m = map[int]sockSeen{}
			n.socks[ip] = m
		}
		for p, x := range m {
			if ms-x.at > sockFor.Milliseconds() {
				delete(m, p)
			}
		}
		for _, k := range l[:min(len(l), 400)] {
			if k.Port > 0 && k.Port < 65536 && k.Proc != "" {
				k.Proc, k.Container = clip(k.Proc, 60), clip(k.Container, 100)
				m[k.Port] = sockSeen{k, ms}
			}
		}
	}
}

// creditProg dopisuje przepływ programowi. Wywołuje ją Add, pod blokadą.
func (n *NetLive) creditProg(f *NetFlow, now time.Time) {
	k := sockSeen{Sock: Sock{Proc: clip(f.Proc, 60)}}
	if k.Proc == "" {
		if f.Proto != "UDP" || f.Local < 1 {
			return
		}
		var ok bool
		if k, ok = n.socks[f.In][f.Local]; !ok {
			return
		}
	}
	id := progKey{f.In, f.Out, k.Proc, k.Container}
	u := n.progs[id]
	if u == nil {
		if len(n.progs) >= progMost {
			return
		}
		u = &progUse{first: now.UnixMilli()}
		n.progs[id] = u
	}
	u.port, u.last, u.down, u.up = f.Local, now.UnixMilli(), u.down+f.Down, u.up+f.Up
}

func (n *NetLive) saveProgs(st *Store, now time.Time) error {
	type row struct {
		progKey
		progUse
	}
	var l []row
	n.mu.Lock()
	for k, u := range n.progs {
		if u.down+u.up >= progSmal && (u.down != u.wroteDown || u.up != u.wroteU) {
			l = append(l, row{k, *u})
			u.wroteDown, u.wroteU = u.down, u.up
		}
		if now.UnixMilli()-u.last > 3600000 {
			delete(n.progs, k)
		}
	}
	n.mu.Unlock()
	if len(l) == 0 {
		return nil
	}
	tx, err := st.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range l {
		if _, err := tx.Exec(`INSERT INTO flowprog VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET port=excluded.port,last=excluded.last,down=down+excluded.down,up=up+excluded.up`,
			r.in, r.peer, r.proc, r.container, r.port, r.first, r.last, r.down-r.wroteDown, r.up-r.wroteU); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM flowprog WHERE last<?`, now.Add(-progDays*24*time.Hour).UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) savePaths(agent string, m map[string]string) error {
	if len(m) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	i := 0
	for k, v := range m {
		if i++; i > 500 {
			break
		}
		if _, err := tx.Exec(`INSERT INTO progpath VALUES(?,?,?) ON CONFLICT DO UPDATE SET path=excluded.path WHERE path!=excluded.path`, agent, clip(k, 170), clip(v, 300)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) progPath(agent, container, proc string) (path string) {
	k := proc
	if container != "" {
		k = container + "|" + proc
	}
	_ = s.db.QueryRow(`SELECT path FROM progpath WHERE agent=? AND prog=?`, agent, k).Scan(&path)
	return
}
