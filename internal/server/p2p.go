package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"time"
)

// Torrent w ciągu doby rozmawia z tysiącami przypadkowych adresów. Każdy osobno
// zajmował większość bazy, więc zapisujemy sumy na godzinę, a pojedynczo tylko
// połączenia duże i te z adresami z list zagrożeń.

const p2pSchema = `CREATE TABLE IF NOT EXISTS p2phour(hour INTEGER, agent TEXT, proc TEXT, container TEXT, dir TEXT, peers INTEGER, n INTEGER, down INTEGER, up INTEGER, PRIMARY KEY(hour,agent,proc,container,dir)) WITHOUT ROWID;`

const (
	p2pBig     = 20_000_000 // tyle bajtów: chcemy wiedzieć, dokąd poszły
	p2pFolded  = "p2p_folded"
	p2pMostIPs = 50000
)

type p2pKey struct {
	hour                        int64
	agent, proc, container, dir string
}

type p2pHour struct {
	seen             map[string]bool
	peers, n         int // przyrost od ostatniego zapisu
	down, up         int64
	metered, unsaved bool
}

func (s *Store) p2pAt(x *ConnRow, ms int64) *p2pHour {
	k := p2pKey{ms - ms%3600000, x.Agent, x.Proc, x.Container, x.Dir}
	v := s.p2p[k]
	if v == nil {
		v = &p2pHour{seen: map[string]bool{}}
		s.p2p[k] = v
	}
	return v
}

// p2pSeen liczy rozmówcę raz w każdej godzinie, w której trwało połączenie.
func (s *Store) p2pSeen(x *ConnRow, ms int64, fresh bool) {
	v := s.p2pAt(x, ms)
	if !v.seen[x.IP] && len(v.seen) < p2pMostIPs {
		v.seen[x.IP] = true
		v.peers++
		v.unsaved = true
	}
	if fresh {
		v.n++
		v.unsaved = true
	}
}

func (s *Store) p2pBytes(x *ConnRow, ms, down, up int64) {
	v := s.p2pAt(x, ms)
	v.down, v.up, v.unsaved = v.down+down, v.up+up, true
}

// apart: czy to połączenie ma mieć w bazie własny wiersz.
func (s *Store) apart(x *ConnRow) bool {
	return x.Class != "p2p" || x.ID > 0 || max(x.Down, 0)+max(x.Up, 0) >= p2pBig || len(s.lists.hits(x.IP)) > 0
}

func (s *Store) saveP2P(tx *sql.Tx) error {
	for k, v := range s.p2p {
		if !v.unsaved {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO p2phour VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET peers=peers+excluded.peers,n=n+excluded.n,down=down+excluded.down,up=up+excluded.up`, k.hour, k.agent, k.proc, k.container, k.dir, v.peers, v.n, v.down, v.up); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) savedP2P(now time.Time) {
	for k, v := range s.p2p {
		v.peers, v.n, v.down, v.up, v.unsaved = 0, 0, 0, 0, false
		if k.hour < now.Add(-time.Hour).UnixMilli()-3600000 {
			delete(s.p2p, k)
		}
	}
}

// foldP2P zwija torrenty zapisane przez starszą wersję. Robi to raz i po
// kawałku, żeby nie zatrzymać przyjmowania danych.
func (s *Store) foldP2P(ctx context.Context) error {
	if s.getKV(p2pFolded) != "" {
		return nil
	}
	top := s.p2pTop // nowsze wiersze zapisała już ta wersja, więc są policzone
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO p2phour SELECT first/3600000*3600000,agent,proc,container,dir,COUNT(DISTINCT ip),SUM(n),SUM(MAX(down,0)),SUM(MAX(up,0)) FROM conns WHERE class='p2p' AND ended>0 AND id<=? GROUP BY 1,2,3,4,5
 ON CONFLICT DO UPDATE SET peers=peers+excluded.peers,n=n+excluded.n,down=down+excluded.down,up=up+excluded.up`, top); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO kv VALUES(?,'1') ON CONFLICT(k) DO UPDATE SET v=excluded.v`, p2pFolded); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	const step = 10000
	n := int64(0)
	for at := int64(0); at <= top; at += step {
		rows, err := s.db.QueryContext(ctx, `SELECT id,ip FROM conns WHERE id>? AND id<=? AND id<=? AND class='p2p' AND ended>0 AND MAX(down,0)+MAX(up,0)<?`, at, at+step, top, p2pBig)
		if err != nil {
			return err
		}
		var drop []int64
		for rows.Next() {
			var id int64
			var ip string
			if err := rows.Scan(&id, &ip); err != nil {
				rows.Close()
				return err
			}
			if len(s.lists.hits(ip)) == 0 {
				drop = append(drop, id)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(drop) == 0 {
			continue
		}
		ids, err := json.Marshal(drop)
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM conns WHERE id IN (SELECT value FROM json_each(?))`, string(ids)); err != nil {
			return err
		}
		n += int64(len(drop))
		time.Sleep(20 * time.Millisecond)
	}
	if n > 0 {
		log.Printf("Zwinięto połączenia torrentów: %d", n)
	}
	return nil
}

// p2pGroups sumuje torrenty z okresu. live i ostatni czas dokłada wywołujący.
func (s *Store) p2pGroups(from int64) (map[string]*p2pGroup, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT hour,agent,proc,container,SUM(peers),SUM(n),SUM(down),SUM(up) FROM p2phour WHERE hour>=? GROUP BY 1,2,3,4`, from-from%3600000)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*p2pGroup{}
	type hourKey struct {
		hour int64
		who  string
	}
	ips := map[hourKey]int{}
	add := func(hour int64, c Conn, agent string, peers, n int, down, up int64) {
		k := agent + "|" + c.Who()
		g := out[k]
		if g == nil {
			g = &p2pGroup{Agent: agent, Who: c.Who(), Down: -1, Up: -1, seen: map[string]bool{}}
			out[k] = g
		}
		h := hourKey{hour, k}
		ips[h] += peers
		g.Ended, g.IPs, g.Last = g.Ended+n, max(g.IPs, ips[h]), max(g.Last, min(hour+3600000, time.Now().UnixMilli()))
		if down+up > 0 {
			g.Down, g.Up = max(g.Down, 0)+down, max(g.Up, 0)+up
		}
	}
	for rows.Next() {
		var hour, down, up int64
		var agent string
		var c Conn
		var peers, n int
		if err := rows.Scan(&hour, &agent, &c.Proc, &c.Container, &peers, &n, &down, &up); err != nil {
			return nil, err
		}
		add(hour, c, agent, peers, n, down, up)
	}
	for k, v := range s.p2p { // jeszcze niezapisane
		if v.unsaved && k.hour >= from-from%3600000 {
			add(k.hour, Conn{Proc: k.proc, Container: k.container}, k.agent, v.peers, v.n, v.down, v.up)
		}
	}
	for a, m := range s.conns {
		for _, x := range m {
			if g := out[a+"|"+x.Who()]; g != nil && x.Class == "p2p" && x.Ended == 0 && x.Open > 0 {
				g.Live++
			}
		}
	}
	for _, g := range out {
		g.Ended = max(0, g.Ended-g.Live)
	}
	return out, rows.Err()
}
