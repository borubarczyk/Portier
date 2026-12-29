package server

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Nietypowy kierunek: kamera, telewizor czy drukarka rozmawiają stale z tymi
// samymi krajami. Nowy kraj u takiego urządzenia warto sprawdzić.

const ccSchema = `CREATE TABLE IF NOT EXISTS devcountry(id TEXT, cc TEXT, first INTEGER, PRIMARY KEY(id,cc)) WITHOUT ROWID;`

const (
	ccLearn = 7 * 24 * time.Hour
	ccFew   = 5      // urządzenie, które zna więcej krajów, i tak chodzi wszędzie
	ccLeast = 100000 // bajtów; pojedyncze pakiety nic nie znaczą
)

func (s *Store) newCountries(now time.Time) error {
	macs := map[string]string{}
	names := map[string]*Device{}
	l, err := s.Devices()
	if err != nil {
		return err
	}
	for _, d := range l { // najświeższe pierwsze, więc adres należy do ostatniego właściciela
		if d.IP != "" && macs[d.IP] == "" {
			macs[d.IP] = d.MAC
			names[d.IP] = d
		}
	}
	id := func(ip string) string {
		if m := macs[ip]; m != "" {
			return m
		}
		return ip
	}
	known, first := map[string]map[string]bool{}, map[string]int64{}
	rows, err := s.db.Query(`SELECT id,cc,first FROM devcountry`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var i, cc string
		var t int64
		if err := rows.Scan(&i, &cc, &t); err != nil {
			rows.Close()
			return err
		}
		if known[i] == nil {
			known[i], first[i] = map[string]bool{}, t
		}
		known[i][cc], first[i] = true, min(first[i], t)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	from := now.Add(-time.Hour).Truncate(time.Hour).UnixMilli()
	start := len(known) == 0
	if start { // pierwszy raz: uczymy się z całej zebranej historii
		from = 0
	}
	type pair struct {
		in, peer string
		at, n    int64
	}
	var seen []pair
	rows, err = s.db.Query(`SELECT inip,peer,MIN(hour),SUM(down+up) FROM netflow WHERE hour>=? AND served=0 AND peer!='*' GROUP BY inip,peer HAVING SUM(down+up)>=?`, from, ccLeast)
	if err != nil {
		return err
	}
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.in, &p.peer, &p.at, &p.n); err != nil {
			rows.Close()
			return err
		}
		seen = append(seen, p)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	owners := map[string]string{}
	s.mu.Lock()
	for a, ips := range s.agentIPs {
		for ip := range ips {
			owners[ip] = a
		}
	}
	torrent := map[string]bool{}
	for a := range s.conns {
		torrent[a] = s.torrents(a)
	}
	s.mu.Unlock()
	var al []*Alert
	for _, p := range seen {
		if !isPrivate(p.in) || isDockerIP(p.in) || isPrivate(p.peer) {
			continue
		}
		g := s.geo.Lookup(p.peer)
		if g.CC == "" {
			continue
		}
		i := id(p.in)
		if known[i][g.CC] {
			continue
		}
		at := now.UnixMilli()
		if start {
			at = p.at
		}
		if _, err := s.db.Exec(`INSERT INTO devcountry VALUES(?,?,?) ON CONFLICT DO UPDATE SET first=MIN(first,excluded.first)`, i, g.CC, at); err != nil {
			return err
		}
		n, old := len(known[i]), first[i]
		var had []string
		for cc := range known[i] {
			had = append(had, orHost(countryPL(cc), cc))
		}
		sort.Strings(had)
		if known[i] == nil {
			known[i], first[i] = map[string]bool{}, at
		}
		known[i][g.CC] = true
		// Google czy Cloudflare przełączają kraje same z siebie, a torrent łączy się z całym światem
		if start || n == 0 || n > ccFew || at-old < ccLearn.Milliseconds() || cloudName(g.Org) != "" || torrent[owners[p.in]] {
			continue
		}
		name, _, _ := s.book.Find(p.in)
		if d := names[p.in]; d != nil && (name == "" || name == "Sieć lokalna") {
			name = d.title()
		}
		to := p.peer
		if g.Org != "" {
			to += " (" + g.Org + ")"
		}
		al = append(al, &Alert{Ts: now.UnixMilli(), Key: ownAlert + "newcc|" + p.in + "|" + g.CC + "|" + now.Format("2006-01-02"), IP: p.peer, Sev: 2, Title: "Urządzenie łączy się z nowym krajem",
			Text: fmt.Sprintf("%s pierwszy raz łączy się z krajem: %s. Adres %s, dane: %s. Dotychczasowe kraje: %s.", orHost(name, p.in), orHost(countryPL(g.CC), g.CC), to, sizePL(p.n), strings.Join(had, ", "))})
	}
	s.raise(al...)
	return nil
}
