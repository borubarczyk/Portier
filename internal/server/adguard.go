package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AdGuard wie, kto pytał o jaką stronę. Bierzemy z niego nazwy stron dla
// adresów, nazwy urządzeń i podsumowanie zapytań; nic w nim nie zmieniamy.
type AdGuard struct {
	name, base, user, pass string
	last                   time.Time // najnowszy już przeczytany wpis
	http                   *http.Client
	pi                     *piSession // tylko Pi-hole
}

type agEntry struct {
	Time   string `json:"time"`
	Client string `json:"client"`
	Info   struct {
		Name string `json:"name"`
	} `json:"client_info"`
	Question struct {
		Name string `json:"name"`
	} `json:"question"`
	Answer []struct {
		Type  string `json:"type"`
		Value any    `json:"value"`
	} `json:"answer"`
	Reason string `json:"reason"`
}

const dnsSchema = `CREATE TABLE IF NOT EXISTS dns(hour INTEGER, client TEXT, domain TEXT, n INTEGER, blocked INTEGER, PRIMARY KEY(hour,client,domain)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS dns_c ON dns(client,hour);`

const dnsKeep = 7 * 24 * time.Hour // historia zapytań jest wrażliwa, więc krótko

// adguardEnv czyta serwery z pliku .env.
func adguardEnv() (out []agConfig, err error) {
	for _, raw := range strings.Split(env("ADGUARD_URL", ""), ",") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		base, ui, err := cleanAdGuardURL(raw)
		if err != nil {
			return nil, fmt.Errorf("ADGUARD_URL: %w", err)
		}
		c := agConfig{URL: base, User: env("ADGUARD_USER", ""), Password: env("ADGUARD_PASSWORD", ""), Env: true}
		if ui != nil { // osobne konto dla tego serwera: http://login:haslo@adres
			c.User = ui.Username()
			c.Password, _ = ui.Password()
		}
		out = append(out, c)
	}
	return out, nil
}

func (a *AdGuard) get(ctx context.Context, path string, out any) error {
	rq, err := http.NewRequestWithContext(ctx, "GET", a.base+"/control/"+path, nil)
	if err != nil {
		return err
	}
	rq.SetBasicAuth(a.user, a.pass)
	rs, err := a.http.Do(rq)
	if err != nil {
		return netReason("AdGuard", err)
	}
	defer rs.Body.Close()
	if rs.StatusCode == 401 || rs.StatusCode == 403 {
		return a.authReason(ctx, rs)
	}
	if rs.StatusCode == 404 {
		return errors.New("pod tym adresem nie ma AdGuard Home")
	}
	if rs.StatusCode != 200 {
		return fmt.Errorf("AdGuard odpowiedział %s", rs.Status)
	}
	if json.NewDecoder(io.LimitReader(rs.Body, 32<<20)).Decode(out) != nil {
		return errors.New("pod tym adresem odpowiada zwykła strona, a nie AdGuard Home.\nPewnie proxy pokazuje własne logowanie albo to inna usługa. Wpisz bezpośredni adres AdGuarda, np. http://192.168.1.5:3000")
	}
	return nil
}

// fetch zwraca wpisy nowsze niż ostatnio przeczytane, od najnowszego.
func (a *AdGuard) fetch(ctx context.Context) ([]agEntry, error) {
	if a.pi != nil {
		return a.piFetch(ctx)
	}
	var all []agEntry
	older, newest := "", a.last
	for page := 0; page < 40; page++ {
		var r struct {
			Data   []agEntry `json:"data"`
			Oldest string    `json:"oldest"`
		}
		q := "querylog?limit=500"
		if older != "" {
			q += "&older_than=" + url.QueryEscape(older)
		}
		if err := a.get(ctx, q, &r); err != nil {
			return nil, err
		}
		done := len(r.Data) == 0 || r.Oldest == "" || r.Oldest == older
		for _, e := range r.Data {
			t, err := time.Parse(time.RFC3339Nano, e.Time)
			if err != nil {
				continue
			}
			if !t.After(a.last) {
				done = true
				break
			}
			if t.After(newest) {
				newest = t
			}
			all = append(all, e)
		}
		if done {
			break
		}
		older = r.Oldest
	}
	a.last = newest
	return all, nil
}

func blockedReason(r string) bool {
	return strings.HasPrefix(r, "Filtered")
}

func (a *AdGuard) store(st *Store, list []agEntry) error {
	type key struct {
		hour           int64
		client, domain string
	}
	sum := map[key]*[2]int{}
	names := map[string]string{}
	for i := len(list) - 1; i >= 0; i-- { // od najstarszego, żeby wygrała najnowsza nazwa
		e := &list[i]
		d, ip := cleanDomain(e.Question.Name), cleanIP(e.Client)
		if d == "" {
			continue
		}
		blocked := blockedReason(e.Reason)
		if !blocked {
			for _, x := range e.Answer {
				if v, ok := x.Value.(string); ok && (x.Type == "A" || x.Type == "AAAA") && usableIP(v) != "" {
					names[v] = d
				}
			}
		}
		if ip == "" || strings.HasSuffix(d, ".arpa") {
			continue
		}
		if e.Info.Name != "" {
			st.book.SuggestAuto(ip, e.Info.Name)
		}
		t, _ := time.Parse(time.RFC3339Nano, e.Time)
		k := key{t.Truncate(time.Hour).UnixMilli(), ip, d}
		if sum[k] == nil {
			sum[k] = &[2]int{}
		}
		sum[k][0]++
		if blocked {
			sum[k][1]++
		}
	}
	st.net.SetNames(names)
	tx, err := st.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, v := range sum {
		if _, err := tx.Exec(`INSERT INTO dns VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n, blocked=blocked+excluded.blocked`, k.hour, k.client, k.domain, v[0], v[1]); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM dns WHERE hour<?`, time.Now().Add(-dnsKeep).UnixMilli()); err != nil {
		return err
	}
	// pozycja zapisana razem z danymi, więc restart niczego nie policzy dwa razy
	if _, err := tx.Exec(`INSERT INTO kv VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, "adguard|"+a.base, a.last.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *AdGuard) clients(ctx context.Context, book *Book) error {
	if a.pi != nil { // Pi-hole podaje nazwy przy samych zapytaniach
		return nil
	}
	var r struct {
		Clients []struct {
			Name string   `json:"name"`
			IDs  []string `json:"ids"`
		} `json:"clients"`
		Auto []struct {
			IP   string `json:"ip"`
			Name string `json:"name"`
		} `json:"auto_clients"`
	}
	if err := a.get(ctx, "clients", &r); err != nil {
		return err
	}
	for _, c := range r.Auto {
		book.SuggestAuto(c.IP, c.Name)
	}
	for _, c := range r.Clients { // nazwy nadane ręcznie w AdGuardzie
		for _, id := range c.IDs {
			book.SuggestAuto(id, c.Name)
		}
	}
	return nil
}

func (a *AdGuard) run(ctx context.Context, st *Store) {
	defer a.piLogout()
	kind, product := "adguard", "AdGuard Home"
	if a.pi != nil {
		kind, product = kindPihole, "Pi-hole"
	}
	a.last = time.Now().Add(-24 * time.Hour)
	if t, err := time.Parse(time.RFC3339Nano, st.getKV("adguard|"+a.base)); err == nil {
		a.last = t
	}
	said := "-"
	var lastClients time.Time
	stat := SourceStat{Agent: a.name, Name: "Zapytania DNS"}
	for {
		from := a.last
		list, err := a.fetch(ctx)
		if err == nil {
			if err = a.store(st, list); err != nil {
				a.last = from
			}
		}
		if err == nil && time.Since(lastClients) > 5*time.Minute {
			if err = a.clients(ctx, st.book); err == nil {
				lastClients = time.Now()
			}
		}
		if ctx.Err() != nil {
			return
		}
		pause := adGuardPause(err)
		msg := "działa"
		stat.Lines, stat.Known, stat.Events = stat.Lines+len(list), stat.Known+len(list), stat.Events+len(list)
		if err != nil {
			msg, _, _ = strings.Cut(err.Error(), "\n")
			stat.Sample = titleCase(msg)
		} else {
			stat.Sample = ""
			stat.Format, stat.Last = product, time.Now().UnixMilli()
			st.mu.Lock()
			st.agents[a.name] = &AgentStat{Name: a.name, OS: kind, Last: stat.Last}
			st.mu.Unlock()
		}
		c := stat
		st.mu.Lock()
		st.sources[a.name] = &c
		st.mu.Unlock()
		if msg != said {
			log.Println(a.name+":", msg)
			said = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

type dnsRow struct {
	Domain  string `json:"domain"`
	N       int    `json:"n"`
	Blocked int    `json:"blocked"`
	Clients int    `json:"clients"`
}

// dnsTop: o co pytano najczęściej; pusty client oznacza całą sieć.
func (s *Store) dnsTop(client string, from int64, limit int) ([]dnsRow, error) {
	rows, err := s.db.Query(`SELECT domain,SUM(n),SUM(blocked),COUNT(DISTINCT client) FROM dns WHERE hour>=? AND (?='' OR client=?) GROUP BY domain ORDER BY 2 DESC,1 LIMIT ?`, from-3600000, client, client, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []dnsRow{}
	for rows.Next() {
		var d dnsRow
		if err := rows.Scan(&d.Domain, &d.N, &d.Blocked, &d.Clients); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
