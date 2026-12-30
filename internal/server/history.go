package server

import (
	"encoding/json"
	"log"
	"regexp"
	"strings"
)

// loadHad: które źródła mają zdarzenia w bazie. Liczniki źródeł zaczynają od
// zera po każdym restarcie, więc same nie wystarczą, żeby radzić pominięcie.
func (s *Store) loadHad() error {
	s.hadEvents = map[string]bool{}
	rows, err := s.db.Query(`SELECT DISTINCT agent,source FROM events`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a, n string
		if err := rows.Scan(&a, &n); err != nil {
			return err
		}
		s.hadEvents[a+"|"+n] = true
	}
	_ = json.Unmarshal([]byte(s.getKV(proxyKey)), &s.proxies)
	if s.proxies == nil {
		s.proxies = map[string]*proxySeen{}
	}
	return rows.Err()
}

const usersFixed = "users_fixed"

// fixUsers poprawia konta zapisane przez starszą wersję jako „user=ola”.
func (s *Store) fixUsers() error {
	if s.getKV(usersFixed) != "" {
		return nil
	}
	rows, err := s.db.Query(`SELECT id,user,text FROM events WHERE kind='login' AND tag='auto' AND user LIKE '%=%'`)
	if err != nil {
		return err
	}
	type row struct {
		id         int64
		user, text string
	}
	var l []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.user, &r.text); err != nil {
			rows.Close()
			return err
		}
		l = append(l, r)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range l {
		m := reUserEq.FindStringSubmatch(r.user)
		if m == nil {
			continue
		}
		if _, err := tx.Exec(`UPDATE events SET user=?,text=? WHERE id=?`, m[1], strings.ReplaceAll(r.text, r.user, m[1]), r.id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO kv VALUES(?,'1') ON CONFLICT(k) DO UPDATE SET v='1'`, usersFixed); err != nil {
		return err
	}
	return tx.Commit()
}

/* ---------- Żądania zza proxy na innej maszynie ---------- */

const proxyKey = "proxies"

// Te programy służą głównie jako proxy. Zwykły nginx bywa samą stroną, więc
// bez dowodu w logu nie zakładamy, że coś przekazuje dalej.
var reProxyOnly = regexp.MustCompile(`(?i)proxy-manager|nginx-proxy|traefik|caddy|haproxy|swag|envoy`)

// proxySeen: dokąd przekazuje żądania proxy na danej maszynie.
type proxySeen struct {
	To  map[string]bool `json:"to"`  // adresy lub nazwy z logu
	Any bool            `json:"any"` // log nie mówi dokąd
}

// viaProxy: żądanie, które przyszło od proxy na innej naszej maszynie. To samo
// żądanie, z prawdziwym adresem gościa, jest już w logu tego proxy.
func (s *Store) viaProxy(agent string, b *Batch, e *Event) bool {
	if e == nil || e.Status == 0 || e.Path == "" || e.Kind != "web" && e.Kind != "login" {
		return false
	}
	if e.Via != "" || reProxyOnly.MatchString(b.Image+" "+b.Name) {
		s.noteProxy(agent, e.Via)
	}
	if s.parser.web[agent+"|"+b.Name] { // ktoś kazał liczyć te żądania
		return false
	}
	for a, ips := range s.agentIPs {
		p := s.proxies[a]
		if a == agent || p == nil || !ips[e.IP] {
			continue
		}
		if p.Any {
			return true
		}
		for to := range p.To { // nazwa bywa pełna, np. serwer-2.dom.example.com
			if short, _, _ := strings.Cut(to, "."); strings.EqualFold(short, agent) || strings.EqualFold(to, agent) {
				return true
			}
		}
		for ip := range s.agentIPs[agent] {
			if p.To[ip] {
				return true
			}
		}
	}
	return false
}

func (s *Store) noteProxy(agent, via string) {
	p := s.proxies[agent]
	if p == nil {
		p = &proxySeen{To: map[string]bool{}}
	}
	if via == "" {
		if p.Any || len(p.To) > 0 {
			return
		}
		p.Any = true
	} else {
		via = strings.ToLower(strings.Trim(via, "[]"))
		if via == "-" || p.To[via] || len(p.To) >= 200 {
			return
		}
		p.To[via], p.Any = true, false // log mówi dokąd, więc nie trzeba zgadywać
	}
	s.proxies[agent] = p
	b, err := json.Marshal(s.proxies)
	if err == nil {
		err = s.setKV(proxyKey, string(b))
	}
	if err != nil {
		log.Println("proxy:", err)
	}
}
