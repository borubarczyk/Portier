package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Portier za proxy widzi w jego logach własny ruch. Agenci wysyłają dane co
// kilka sekund, więc bez tego filtra byłaby to większość zdarzeń.

const (
	selfKey     = "self_hosts"
	selfCleaned = "self_cleaned"
	unifiLogKey = "unifi_log"
	ownWANKey   = "own_wan"
	mostSelf    = 10
)

var noisePaths = []string{"/api/ingest", "/api/status", "/healthz"}

func (s *Store) loadSelf() {
	s.self = map[string]bool{}
	var l []string
	_ = json.Unmarshal([]byte(s.getKV(selfKey)), &l)
	for _, h := range l {
		s.self[h] = true
	}
	n, _ := strconv.ParseInt(s.getKV(unifiLogKey), 10, 64)
	s.unifiLog.Store(n)
	own := map[string]int64{}
	_ = json.Unmarshal([]byte(s.getKV(ownWANKey)), &own)
	s.book.setOwn(own)
}

// ownNoise: udane żądanie techniczne do tego Portiera. Odrzucone zostają, bo
// mogą znaczyć, że ktoś zgaduje token.
func (s *Store) ownNoise(e *Event) bool {
	if e == nil || e.Kind != "web" || e.Status < 200 || e.Status > 299 || e.Tag != "" || !s.self[e.Target] {
		return false
	}
	p, _, _ := strings.Cut(e.Path, "?")
	return slices.Contains(noisePaths, p)
}

// ownLogin: wynik logowania do własnego panelu znamy, bo sami go daliśmy.
func (s *Store) ownLogin(e *Event) {
	if e == nil || e.Kind != "login" || e.Outcome != "" || e.Status != 200 || e.Path != "/api/login" || !s.self[e.Target] {
		return
	}
	e.Service, e.Text = "portier", "Poprawne hasło do panelu Portiera, wejście jeszcze niepotwierdzone"
	var who string
	if s.db.QueryRow(`SELECT who FROM audit WHERE kind=? AND ip=? AND ts BETWEEN ? AND ? ORDER BY ABS(ts-?) LIMIT 1`, auditIn, e.IP, e.Ts-15000, e.Ts+15000, e.Ts).Scan(&who) == nil {
		e.Outcome, e.User, e.Text = "ok", who, "Zalogowanie do panelu Portiera na konto "+who
	}
}

// noteSelf zapamiętuje nazwę, pod którą odezwał się agent z ważnym tokenem.
func (s *Store) noteSelf(hosts ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, h := range hosts {
		h = strings.ToLower(hostOf("http://" + h))
		if _, err := netip.ParseAddr(h); h == "" || err == nil || len(h) > 200 || s.self[h] || len(s.self) >= mostSelf {
			continue
		}
		s.self[h], changed = true, true
	}
	if !changed {
		return
	}
	l := []string{}
	for h := range s.self {
		l = append(l, h)
	}
	slices.Sort(l)
	b, _ := json.Marshal(l)
	if err := s.setKV(selfKey, string(b)); err != nil {
		log.Println("nazwy panelu:", err)
	}
}

func (s *Server) noteSelf(r *http.Request) {
	url := ""
	if s.auth != nil && s.auth.sec != nil {
		url = s.auth.sec.get().URL
	}
	s.st.noteSelf(r.Host, hostOf(url), hostOf(env("PORTIER_PUBLIC_URL", "")))
}

// cleanSelf usuwa z bazy takie wpisy zapisane przez starsze wersje. Robi to
// raz dla każdej nazwy i po kawałku, żeby nie zatrzymać przyjmowania danych.
func (s *Store) cleanSelf(ctx context.Context) error {
	s.mu.Lock()
	var hosts []string
	for h := range s.self {
		hosts = append(hosts, h)
	}
	s.mu.Unlock()
	slices.Sort(hosts)
	var done []string
	_ = json.Unmarshal([]byte(s.getKV(selfCleaned)), &done)
	for _, h := range hosts {
		if slices.Contains(done, h) {
			continue
		}
		var top, n int64
		if err := s.db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM events`).Scan(&top); err != nil {
			return err
		}
		const step = 20000
		for at := int64(0); at <= top; at += step {
			r, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE id>? AND id<=? AND kind='web' AND tag='' AND status BETWEEN 200 AND 299 AND target=? AND path IN(?,?,?)`, at, at+step, h, noisePaths[0], noisePaths[1], noisePaths[2])
			if err != nil {
				return err
			}
			k, _ := r.RowsAffected()
			n += k
			if k > 0 {
				time.Sleep(20 * time.Millisecond)
			}
		}
		if n > 0 {
			log.Printf("Usunięto własne żądania Portiera z historii: %d", n)
		}
		done = append(done, h)
		b, _ := json.Marshal(done)
		if err := s.setKV(selfCleaned, string(b)); err != nil {
			return err
		}
	}
	return nil
}

/* ---------- Logi z UniFi ---------- */

const unifiQuiet = 3 * 24 * time.Hour

func (s *Store) noteUnifiLog(now time.Time) {
	if old := s.unifiLog.Load(); now.UnixMilli()-old < 10*60000 {
		return
	}
	s.unifiLog.Store(now.UnixMilli())
	if err := s.setKV(unifiLogKey, strconv.FormatInt(now.UnixMilli(), 10)); err != nil {
		log.Println("logi UniFi:", err)
	}
}

// blind: UniFi jest podłączone, ale nie przysyła logów, więc nie wiemy, co
// zatrzymuje zapora. Pusty tekst znaczy, że wszystko widać.
func (s *Server) blind(now time.Time) string {
	if s.unifi == nil || s.unifi.Info()["ok"] != true {
		return ""
	}
	last := s.st.unifiLog.Load()
	switch {
	case last == 0:
		return "UniFi jest podłączone, ale nie przysyła logów. Portier nie wie, co zatrzymuje jego zapora."
	case now.UnixMilli()-last > unifiQuiet.Milliseconds():
		return "UniFi nie przysyła logów od " + time.UnixMilli(last).Format("02.01 15:04") + ". Portier nie wie, co zatrzymuje jego zapora."
	}
	return ""
}

/* ---------- Własny adres w internecie ---------- */

const ownWANKeep = 24 * time.Hour // potem adres może mieć już ktoś inny

func (b *Book) setOwn(m map[string]int64) {
	b.mu.Lock()
	b.own = m
	b.mu.Unlock()
}

// Own: publiczny adres Twojego łącza, podany przez router.
func (b *Book) Own(ip string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	t, ok := b.own[ip]
	return ok && time.Now().UnixMilli()-t < ownWANKeep.Milliseconds()
}

// setWAN zastępuje poprzednie adresy: po zmianie IP stary nie jest już Twój.
func (s *Store) setWAN(ips []string, now time.Time) error {
	m := map[string]int64{}
	for _, ip := range ips {
		if a := toAddr(ip); a.IsValid() && a.IsGlobalUnicast() && !privateAddr(a) && !(a.Is4() && reservedV4.Contains(a)) {
			m[a.String()] = now.UnixMilli()
		}
	}
	s.book.mu.RLock()
	same := len(m) == len(s.book.own)
	for ip := range m {
		if t, ok := s.book.own[ip]; !ok || now.UnixMilli()-t > 3600000 {
			same = false
		}
	}
	s.book.mu.RUnlock()
	if same {
		return nil
	}
	s.book.setOwn(m)
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return s.setKV(ownWANKey, string(b))
}
