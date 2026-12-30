package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"portier/internal/proto"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Zabezpieczenia przed odcięciem samego siebie. Portier stoi zwykle za proxy,
// więc prawdziwy adres gościa zna tylko z nagłówków, a te każdy może zmyślić.
// Dlatego nie wybieramy jednego „właściwego”: chronimy wszystkie adresy, które
// pojawiły się przy zalogowanej sesji. Zmyślony nagłówek najwyżej doda ochronę.

var (
	reForwarded = regexp.MustCompile(`(?i)for="?([^";,]+)`)
	globalV6    = netip.MustParsePrefix("2000::/3")
	reservedV4  = netip.MustParsePrefix("240.0.0.0/4")
)

// requestAddrs zwraca adres połączenia i adresy z nagłówków proxy.
func requestAddrs(r *http.Request) []netip.Addr {
	var raw []string
	for _, h := range []string{"X-Forwarded-For", "X-Real-Ip", "Cf-Connecting-Ip", "True-Client-Ip"} {
		l := strings.Split(strings.Join(r.Header.Values(h), ","), ",")
		raw = append(raw, l[max(0, len(l)-10):]...) // proxy dopisują na końcu
	}
	for _, m := range reForwarded.FindAllStringSubmatch(strings.Join(r.Header.Values("Forwarded"), ","), 10) {
		raw = append(raw, m[1])
	}
	var out []netip.Addr
	for _, x := range append(raw, r.RemoteAddr) {
		x = strings.TrimSpace(x)
		if ap, err := netip.ParseAddrPort(x); err == nil { // cleanIP nie radzi sobie z [IPv6]:port
			x = ap.Addr().String()
		}
		if a, err := netip.ParseAddr(cleanIP(x)); err == nil && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// hiddenGuest: ruch idzie przez proxy, które nie mówi, kto jest po drugiej stronie.
func hiddenGuest(r *http.Request) bool {
	h := r.Header
	return h.Get("X-Forwarded-Proto")+h.Get("X-Forwarded-Host")+h.Get("X-Forwarded-Scheme")+h.Get("Via") != "" && len(requestAddrs(r)) < 2
}

// noteOwn zapamiętuje adresy sesji („s|skrót”) i maszyn („a|nazwa”), żeby
// ochrona działała też tuż po restarcie. Prywatnych i tak nie da się zablokować.
func noteOwn(db *sql.DB, key string, addrs []netip.Addr) {
	now := time.Now().UnixMilli()
	for _, a := range addrs {
		if a.IsLoopback() || proto.PrivateAddr(a) {
			continue
		}
		var last int64
		if db.QueryRow(`SELECT last FROM own_addrs WHERE k=? AND ip=?`, key, a.String()).Scan(&last) == nil && now-last < 5*60000 {
			continue
		}
		if _, err := db.Exec(`INSERT INTO own_addrs VALUES(?,?,?) ON CONFLICT(k,ip) DO UPDATE SET last=excluded.last`, key, a.String(), now); err != nil {
			log.Println("chronione adresy:", err)
		}
	}
}

// noteAgent: adres, z którego maszyna wysyła dane, i jej własne adresy.
func (s *Server) noteAgent(name string, ips []string, r *http.Request) {
	l := requestAddrs(r)
	for _, x := range ips[:min(len(ips), 64)] {
		if a, err := netip.ParseAddr(cleanIP(x)); err == nil {
			l = append(l, a)
		}
	}
	noteOwn(s.st.db, "a|"+name, l)
}

// canBlock sprawdza, czy zablokowanie adresu nie odetnie właściciela, i zwraca,
// co dokładnie zostanie zablokowane: jeden adres IPv4 albo sieć /64 w IPv6,
// bo tyle dostaje zwykle jeden abonent i w jej obrębie zmienia adres dowolnie.
func (s *Server) canBlock(r *http.Request, raw string) (netip.Prefix, error) {
	var none netip.Prefix
	a, err := netip.ParseAddr(cleanIP(raw))
	if err != nil {
		return none, errors.New("można zablokować tylko pojedynczy adres IP")
	}
	if a.IsLoopback() || proto.PrivateAddr(a) {
		return none, errors.New("to adres z Twojej sieci lokalnej, nie można go zablokować")
	}
	if !a.IsGlobalUnicast() || (a.Is6() && !globalV6.Contains(a)) || (a.Is4() && (reservedV4.Contains(a) || a.As4()[0] == 0)) {
		return none, errors.New("to nie jest zwykły adres w internecie, nie można go zablokować")
	}
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p := netip.PrefixFrom(a, bits).Masked()
	deny := func(why string) (netip.Prefix, error) {
		if !p.IsSingleIP() {
			why += ". Blokada objęłaby całą sieć " + p.String()
		}
		return none, errors.New("nie blokuję: " + why)
	}
	if hiddenGuest(r) {
		return none, errors.New("proxy przed Portierem nie podaje adresu gościa (X-Forwarded-For), więc nie wiem, skąd się łączysz, i mógłbym odciąć Ciebie. Popraw ustawienia proxy")
	}
	for _, x := range requestAddrs(r) {
		if p.Contains(x) {
			return deny("łączysz się teraz z tego adresu")
		}
	}
	if proto.OverlapsLAN(p) {
		return deny("to Twój zakres adresów (PORTIER_LAN)")
	}

	if err := s.book.reload(); err != nil {
		return none, fmt.Errorf("nie mogę sprawdzić książki adresowej: %w", err)
	}
	if s.book.Rating(a.String()) == "known" {
		return deny("ten adres jest oznaczony jako znany")
	}
	if s.book.Own(a.String()) {
		return deny("to publiczny adres Twojego łącza")
	}
	if !p.IsSingleIP() {
		for _, x := range s.book.All() {
			if x.Trusted && x.prefix.Overlaps(p) {
				return deny("wśród tych adresów jest znany: " + orHost(x.Name, x.IP))
			}
		}
	}

	s.st.mu.Lock()
	machine := ""
	for name, ips := range s.st.agentIPs {
		for ip := range ips {
			if x, err := netip.ParseAddr(ip); err == nil && p.Contains(x) {
				machine = name
			}
		}
	}
	s.st.mu.Unlock()
	if machine != "" {
		return deny("to adres Twojej maszyny " + machine)
	}
	if l, err := net.InterfaceAddrs(); err == nil {
		for _, x := range l {
			if q, err := netip.ParsePrefix(x.String()); err == nil && p.Contains(q.Addr().Unmap()) {
				return deny("to adres serwera, na którym działa Portier")
			}
		}
	}

	now := time.Now()
	week := now.Add(-7 * 24 * time.Hour).UnixMilli()
	why, err := s.ownRow(p, `SELECT o.ip,CASE WHEN o.k LIKE 'a|%' THEN 'z tego adresu wysyła dane Twoja maszyna '||substr(o.k,3) ELSE 'z tego adresu korzysta z panelu konto '||s.name END
		FROM own_addrs o LEFT JOIN sessions s ON o.k='s|'||s.id AND s.exp>? WHERE s.id IS NOT NULL OR (o.k LIKE 'a|%' AND o.last>?)`, now.UnixMilli(), week)
	if why == "" && err == nil {
		why, err = s.ownRow(p, `SELECT ip,'to urządzenie z Twojej sieci: '||COALESCE(NULLIF(name,''),mac) FROM devices WHERE ip!=''`)
	}
	hosts := []string{hostOf(env("PORTIER_PUBLIC_URL", ""))}
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		hosts = append(hosts, h)
	} else {
		hosts = append(hosts, r.Host)
	}
	for _, h := range hosts { // udane wejścia do panelu widać też w logach proxy
		if why != "" || err != nil || h == "" {
			continue
		}
		why, err = s.ownRow(p, `SELECT DISTINCT ip,'według logów proxy z tego adresu ktoś korzysta z panelu' FROM events
			WHERE ts>? AND kind='web' AND status IN(200,204) AND target=? AND path LIKE '/api/%' AND path NOT LIKE '/api/options%' AND path NOT LIKE '/api/log%'`, week, h)
	}
	if err != nil {
		return none, fmt.Errorf("nie mogę sprawdzić, czy to nie Twój adres: %w", err)
	}
	if why != "" {
		return deny(why)
	}

	names := append(hosts, hostOf(env("OIDC_ISSUER", "")))
	if cl := s.cs.client(); cl != nil {
		names = append(names, hostOf(cl.cfg.URL))
	}
	if s.ntfy != nil {
		c, _ := s.ntfy.config()
		names = append(names, hostOf(c.URL))
	}
	if s.chans != nil {
		for _, x := range s.chans.list() {
			names = append(names, orHost(x.Host, hostOf(x.URL)))
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	for _, h := range names {
		if h == "" {
			continue
		}
		l, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", h) // nazwa bez adresu niczego nie chroni
		for _, x := range l {
			if p.Contains(x.Unmap()) {
				return deny("to adres usługi, z której korzysta Portier: " + h)
			}
		}
	}
	return p, nil
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// ownRow szuka w wyniku zapytania (adres, powód) adresu z podanej sieci.
func (s *Server) ownRow(p netip.Prefix, q string, args ...any) (string, error) {
	rows, err := s.st.db.Query(q, args...)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var ip, why string
		if err := rows.Scan(&ip, &why); err != nil {
			return "", err
		}
		if a, err := netip.ParseAddr(ip); err == nil && p.Contains(a.Unmap()) {
			return why, nil
		}
	}
	return "", rows.Err()
}
