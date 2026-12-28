package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// Ochrona samego panelu: HTTPS, dozwolone sieci, zaufane proxy i bezczynność.
// Wszystko, co ogranicza dostęp, jest domyślnie wyłączone. Agentów to nie dotyczy.
type SecurityCfg struct {
	HTTPS   bool     `json:"https"`
	URL     string   `json:"url"`     // adres panelu z chwili włączenia, tam przekierowujemy
	Idle    int      `json:"idle"`    // minuty bezczynności do wylogowania, 0 = wyłączone
	Nets    []string `json:"nets"`    // panel tylko z tych sieci, puste = zewsząd
	Proxies []string `json:"proxies"` // tylko ich nagłówkom X-Forwarded-* wierzymy
	nets    []netip.Prefix
	proxies []netip.Prefix
}

const (
	securityKey = "cfg|security"
	resetCmd    = "docker exec portier portier reset-ochrona"
	hstsValue   = "max-age=2592000" // 30 dni, bez subdomen: inne usługi mogą nie mieć HTTPS
)

var idleChoices = []int{15, 60, 240, 720, 1440, 0}

type Security struct {
	db  *sql.DB
	mu  sync.Mutex
	at  time.Time
	cur *SecurityCfg
}

func parseSecurity(v string) (*SecurityCfg, error) {
	c := &SecurityCfg{Idle: 720}
	if v != "" {
		if err := json.Unmarshal([]byte(v), c); err != nil {
			return nil, err
		}
	}
	return c, c.check()
}

func prefixes(in []string) (out []netip.Prefix, clean []string, err error) {
	clean = []string{}
	for _, s := range in {
		if strings.TrimSpace(s) == "" {
			continue
		}
		p, err := parsePrefix(s)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", clip(s, 50), err)
		}
		if !slices.Contains(out, p) {
			out, clean = append(out, p), append(clean, prefixText(p))
		}
	}
	if len(out) > 50 {
		return nil, nil, errors.New("za dużo wpisów, najwyżej 50")
	}
	return out, clean, nil
}

func (c *SecurityCfg) check() (err error) {
	if !slices.Contains(idleChoices, c.Idle) {
		return errors.New("nieznany czas bezczynności")
	}
	if c.nets, c.Nets, err = prefixes(c.Nets); err != nil {
		return err
	}
	if c.proxies, c.Proxies, err = prefixes(c.Proxies); err != nil {
		return err
	}
	for _, p := range c.proxies { // całej sieci domowej nie wolno uznać za proxy
		if (p.Addr().Is4() && p.Bits() < 16) || (p.Addr().Is6() && p.Bits() < 48) {
			return errors.New("zaufane proxy: podaj jeden adres, a nie tak dużą sieć")
		}
	}
	return nil
}

// get czyta ustawienia z bazy najwyżej co 2 sekundy, więc polecenie
// reset-ochrona działa bez restartu serwera.
func (s *Security) get() *SecurityCfg {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil && time.Since(s.at) < 2*time.Second {
		return s.cur
	}
	c, err := s.read()
	s.at = time.Now()
	if err != nil { // błąd odczytu nie może otworzyć panelu
		log.Println("ustawienia ochrony:", err)
		return s.cur
	}
	s.cur = c
	return c
}

func (s *Security) read() (*SecurityCfg, error) {
	var v string
	if err := s.db.QueryRow(`SELECT v FROM kv WHERE k=?`, securityKey).Scan(&v); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return parseSecurity(v)
}

// origin mówi, kto naprawdę wysłał żądanie i czy szło po HTTPS.
type origin struct {
	ip      netip.Addr // człowiek
	peer    netip.Addr // druga strona połączenia, np. proxy
	https   bool       // potwierdzone przez zaufane proxy
	claimed bool       // tak twierdzi nagłówek, od kogokolwiek
	fwd     bool       // żądanie ma nagłówki proxy
	trusted bool
}

func lastOf(h http.Header, k string) string {
	v := strings.Join(h.Values(k), ",")
	return strings.TrimSpace(v[strings.LastIndex(v, ",")+1:])
}

func toAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(cleanIP(s))
	return a
}

func (c *SecurityCfg) trusts(a netip.Addr) bool {
	for _, p := range c.proxies {
		// przez bramkę Dockera wchodzą też obcy, więc sama sieć jej nie obejmuje
		if p.Contains(a) && (p.IsSingleIP() || !isGateway(a)) {
			return true
		}
	}
	return false
}

func (c *SecurityCfg) from(r *http.Request) origin {
	o := origin{peer: toAddr(r.RemoteAddr)}
	o.ip, o.trusted = o.peer, c.trusts(o.peer)
	xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	xfp := lastOf(r.Header, "X-Forwarded-Proto")
	o.fwd = xff != "" || xfp != ""
	o.claimed = r.TLS != nil || xfp == "https"
	o.https = r.TLS != nil || o.trusted && xfp == "https"
	if o.trusted {
		// od końca: dalsze wpisy mógł dopisać sam gość
		l := strings.Split(xff, ",")
		for i := len(l) - 1; i >= 0; i-- {
			a := toAddr(l[i])
			if !a.IsValid() {
				break
			}
			if o.ip = a; !c.trusts(a) {
				break
			}
		}
	}
	return o
}

// isGateway rozpoznaje pierwszy adres naszej sieci: bramkę Dockera albo router.
// Połączenia przez nią gubią prawdziwy adres gościa.
var isGateway = func(a netip.Addr) bool {
	for _, p := range localNets() {
		if p.Contains(a) && p.Masked().Addr().Next() == a {
			return true
		}
	}
	return false
}

func localNets() (out []netip.Prefix) {
	l, _ := net.InterfaceAddrs()
	for _, x := range l {
		if p, err := netip.ParsePrefix(x.String()); err == nil && !p.Addr().IsLoopback() && !p.IsSingleIP() {
			out = append(out, p)
		}
	}
	return out
}

// trustRange proponuje, czemu zaufać. Kontener proxy zmienia adres po restarcie,
// więc w sieci Dockera proponujemy całą tę sieć (bez bramki).
func trustRange(peer netip.Addr) string {
	if _, err := os.Stat("/.dockerenv"); err == nil && !isGateway(peer) {
		for _, p := range localNets() {
			if p.Contains(peer) && dockerNet.Overlaps(p) && p.Bits() >= 16 {
				return p.Masked().String()
			}
		}
	}
	return peer.String()
}

// agentPath: adresy dla maszyn, a nie dla ludzi. Mają własne klucze albo nic tajnego.
func agentPath(p string) bool {
	switch p {
	case "/api/ingest", "/healthz", "/api/status", "/icon.svg":
		return true
	}
	return path.Clean(p) == p && strings.HasPrefix(p, "/dl/")
}

func (c *SecurityCfg) allows(a netip.Addr) bool {
	return len(c.nets) == 0 || slices.ContainsFunc(c.nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// protect stoi przed całym serwerem.
func (a *Auth) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), midi=()")
		if r.Method != "GET" && r.Method != "HEAD" { // nikt nie trzyma połączenia, wysyłając po bajcie
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Minute))
		}
		c := a.sec.get()
		o := c.from(r)
		if o.claimed { // po HTTP przeglądarka i tak go pomija, z ostrzeżeniem w konsoli
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
		}
		if agentPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if !c.allows(o.ip) {
			refuse(w, r, "Panel nie jest dostępny z tego adresu: "+o.ip.String()+".\n\nAdmin ograniczył dostęp do wybranych sieci. Jeśli to Twój serwer, wejdź z dozwolonej sieci (np. przez VPN)\nalbo wyłącz ograniczenie na serwerze poleceniem:\n\n  "+resetCmd)
			return
		}
		if c.HTTPS && !o.https {
			switch {
			case o.claimed: // przekierowanie wróciłoby tu w kółko
				refuse(w, r, "Panel wymaga HTTPS, a to żądanie przyszło przez proxy "+o.peer.String()+", któremu Portier nie ufa.\n\nPewnie zmienił się adres proxy. Jeśli to Twój serwer, wyłącz wymaganie HTTPS poleceniem:\n\n  "+resetCmd+"\n\nPotem włącz je ponownie: Ustawienia, Bezpieczeństwo.")
			case (r.Method == "GET" || r.Method == "HEAD") && !strings.HasPrefix(r.URL.Path, "/api/"):
				to := c.URL + "/" + strings.TrimLeft(r.URL.EscapedPath(), "/")
				if r.URL.RawQuery != "" {
					to += "?" + r.URL.RawQuery
				}
				h.Set("Cache-Control", "no-store")
				http.Redirect(w, r, to, http.StatusTemporaryRedirect)
			default:
				refuse(w, r, "Panel wymaga HTTPS. Otwórz "+c.URL)
			}
			return
		}
		if c.HTTPS {
			h.Set("Strict-Transport-Security", hstsValue)
		}
		next.ServeHTTP(w, r)
	})
}

func refuse(w http.ResponseWriter, r *http.Request, msg string) {
	if l := strings.ToLower(r.Header.Get("Accept-Language")); l != "" && !strings.HasPrefix(l, "pl") && !strings.HasPrefix(r.URL.Path, "/api/") {
		msg = english().T(msg) // poza panelem nie wiemy, co wybrano, więc decyduje przeglądarka
	}
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(403)
		first, _, _ := strings.Cut(msg, "\n")
		_ = json.NewEncoder(w).Encode(map[string]string{"error": first})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(403)
	fmt.Fprintln(w, msg)
}

// save zapisuje ustawienia tylko wtedy, gdy bieżące żądanie admina samo by je
// przeszło. Dzięki temu nie da się odciąć siebie od panelu.
func (a *Auth) saveSecurity(r *http.Request, x *Session, c SecurityCfg) error {
	old := a.sec.get()
	if err := c.check(); err != nil {
		return err
	}
	o := c.from(r)
	if c.HTTPS {
		if !o.https {
			if o.claimed {
				return errors.New("na liście zaufanych nie ma proxy " + o.peer.String() + ", przez które teraz wchodzisz. Przy wymaganym HTTPS stracisz dostęp, więc dopisz je albo najpierw wyłącz wymaganie HTTPS")
			}
			return errors.New("otwórz najpierw panel przez https:// i włącz to stamtąd")
		}
		if c.URL = old.URL; !old.HTTPS {
			c.URL = "https://" + r.Host
			if v := r.Header.Get("Origin"); v != "" {
				u, err := url.Parse(v)
				if err != nil || u.Scheme != "https" || u.Host == "" {
					return errors.New("przeglądarka otworzyła panel bez HTTPS, choć proxy twierdzi inaczej; sprawdź jego ustawienia")
				}
				c.URL = "https://" + u.Host // z portem, którego proxy często nie przekazuje
			}
		}
	} else {
		c.URL = ""
	}
	if len(c.nets) > 0 {
		switch {
		case o.fwd && !o.trusted:
			return errors.New("najpierw zaufaj proxy " + o.peer.String() + ", inaczej wszyscy goście mają jego adres")
		case isGateway(o.ip):
			return errors.New("widzę tylko adres bramki " + o.ip.String() + ", a nie Twój, więc ograniczenie nikogo by nie zatrzymało; wejdź przez proxy w sieci Dockera")
		case !c.allows(o.ip):
			return errors.New("dopisz też sieć, z której teraz korzystasz (" + o.ip.String() + "), inaczej stracisz dostęp")
		}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(`INSERT INTO kv VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, securityKey, string(b)); err != nil {
		return err
	}
	a.sec.mu.Lock()
	a.sec.cur, a.sec.at = &c, time.Now()
	a.sec.mu.Unlock()
	a.audit(x.Name, o.ip.String(), auditChange, "Ustawienia ochrony: "+c.describe())
	return nil
}

func (c *SecurityCfg) describe() string {
	l := []string{map[bool]string{true: "HTTPS wymagane (" + c.URL + ")", false: "HTTPS niewymagane"}[c.HTTPS], "bezczynność " + idleText(c.Idle), "dostęp zewsząd", "bez zaufanego proxy"}
	if len(c.Nets) > 0 {
		l[2] = "tylko z sieci " + strings.Join(c.Nets, ", ")
	}
	if len(c.Proxies) > 0 {
		l[3] = "zaufane proxy " + strings.Join(c.Proxies, ", ")
	}
	return strings.Join(l, "; ")
}

func idleText(m int) string {
	if m == 0 {
		return "bez wylogowania"
	}
	switch {
	case m == 60:
		return "1 godzina"
	case m == 1440:
		return "doba"
	case m%60 == 0:
		return plural(m/60, "godzina", "godziny", "godzin")
	}
	return plural(m, "minuta", "minuty", "minut")
}

// securityView: wszystko, czego sekcja „Bezpieczeństwo” potrzebuje, żeby
// powiedzieć adminowi, co jest możliwe z miejsca, w którym siedzi.
func (s *Server) securityView(r *http.Request) any {
	c := s.auth.sec.get()
	o := c.from(r)
	you := map[string]any{"ip": o.ip.String(), "peer": o.peer.String(), "https": o.https, "claimed": o.claimed, "fwd": o.fwd, "trusted": o.trusted, "gateway": isGateway(o.ip), "via_gateway": isGateway(o.peer), "trust": trustRange(o.peer)}
	nets := []string{}
	if o.ip.IsValid() && !o.ip.IsLoopback() && !isGateway(o.ip) && (o.trusted || !o.fwd) {
		bits := o.ip.BitLen()
		if privateAddr(o.ip) {
			bits = map[bool]int{true: 24, false: 64}[o.ip.Is4()]
		}
		p, _ := o.ip.Prefix(bits)
		nets = append(nets, prefixText(p))
	}
	if n := s.st.homeNet(); n.IsValid() && !slices.Contains(nets, n.String()) {
		nets = append(nets, n.String())
	}
	plain := []string{}
	_, agents := s.st.Sources()
	for _, a := range agents {
		if a.Plain {
			plain = append(plain, a.Name)
		}
	}
	return map[string]any{"cfg": c, "you": you, "suggest": nets, "plain": plain, "reset": resetCmd, "idles": idleChoices}
}

// ResetProtection to wyjście awaryjne z wiersza poleceń: panel znów dostępny
// po HTTP i z każdej sieci. Konta, hasła i MFA zostają.
func ResetProtection() error {
	db, err := openData()
	if err != nil {
		return err
	}
	defer db.Close()
	a := &Auth{db: db, sec: &Security{db: db}}
	c, err := a.sec.read()
	if err != nil {
		c = &SecurityCfg{Idle: 720}
	}
	c.HTTPS, c.URL, c.Nets = false, "", nil
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if _, err := db.Exec(`INSERT INTO kv VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, securityKey, string(b)); err != nil {
		return err
	}
	a.audit("serwer", "", auditChange, "Polecenie reset-ochrona: HTTPS niewymagane, dostęp ze wszystkich sieci")
	fmt.Println("Wyłączono wymaganie HTTPS i ograniczenie sieci. Działa po 2 sekundach, bez restartu.\nPrzeglądarka może jeszcze przez 30 dni sama wymuszać HTTPS dla tej nazwy; wejdź wtedy przez adres IP, np. http://192.168.1.5:8099")
	return nil
}
