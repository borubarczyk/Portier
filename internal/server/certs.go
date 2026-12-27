package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/sync/errgroup"
)

const certSchema = `
CREATE TABLE IF NOT EXISTS certs(addr TEXT PRIMARY KEY, manual INTEGER DEFAULT 0, off INTEGER DEFAULT 0, agent TEXT DEFAULT '', seen INTEGER DEFAULT 0, data TEXT DEFAULT '{}');
`

const (
	certMax     = 50 // tyle domen z logów i tyle samo dodanych ręcznie
	certTimeout = 8 * time.Second
	certMemory  = 30 * 24 * time.Hour // po tylu dniach bez odwiedzin domena z logów znika
)

// certInfo to wynik ostatniego sprawdzenia. Po nieudanej próbie zostają dane
// z poprzedniej, a Err mówi, co się nie udało.
type certInfo struct {
	Checked int64    `json:"checked"`
	Got     int64    `json:"got"` // kiedy ostatnio udało się odczytać certyfikat
	From    int64    `json:"from"`
	To      int64    `json:"to"`
	Issuer  string   `json:"issuer"`
	Names   []string `json:"names"`
	FP      string   `json:"fp"`
	Match   bool     `json:"match"`
	Matched bool     `json:"matched"` // kiedykolwiek pasował do nazwy
	Trust   string   `json:"trust"`   // "" zaufany, self, unknown
	IP      string   `json:"ip"`
	Direct  bool     `json:"direct"` // odczytany wprost z maszyny, a nie spod adresu z DNS
	Err     string   `json:"err"`
	Blocked bool     `json:"blocked"`
}

type Cert struct {
	Addr   string `json:"addr"`
	Name   string `json:"name"`
	Manual bool   `json:"manual"`
	Off    bool   `json:"off"`
	Agent  string `json:"agent"`
	Seen   int64  `json:"seen"`
	certInfo
	State string   `json:"state"`
	Text  string   `json:"text"`
	Todo  []string `json:"todo"`
	step  int
}

type Certs struct {
	st    *Store
	ctx   context.Context
	demo  bool
	busy  sync.Mutex
	roots *x509.CertPool // nil: urzędy zaufane przez system
	dial  func(ctx context.Context, addr string, strict bool) (net.Conn, error)
}

func NewCerts(ctx context.Context, st *Store, demo bool) *Certs {
	c := &Certs{st: st, ctx: ctx, demo: demo}
	c.dial = c.connect
	return c
}

var errPrivate = errors.New("adres prywatny")

// allowed: dokąd wolno się łączyć pod nazwą wziętą z logów. Nazwy te pisze
// każdy, kto wyśle żądanie, więc adres prywatny musi należeć do maszyny
// z agentem. Inaczej obcy mógłby kierować Portiera po Twojej sieci.
func (c *Certs) allowed(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsGlobalUnicast() {
		return false
	}
	if !privateAddr(a) {
		return true
	}
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	for _, ips := range c.st.agentIPs {
		if ips[a.String()] {
			return true
		}
	}
	return false
}

func (c *Certs) connect(ctx context.Context, addr string, strict bool) (net.Conn, error) {
	d := net.Dialer{}
	if strict { // sprawdzamy adres tuż przed połączeniem, żeby DNS nie mógł go podmienić
		d.ControlContext = func(_ context.Context, _, addr string, _ syscall.RawConn) error {
			if p, err := netip.ParseAddrPort(addr); err != nil || !c.allowed(p.Addr()) {
				return errPrivate
			}
			return nil
		}
	}
	return d.DialContext(ctx, "tcp", addr)
}

var errNoTLS = errors.New("brak certyfikatu")

// fetch wykonuje samo powitanie TLS i niczego więcej nie wysyła.
func (c *Certs) fetch(addr, host string, strict bool, limit time.Duration) ([]*x509.Certificate, string, error) {
	ctx, stop := context.WithTimeout(c.ctx, limit)
	defer stop()
	conn, err := c.dial(ctx, addr, strict)
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	var got []*x509.Certificate
	// Weryfikacja jest wyłączona celowo: chcemy obejrzeć także zły certyfikat.
	// Oceniamy go potem w read, a żadnych danych tym połączeniem nie wysyłamy.
	err = tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10,
		VerifyConnection: func(s tls.ConnectionState) error { got = s.PeerCertificates; return nil }}).HandshakeContext(ctx)
	if len(got) == 0 {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		return nil, "", errors.Join(errNoTLS, err)
	}
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	return got, ip, nil
}

func (c *Certs) read(chain []*x509.Certificate, host string, now time.Time) certInfo {
	x := chain[0]
	fp := sha256.Sum256(x.Raw)
	i := certInfo{From: x.NotBefore.UnixMilli(), To: x.NotAfter.UnixMilli(), FP: hex.EncodeToString(fp[:]), Match: x.VerifyHostname(host) == nil, Names: []string{}}
	text := func(s string) string { return clip(strings.ToValidUTF8(s, "?"), 150) }
	i.Issuer = text(x.Issuer.CommonName)
	if o := x.Issuer.Organization; len(o) > 0 && o[0] != x.Issuer.CommonName {
		i.Issuer = strings.TrimSuffix(text(o[0])+" ("+i.Issuer+")", " ()")
	}
	for _, n := range x.DNSNames[:min(len(x.DNSNames), 100)] {
		i.Names = append(i.Names, text(n))
	}
	for _, n := range x.IPAddresses[:min(len(x.IPAddresses), 20)] {
		i.Names = append(i.Names, n.String())
	}
	// O wygaśnięciu mówimy osobno, więc zaufanie do wystawcy oceniamy na chwilę,
	// w której certyfikat był jeszcze ważny.
	at := now
	if at.After(x.NotAfter) {
		at = x.NotAfter.Add(-time.Second)
	} else if at.Before(x.NotBefore) {
		at = x.NotBefore.Add(time.Second)
	}
	mid := x509.NewCertPool()
	for _, y := range chain[1:] {
		mid.AddCert(y)
	}
	if _, err := x.Verify(x509.VerifyOptions{Roots: c.roots, Intermediates: mid, CurrentTime: at}); err != nil {
		i.Trust = "unknown"
		if bytes.Equal(x.RawIssuer, x.RawSubject) {
			i.Trust = "self"
		}
	}
	return i
}

func certErr(err error, port string) string {
	var dns *net.DNSError
	var ne net.Error
	switch {
	case errors.Is(err, errPrivate):
		return "Nazwa prowadzi do adresu w sieci lokalnej, który nie należy do maszyny z agentem. Portier sam takich nie sprawdza, bo nazwy w logach może wpisać każdy"
	case errors.As(err, &dns) && dns.IsNotFound:
		return "Serwer Portiera nie znajduje tej nazwy w DNS"
	case errors.As(err, &dns):
		return "Serwer DNS nie odpowiada"
	case errors.Is(err, errNoTLS):
		return "Serwer odpowiedział, ale nie podał certyfikatu. Na tym porcie nie ma HTTPS albo serwer nie zna tej nazwy"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "Serwer nie odpowiedział na czas. Część routerów nie pozwala wejść z sieci domowej na własny publiczny adres"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Pod tym adresem nic nie słucha na porcie " + port
	}
	return "Nie udało się połączyć z portem " + port
}

// probe czyta certyfikat spod adresu z DNS. Gdy się nie uda albo odpowie coś
// obcego (np. panel routera), pyta wprost maszynę, w której logach była domena.
func (c *Certs) probe(x *Cert, now time.Time) certInfo {
	host, port, _ := net.SplitHostPort(x.Addr)
	var i certInfo
	chain, ip, err := c.fetch(x.Addr, host, !x.Manual, certTimeout)
	if err == nil {
		i = c.read(chain, host, now)
		i.IP = ip
	}
	if x.Agent != "" && port == "443" && (err != nil || !i.Match && i.Trust != "") {
		for _, a := range c.agentAddrs(x.Agent) {
			if chain, _, e := c.fetch(net.JoinHostPort(a, port), host, true, 3*time.Second); e == nil && chain[0].VerifyHostname(host) == nil {
				i, err = c.read(chain, host, now), nil
				i.IP, i.Direct = a, true
				break
			}
		}
	}
	if err != nil {
		i = x.certInfo
		i.Err, i.Blocked = certErr(err, port), errors.Is(err, errPrivate)
	} else {
		i.Got, i.Matched = now.UnixMilli(), i.Match || x.Matched
	}
	i.Checked = now.UnixMilli()
	return i
}

func (c *Certs) agentAddrs(agent string) []string {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	var out []string
	for ip := range c.st.agentIPs[agent] {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() && privateAddr(a) {
			out = append(out, ip)
		}
	}
	slices.Sort(out)
	return out[:min(len(out), 3)]
}

// certLeft: progi 21, 7 i 1 dzień są dla certyfikatów na 90 dni. Krótsze
// odnawiają się później, więc progi maleją razem z okresem ważności.
func certLeft(from, to int64, step int) int64 {
	scale := math.Min(1, float64(to-from)/float64(84*24*time.Hour/time.Millisecond))
	return int64(float64(step) * 24 * 3600000 * scale)
}

func dayPL(ms int64) string {
	if d := int(ms / (24 * 3600000)); d >= 1 {
		return plural(d, "dzień", "dni", "dni")
	}
	return plural(int(max(ms, 0)/3600000), "godzinę", "godziny", "godzin")
}

// describe ustala stan i mówi, co z nim zrobić.
func (x *Cert) describe(now time.Time) {
	host, port, _ := net.SplitHostPort(x.Addr)
	x.Name = x.Addr
	if port == "443" {
		x.Name = host
	}
	n, date := now.UnixMilli(), time.UnixMilli(x.To).Format("02.01.2006 o 15:04")
	set := func(state, text string, todo ...string) { x.State, x.Text, x.Todo = state, text, todo }
	life := int((x.To - x.From) / (24 * 3600000))
	auto := x.Trust == "" && life <= 100
	fix := []string{"Wymień certyfikat na serwerze. Ten był wystawiony na dłużej, więc zwykle nie odnawia się sam."}
	if auto {
		fix = []string{"W Nginx Proxy Manager otwórz „SSL Certificates” (w nowszych wersjach „Certificates”), znajdź tę domenę i wybierz „Renew Now”.",
			"Jeśli się nie uda, sprawdź, czy domena wskazuje na Twój adres i czy port 80 dochodzi z internetu do serwera. Przyczynę zapisują logi kontenera Nginx Proxy Manager."}
	}
	x.step = -1
	switch {
	case x.Off:
		set("off", "Sprawdzanie tej domeny jest wyłączone.")
	case x.Err != "":
		set("err", x.Err+".")
		if x.Got > 0 {
			x.Text += " Ostatnio odczytany certyfikat jest ważny do " + date + "."
		}
	case x.Got == 0:
		set("wait", "Certyfikat nie był jeszcze sprawdzany.")
	case !x.Match && x.Trust != "" && !x.Manual && !x.Matched:
		// domyślny certyfikat serwera: strona działa pewnie tylko przez HTTP
		set("foreign", "Pod tą nazwą odpowiada domyślny certyfikat serwera, wystawiony na coś innego. Tak jest, gdy strona działa tylko przez HTTP, więc Portier nie alarmuje.")
	case n >= x.To:
		x.step = 0
		set("expired", "Certyfikat wygasł "+date+". Przeglądarki ostrzegają przed wejściem na stronę, a aplikacje mogą się nie łączyć.", fix...)
	case !x.Match:
		set("name", "Certyfikat jest wystawiony na inną nazwę: "+orHost(strings.Join(x.Names[:min(3, len(x.Names))], ", "), "bez nazwy")+". Przeglądarki ostrzegają przed wejściem na stronę.",
			"Sprawdź, czy ta strona ma w Nginx Proxy Manager przypisany właściwy certyfikat (zakładka „SSL” w ustawieniach hosta).", "Jeśli domena jest nowa, wystaw dla niej osobny certyfikat.")
	default:
		for _, d := range []int{1, 7, 21} {
			if left := x.To - n; left <= certLeft(x.From, x.To, d) {
				x.step = d
				t := "Certyfikat kończy się za " + dayPL(left) + ", " + date + "."
				if auto {
					t += fmt.Sprintf(" Takie certyfikaty odnawiają się zwykle same około %s przed końcem, więc automatyczne odnowienie chyba nie działa.", dayPL((x.To-x.From)/3))
				}
				set("soon", t, fix...)
				return
			}
		}
		switch {
		case n < x.From:
			set("early", "Certyfikat zacznie obowiązywać dopiero "+time.UnixMilli(x.From).Format("02.01.2006 o 15:04")+".", "Sprawdź zegar na serwerze Portiera i na serwerze strony.")
		case x.Trust == "self":
			set("own", "Certyfikat jest ważny, ale wystawiony samodzielnie, więc przeglądarki mu nie ufają. To normalne dla NAS-a, routera i usług domowych.")
		case x.Trust != "":
			set("own", "Certyfikat jest ważny, ale nie znamy wystawcy. To własny urząd albo serwer nie wysyła certyfikatu pośredniego.")
		default:
			set("ok", "Certyfikat jest ważny jeszcze "+dayPL(x.To-n)+".")
		}
	}
}

const certCols = `SELECT addr,manual,off,agent,seen,data FROM certs `

func (s *Store) certs(where string, args ...any) ([]*Cert, error) {
	rows, err := s.db.Query(certCols+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Cert{}
	for rows.Next() {
		x, data := &Cert{}, ""
		if err := rows.Scan(&x.Addr, &x.Manual, &x.Off, &x.Agent, &x.Seen, &data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &x.certInfo); err != nil {
			return nil, err
		}
		x.describe(time.Now())
		out = append(out, x)
	}
	return out, rows.Err()
}

var certRank = map[string]int{"expired": 0, "name": 1, "soon": 2, "early": 3, "err": 4, "wait": 5, "foreign": 6, "own": 7, "ok": 8, "off": 9}

func (c *Certs) list() ([]*Cert, error) {
	l, err := c.st.certs(`ORDER BY addr`)
	slices.SortStableFunc(l, func(a, b *Cert) int {
		return cmp.Or(cmp.Compare(certRank[a.State], certRank[b.State]), cmp.Compare(a.To, b.To))
	})
	return l, err
}

func certAlertPrefix(addr string) string { return ownAlert + "cert|" + addr + "|" }

// closeCertAlerts zamyka alarmy domeny, poza wskazanym.
func (s *Store) closeCertAlerts(addr, except string) error {
	_, err := s.db.Exec(`UPDATE alerts SET ack=1,ack_ts=? WHERE ack=0 AND key LIKE ? ESCAPE '\' AND key!=?`, time.Now().UnixMilli(), likePrefix(certAlertPrefix(addr)), except)
	return err
}

func (s *Store) certAlert(x *Cert, now time.Time) error {
	a := &Alert{Ts: now.UnixMilli(), Sev: 2, Text: x.Text, Key: fmt.Sprintf("%s%.16s|%d", certAlertPrefix(x.Addr), x.FP, x.step)}
	switch x.State {
	case "err", "wait", "off":
		return nil // nie wiemy, co jest teraz, więc niczego nie zmieniamy
	case "soon":
		a.Title = "Certyfikat " + x.Name + " kończy się za " + dayPL(x.To-now.UnixMilli())
	case "expired":
		a.Title = "Certyfikat " + x.Name + " wygasł"
	case "name":
		a.Title = "Certyfikat " + x.Name + " jest wystawiony na inną nazwę"
	default:
		return s.closeCertAlerts(x.Addr, "")
	}
	if x.step == 0 || x.step == 1 {
		a.Sev = 3
	}
	if len(x.Todo) > 0 {
		a.Text += " " + x.Todo[0]
	}
	// zamknięty automatycznie, a problem z tym samym certyfikatem wrócił
	if _, err := s.db.Exec(`UPDATE alerts SET ack=0,ack_ts=0 WHERE key=? AND ack=1 AND ack_by=''`, a.Key); err != nil {
		return err
	}
	if err := s.closeCertAlerts(x.Addr, a.Key); err != nil {
		return err
	}
	s.raise(a)
	return nil
}

func (c *Certs) check(x *Cert) error {
	now := time.Now()
	x.certInfo = c.probe(x, now)
	b, err := json.Marshal(x.certInfo)
	if err != nil {
		return err
	}
	// admin mógł w tym czasie wyłączyć lub usunąć domenę
	r, err := c.st.db.Exec(`UPDATE certs SET data=? WHERE addr=? AND off=0`, string(b), x.Addr)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return nil
	}
	x.describe(now)
	return c.st.certAlert(x, now)
}

// due: raz na dobę, a przy kłopotach i bardzo krótkich certyfikatach co 6 godzin.
func (x *Cert) due(now time.Time) bool {
	every := 24 * time.Hour
	if (x.State != "ok" && x.State != "own" && x.State != "foreign") || x.To-x.From < 30*24*3600000 {
		every = 6 * time.Hour
	}
	return now.UnixMilli()-x.Checked >= (every - 5*time.Minute).Milliseconds()
}

func (c *Certs) run(all bool) error {
	if !c.busy.TryLock() {
		return errors.New("sprawdzanie już trwa")
	}
	defer c.busy.Unlock()
	if err := c.discover(time.Now()); err != nil {
		return err
	}
	l, err := c.st.certs(`WHERE off=0`)
	if err != nil {
		return err
	}
	var g errgroup.Group
	g.SetLimit(4)
	for _, x := range l {
		if all || x.due(time.Now()) {
			g.Go(func() error {
				if c.ctx.Err() != nil {
					return c.ctx.Err()
				}
				return c.check(x)
			})
		}
	}
	return g.Wait()
}

func (c *Certs) watch() {
	wait := 2 * time.Minute // agenci mają czas podać swoje adresy
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(wait):
		}
		if err := c.run(false); err != nil && c.ctx.Err() == nil {
			log.Println("certyfikaty:", err)
		}
		wait = time.Hour
	}
}

// logHost: nazwa strony z logu albo "", gdy nie wygląda na prawdziwą domenę.
func logHost(s string) string {
	if h, p, err := net.SplitHostPort(s); err == nil {
		if p != "443" {
			return ""
		}
		s = h
	}
	h := cleanDomain(s)
	if h == "" || strings.HasSuffix(h, ".localhost") {
		return ""
	}
	if last := h[strings.LastIndex(h, ".")+1:]; last[0] < 'a' || last[0] > 'z' { // także adresy IP
		return ""
	}
	return h
}

// discover bierze domeny z logów. Nagłówek Host może wpisać każdy skaner, więc
// liczą się tylko odpowiedzi 2xx dla gości bez podejrzeń: co najmniej 3 dla
// zaufanych adresów z książki albo 20 dla dowolnych, rozłożone na ponad dobę.
func (c *Certs) discover(now time.Time) error {
	from := now.Add(-14 * 24 * time.Hour).UnixMilli()
	const good = isWeb + ` AND ts>=?1 AND status BETWEEN 200 AND 299 AND tag='' AND target!=''`
	rows, err := c.st.db.Query(`SELECT target,agent,ip,COUNT(*),MIN(ts),MAX(ts) FROM events WHERE `+good+`
		AND target IN(SELECT target FROM events WHERE `+good+` GROUP BY target HAVING COUNT(*)>2 ORDER BY COUNT(*) DESC LIMIT 300) GROUP BY target,agent,ip`, from)
	if err != nil {
		return err
	}
	defer rows.Close()
	type site struct {
		host, agent     string
		n, trusted, top int
		first, last     int64
	}
	m := map[string]*site{}
	who := map[string]*IPInfo{}
	for rows.Next() {
		var target, agent, ip string
		var n int
		var a, b int64
		if err := rows.Scan(&target, &agent, &ip, &n, &a, &b); err != nil {
			return err
		}
		h := logHost(target)
		if h == "" {
			continue
		}
		if who[ip] == nil {
			who[ip] = c.st.IP(ip)
		}
		if v := who[ip].Verdict; v == "attack" || v == "watch" {
			continue
		}
		x := m[h]
		if x == nil {
			x = &site{host: h, first: a}
			m[h] = x
		}
		x.n, x.first, x.last = x.n+n, min(x.first, a), max(x.last, b)
		if who[ip].Trusted {
			x.trusted += n
		}
		if n > x.top {
			x.top, x.agent = n, agent
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	var found []*site
	for _, x := range m {
		if x.trusted >= 3 || x.n >= 20 && x.last-x.first >= 24*3600000 {
			found = append(found, x)
		}
	}
	slices.SortFunc(found, func(a, b *site) int {
		return cmp.Or(cmp.Compare(b.trusted, a.trusted), cmp.Compare(b.n, a.n), cmp.Compare(a.host, b.host))
	})

	old, err := c.st.certs(`WHERE manual=0 AND off=0 AND seen<?`, now.Add(-certMemory).UnixMilli())
	if err != nil {
		return err
	}
	for _, x := range old {
		if err := c.remove(x.Addr); err != nil {
			return err
		}
	}
	for _, x := range found { // znane domeny odświeżamy zawsze, nowe tylko do limitu
		if _, err := c.st.db.Exec(`INSERT INTO certs(addr,agent,seen) SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM certs WHERE addr=?1) OR (SELECT COUNT(*) FROM certs WHERE manual=0 AND off=0)<?4
			ON CONFLICT(addr) DO UPDATE SET agent=excluded.agent,seen=excluded.seen`, net.JoinHostPort(x.host, "443"), x.agent, x.last, certMax); err != nil {
			return err
		}
	}
	return nil
}

func (c *Certs) remove(addr string) error {
	if _, err := c.st.db.Exec(`DELETE FROM certs WHERE addr=?`, addr); err != nil {
		return err
	}
	return c.st.closeCertAlerts(addr, "")
}

// certAddr czyta adres wpisany przez admina: host, host:port albo cały link.
func certAddr(s string) (string, error) {
	bad := errors.New("podaj nazwę strony, np. blog.example.com albo nas.example.com:5001")
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		return "", bad
	}
	if !strings.Contains(s, "://") {
		if a, err := netip.ParseAddr(s); err == nil && a.Is6() {
			s = "[" + s + "]"
		}
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", bad
	}
	host, port := u.Hostname(), orHost(u.Port(), "443")
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", errors.New("port to liczba od 1 do 65535")
	} else {
		port = strconv.Itoa(n)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return "", bad
		}
		return net.JoinHostPort(a.Unmap().String(), port), nil
	}
	host, err = idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || cleanDomain(host+".x") == "" { // krótka nazwa, np. nas, też jest dobra
		return "", bad
	}
	return net.JoinHostPort(strings.ToLower(host), port), nil
}

var errCertDemo = errors.New("w trybie demo Portier nie łączy się ze stronami")

func (c *Certs) one(addr string) (*Cert, error) {
	l, err := c.st.certs(`WHERE addr=?`, addr)
	if err == nil && len(l) == 0 {
		err = errors.New("tej domeny nie ma już na liście")
	}
	if err != nil {
		return nil, err
	}
	return l[0], nil
}

// Add dodaje adres albo zdejmuje ograniczenia z domeny znalezionej w logach
// i od razu ją sprawdza, żeby admin zobaczył, czy adres jest dobry.
func (c *Certs) Add(raw string) (*Cert, error) {
	addr, err := certAddr(raw)
	if err != nil {
		return nil, err
	}
	if c.demo {
		return nil, errCertDemo
	}
	r, err := c.st.db.Exec(`INSERT INTO certs(addr,manual) SELECT ?1,1 WHERE EXISTS(SELECT 1 FROM certs WHERE addr=?1) OR (SELECT COUNT(*) FROM certs WHERE manual=1)<?2
		ON CONFLICT(addr) DO UPDATE SET manual=1,off=0`, addr, certMax)
	if err != nil {
		return nil, err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return nil, fmt.Errorf("można dodać najwyżej %d adresów", certMax)
	}
	return c.Check(addr)
}

func (c *Certs) Check(addr string) (*Cert, error) {
	x, err := c.one(addr)
	if err != nil {
		return nil, err
	}
	if c.demo {
		return nil, errCertDemo
	}
	if x.Off {
		return nil, errors.New("najpierw włącz sprawdzanie tej domeny")
	}
	return x, c.check(x)
}

func (c *Certs) SetOff(addr string, off bool) error {
	if _, err := c.st.db.Exec(`UPDATE certs SET off=? WHERE addr=?`, off, addr); err != nil || !off {
		return err
	}
	return c.st.closeCertAlerts(addr, "")
}

// Delete usuwa adres dodany ręcznie. Domeny z logów i tak by wróciły, więc je
// można tylko wyłączyć.
func (c *Certs) Delete(addr string) error {
	x, err := c.one(addr)
	if err != nil {
		return err
	}
	if x.Seen > 0 {
		_, err = c.st.db.Exec(`UPDATE certs SET manual=0 WHERE addr=?`, addr)
		return err
	}
	return c.remove(addr)
}

func (c *Certs) routes(api func(string, func(*http.Request) (any, error)), admin func(string, func(*http.Request, *Session) (any, error))) {
	api("GET /api/certs", func(*http.Request) (any, error) { return c.list() })
	admin("POST /api/certs", func(r *http.Request, _ *Session) (any, error) {
		var in struct{ Addr string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return c.Add(in.Addr)
	})
	admin("PATCH /api/certs", func(r *http.Request, _ *Session) (any, error) {
		var in struct {
			Addr string
			Off  bool
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return "ok", c.SetOff(in.Addr, in.Off)
	})
	admin("DELETE /api/certs", func(r *http.Request, _ *Session) (any, error) { return "ok", c.Delete(r.URL.Query().Get("addr")) })
	admin("POST /api/certs/check", func(r *http.Request, _ *Session) (any, error) {
		var in struct{ Addr string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Addr != "" {
			return c.Check(in.Addr)
		}
		if c.demo {
			return nil, errCertDemo
		}
		// wiele domen może trwać dłużej, niż czeka proxy przed panelem
		done := make(chan error, 1)
		go func() {
			err := c.run(true)
			if err != nil {
				log.Println("certyfikaty:", err)
			}
			done <- err
		}()
		select {
		case err := <-done:
			return map[string]bool{"done": true}, err
		case <-time.After(20 * time.Second):
			return map[string]bool{"done": false}, nil
		}
	})
}

func (c *Certs) demoData(now time.Time) error {
	day := 24 * time.Hour
	le := "Let's Encrypt (R12)"
	for _, x := range []struct {
		addr, agent, issuer string
		manual, off         bool
		left, life          time.Duration
		names               []string
		trust, err          string
	}{
		{"nextcloud.example.com:443", "serwer-www", le, false, false, 6*day + 5*time.Hour, 90 * day, []string{"nextcloud.example.com"}, "", ""},
		{"blog.example.com:443", "serwer-www", le, false, false, 71 * day, 90 * day, []string{"blog.example.com", "www.blog.example.com"}, "", ""},
		{"immich.example.com:443", "serwer-www", le, false, false, 48 * day, 90 * day, []string{"immich.example.com"}, "", ""},
		{"plex.example.com:443", "serwer-www", le, false, false, 48 * day, 90 * day, []string{"plex.example.com"}, "", ""},
		{"overseerr.example.com:443", "serwer-www", "", false, true, 0, 0, nil, "", ""},
		{"outline.example.com:443", "serwer-www", "", false, false, 0, 0, nil, "", certErr(errNoTLS, "443")},
		{"nas.example.com:5001", "", "NAS", true, false, 2900 * day, 3650 * day, []string{"nas.example.com"}, "self", ""},
	} {
		i := certInfo{Checked: now.Add(-3 * time.Hour).UnixMilli(), Issuer: x.issuer, Names: x.names, Trust: x.trust, Err: x.err}
		if x.issuer != "" {
			fp := sha256.Sum256([]byte(x.addr))
			i.Got, i.To, i.From, i.FP, i.Match, i.Matched, i.IP = i.Checked, now.Add(x.left).UnixMilli(), now.Add(x.left-x.life).UnixMilli(), hex.EncodeToString(fp[:]), true, true, "192.168.1.5"
		}
		b, err := json.Marshal(i)
		if err != nil {
			return err
		}
		seen := int64(0)
		if !x.manual {
			seen = now.Add(-10 * time.Minute).UnixMilli()
		}
		if _, err := c.st.db.Exec(`INSERT OR REPLACE INTO certs VALUES(?,?,?,?,?,?)`, x.addr, x.manual, x.off, x.agent, seen, string(b)); err != nil {
			return err
		}
	}
	l, err := c.st.certs("")
	for _, x := range l {
		err = errors.Join(err, c.st.certAlert(x, now))
	}
	return err
}
