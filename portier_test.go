package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/pquerna/otp/totp"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var tNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func parse1(p *Parser, src, line string) (*Event, string) {
	return p.Parse("t", &Batch{Source: src, Name: "Kontener app"}, Line{S: line}, 3600, tNow)
}

func TestFormats(t *testing.T) {
	for _, c := range []struct{ name, src, line, kind, ip, user, outcome, target, tag string }{
		{"npm", "file", `[27/Dec/2026:08:17:00 +0100] - 200 200 - GET https immich.example.com "/api/assets" [Client 203.0.113.9] [Length 12] [Gzip -] [Sent-to 192.168.1.5] "Mozilla" "-"`, "web", "203.0.113.9", "", "", "immich.example.com", ""},
		{"npm atak", "file", `[27/Dec/2026:08:17:00 +0100] - - 404 - GET https a.pl "/.env" [Client 2001:db8::7] [Length 12] [Gzip -] [Sent-to x] "curl" "-"`, "web", "2001:db8::7", "", "", "a.pl", "secrets"},
		{"npm logowanie", "file", `[27/Dec/2026:08:17:00 +0100] - 401 401 - POST https immich.example.com "/api/auth/login" [Client 203.0.113.9] [Length 12] [Gzip -] [Sent-to x] "M" "-"`, "login", "203.0.113.9", "", "fail", "immich.example.com", ""},
		{"combined", "file", `203.0.113.9 - jan [27/Dec/2026:08:17:00 +0100] "GET /a?x=%27%20or%201=1 HTTP/1.1" 200 5 "-" "Mozilla \"x\""`, "web", "203.0.113.9", "jan", "", "", "sqli"},
		{"combined śmieci", "file", `203.0.113.9 - - [27/Dec/2026:08:17:00 +0100] "\x16\x03\x01" 400 157 "-" "-"`, "web", "203.0.113.9", "", "", "", ""},
		{"caddy", "file", `{"level":"info","ts":1798360000.5,"request":{"remote_ip":"203.0.113.9","method":"GET","host":"x.pl","uri":"/","headers":{"User-Agent":["Moz"]}},"status":200}`, "web", "203.0.113.9", "", "", "x.pl", ""},
		{"traefik", "file", `{"ClientHost":"203.0.113.9","RequestHost":"x.pl","RequestPath":"/wp-login.php","RequestMethod":"GET","DownstreamStatus":404,"StartUTC":"2026-12-27T10:00:00Z"}`, "web", "203.0.113.9", "", "", "x.pl", "wordpress"},
		{"ssh ok", "auth", `Dec 27 08:17:00 srv sshd[12]: Accepted publickey for adam from 192.168.1.4 port 5022 ssh2: ED25519 SHA256:abc`, "login", "192.168.1.4", "adam", "ok", "", ""},
		{"ssh fail", "auth", `2026-12-27T08:17:00.123456+01:00 srv sshd-session[13]: Failed password for root from 203.0.113.9 port 5022 ssh2`, "login", "203.0.113.9", "root", "fail", "", ""},
		{"ssh podstęp", "auth", `Dec 27 08:17:00 srv sshd[14]: Invalid user x from 1.1.1.1 port 1 from 203.0.113.9 port 5022`, "login", "203.0.113.9", "x from 1.1.1.1 port 1", "fail", "", "no_user"},
		{"sudo", "auth", `Dec 27 08:17:00 srv sudo:    adam : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update`, "sudo", "", "adam", "ok", "root", ""},
		{"rdp", "winevent", `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>21</EventID><TimeCreated SystemTime='2026-12-27T07:17:00.1234567Z'/><Channel>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</Channel></System><UserData><EventXML xmlns='Event_NS'><User>serwer-win\adam</User><SessionID>2</SessionID><Address>192.168.1.4</Address></EventXML></UserData></Event>`, "login", "192.168.1.4", `serwer-win\adam`, "ok", "", ""},
		{"rdp fail", "winevent", `<Event xmlns='x'><System><EventID>4625</EventID><TimeCreated SystemTime='2026-12-27T07:17:00Z'/><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='TargetDomainName'></Data><Data Name='SubStatus'>0xc000006a</Data><Data Name='LogonType'>3</Data><Data Name='IpAddress'>203.0.113.9</Data></EventData></Event>`, "login", "203.0.113.9", "admin", "fail", "", "bad_password"},
		{"win ssh", "winevent", `<Event xmlns='x'><System><EventID>4</EventID><TimeCreated SystemTime='2026-12-27T07:17:00Z'/><Channel>OpenSSH/Operational</Channel></System><EventData><Data Name='process'>sshd</Data><Data Name='payload'>Accepted password for adam from 192.168.1.4 port 1 ssh2</Data></EventData></Event>`, "login", "192.168.1.4", "adam", "ok", "", ""},
		{"unifi", "syslog", `<14>Dec 27 08:17:00 UDM CEF:0|Ubiquiti|UniFi Network|9.4.1|544|Admin Accessed UniFi Network|1|UNIFIcategory=System UNIFIsubCategory=Admin UNIFIadmin=Adam K src=192.168.1.4 msg=Adam K accessed UniFi Network.`, "login", "192.168.1.4", "Adam K", "ok", "UniFi Network", ""},
		{"zapora", "syslog", `<4>Dec 27 08:17:00 UDM kernel: [WAN_LOCAL-D-30000] DESCR="block" IN=eth8 OUT= MAC=aa SRC=203.0.113.9 DST=192.168.1.1 LEN=40 PROTO=TCP SPT=1 DPT=23`, "net", "203.0.113.9", "", "fail", "192.168.1.1", "fw_block"},
		{"keycloak", "container", `2026-12-27 07:17:00,1 WARN  [org.keycloak.events] (executor-thread-1) type="LOGIN_ERROR", realmId="x", clientId="outline", userId="null", ipAddress="203.0.113.9", error="invalid_user_credentials", username="adam"`, "login", "203.0.113.9", "adam", "fail", "", "auto"},
		{"nextcloud", "file", `{"reqId":"a","remoteAddr":"203.0.113.9","user":"--","message":"Login failed: 'adam' (Remote IP: 203.0.113.9)"}`, "login", "203.0.113.9", "adam", "fail", "", "auto"},
		{"guacamole", "container", `07:17:00.1 [http-nio] INFO  o.a.g.r.auth.AuthenticationService - User "adam" successfully authenticated from 192.168.1.4.`, "login", "192.168.1.4", "adam", "ok", "", "auto"},
		{"vaultwarden", "container", `[ERROR] Username or password is incorrect. Try again. IP: 203.0.113.9. Username: a@b.pl.`, "login", "203.0.113.9", "a@b.pl", "fail", "", "auto"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := parse1(NewParser(), c.src, c.line)
			if e == nil {
				t.Fatalf("nic nie rozpoznano (format %q)", f)
			}
			got := []string{e.Kind, e.IP, e.User, e.Outcome, e.Target, e.Tag}
			want := []string{c.kind, c.ip, c.user, c.outcome, c.target, c.tag}
			if strings.Join(got, "|") != strings.Join(want, "|") {
				t.Fatalf("\n jest %v\n ma   %v", got, want)
			}
			if e.Text == "" || e.Ts == 0 {
				t.Fatal("brak opisu lub czasu")
			}
		})
	}
}

func TestIgnored(t *testing.T) {
	for _, l := range []string{"zwykła linia", "server started on 0.0.0.0:80", "GET http://10.0.0.1/ took 5ms", "auth module loaded successfully"} {
		if e, _ := parse1(NewParser(), "container", l); e != nil {
			t.Errorf("%q → %+v", l, e)
		}
	}
}

func TestSSHCountsOnce(t *testing.T) {
	p, n := NewParser(), 0
	for _, l := range []string{"Invalid user bob from 203.0.113.9 port 5", "Failed password for invalid user bob from 203.0.113.9 port 5 ssh2", "Connection closed by invalid user bob 203.0.113.9 port 5 [preauth]"} {
		if e, _ := parse1(p, "auth", "Dec 27 08:17:00 srv sshd[77]: "+l); e != nil {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("policzono %d razy", n)
	}
}

func TestTimezone(t *testing.T) {
	e, _ := parse1(NewParser(), "auth", "Dec 27 08:17:00 srv sshd[1]: Failed password for root from 203.0.113.9 port 5 ssh2")
	if got := time.UnixMilli(e.Ts).UTC().Format("2006-01-02 15:04"); got != "2026-12-27 07:17" {
		t.Fatal(got)
	}
}

func testStore(t *testing.T) *Store {
	d := t.TempDir()
	b, err := OpenBook(filepath.Join(d, "a.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(filepath.Join(d, "p.db"), b, &GeoDB{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.db.Close() })
	return s
}

func send(t *testing.T, s *Store, lines ...string) {
	t.Helper()
	b := Batch{Source: "auth", Name: "x"}
	for _, l := range lines {
		b.Lines = append(b.Lines, Line{S: time.Now().Format(time.RFC3339) + " srv sshd[" + randHex(3) + "]: " + l})
	}
	// pid musi być liczbą
	for i := range b.Lines {
		b.Lines[i].S = strings.Replace(b.Lines[i].S, "sshd["+b.Lines[i].S[strings.Index(b.Lines[i].S, "[")+1:strings.Index(b.Lines[i].S, "]")]+"]", "sshd", 1)
	}
	if err := s.Ingest(&Payload{Agent: "srv", Batches: []Batch{b}}); err != nil {
		t.Fatal(err)
	}
}

func TestAlerts(t *testing.T) {
	s := testStore(t)
	for i := 0; i < 25; i++ {
		send(t, s, "Failed password for root from 203.0.113.9 port 5 ssh2")
	}
	if v := s.IP("203.0.113.9"); v.Verdict != "attack" || v.LoginFail != 25 {
		t.Fatalf("%+v", v)
	}
	send(t, s, "Accepted password for root from 203.0.113.9 port 5 ssh2", "Accepted password for bob from 203.0.113.50 port 5 ssh2")
	a, err := s.Alerts()
	if err != nil || len(a) != 2 || a[0].Sev != 3 || a[1].Sev != 2 {
		t.Fatalf("%v %+v", err, a)
	}
	// zaufanie adresowi ucisza alarm i zmienia ocenę
	if err := s.book.Put(Address{IP: "203.0.113.50", Name: "Dom", Trusted: true}); err != nil {
		t.Fatal(err)
	}
	if a, _ = s.Alerts(); len(a) != 1 {
		t.Fatalf("%+v", a)
	}
	if v := s.IP("203.0.113.50"); v.Verdict != "known" || v.Name != "Dom" {
		t.Fatalf("%+v", v)
	}
	if err := s.Flush(24 * time.Hour); err != nil {
		t.Fatal(err)
	}
}

func TestOutboundToAttacker(t *testing.T) {
	s := testStore(t)
	for i := 0; i < 25; i++ {
		send(t, s, "Failed password for root from 203.0.113.9 port 5 ssh2")
	}
	if err := s.Ingest(&Payload{Agent: "srv", HasConn: true, Conns: []Conn{{Dir: "out", Proc: "sh", IP: "203.0.113.9", Port: 4444, Open: 1}}}); err != nil {
		t.Fatal(err)
	}
	a, _ := s.Alerts()
	if len(a) != 1 || !strings.Contains(a[0].Title, "serwer łączy się") {
		t.Fatalf("%+v", a)
	}
}

func TestBook(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.yaml")
	b, _ := OpenBook(p)
	for _, a := range []Address{{IP: "192.168.1.0/24", Name: "LAN", Trusted: true}, {IP: "192.168.1.7", Name: "NAS"}} {
		if err := b.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if b.Put(Address{IP: "bzdura", Name: "x"}) == nil {
		t.Fatal("przyjęto zły adres")
	}
	b, err := OpenBook(p)
	if err != nil {
		t.Fatal(err)
	}
	if n, tr, _ := b.Find("192.168.1.7"); n != "NAS" || tr {
		t.Fatal(n, tr)
	}
	if n, tr, _ := b.Find("192.168.1.9"); n != "LAN" || !tr {
		t.Fatal(n, tr)
	}
	b.SetAuto("192.168.1.9", "Telefon")
	if n, _, _ := b.Find("192.168.1.9"); n != "Telefon" {
		t.Fatal(n)
	}
}

func TestWebCodes(t *testing.T) {
	s := testStore(t)
	b := Batch{Source: "file", Name: "npm"}
	for _, x := range []struct{ st, host string }{{"200", "a.pl"}, {"200", "a.pl"}, {"400", "a.pl"}, {"404", "b.pl"}, {"502", "b.pl"}} {
		b.Lines = append(b.Lines, Line{S: "[" + time.Now().Format("02/Jan/2006:15:04:05 -0700") + "] - - " + x.st + " - GET https " + x.host + ` "/x" [Client 203.0.113.9] [Length 1] [Gzip -] [Sent-to x] "M" "-"`})
	}
	if err := s.Ingest(&Payload{Agent: "srv", Batches: []Batch{b}}); err != nil {
		t.Fatal(err)
	}
	// logowanie SSH i zapora nie mają kodu HTTP
	send(t, s, "Failed password for root from 203.0.113.9 port 5 ssh2")
	srv := &Server{st: s}
	for q, want := range map[string]int{"": 5, "f=code:4xx": 2, "f=code:404": 1, "f=code:2xx&f=site:a.pl": 2, "f=code:5xx&f=site:a.pl": 0} {
		v, err := srv.web(httptest.NewRequest("GET", "/api/web?h=1&"+q, nil))
		if err != nil {
			t.Fatal(err)
		}
		reqs := v.(map[string]any)["requests"].([]*Event)
		if len(reqs) != want {
			t.Errorf("%q: %d żądań, miało być %d", q, len(reqs), want)
		}
		for _, e := range reqs {
			if e.Code == "" {
				t.Errorf("brak opisu kodu %d", e.Status)
			}
		}
	}
	c, err := s.codes("ip=?", "203.0.113.9")
	if err != nil || len(c) != 4 || c[0].Code != 200 || c[0].N != 2 {
		t.Fatalf("%v %+v", err, c)
	}
}

func panel(t *testing.T) (*Server, *httptest.Server) {
	s := testStore(t)
	a, err := NewAuth(s.db, false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: s, book: s.book, auth: a, token: "tajny", clients: map[chan []byte]bool{}}
	h := httptest.NewServer(srv.routes())
	t.Cleanup(h.Close)
	return srv, h
}

type browser struct {
	t *testing.T
	c *http.Client
	u string
}

func newBrowser(t *testing.T, u string) *browser {
	j, _ := cookiejar.New(nil)
	return &browser{t, &http.Client{Jar: j}, u}
}

func (b *browser) do(method, path, body string) (int, string) {
	b.t.Helper()
	rq, _ := http.NewRequest(method, b.u+path, strings.NewReader(body))
	rs, err := b.c.Do(rq)
	if err != nil {
		b.t.Fatal(err)
	}
	defer rs.Body.Close()
	x, _ := io.ReadAll(rs.Body)
	return rs.StatusCode, string(x)
}

func TestLoginMFARoles(t *testing.T) {
	t.Setenv("PORTIER_PASSWORD", "haslo-startowe")
	srv, h := panel(t)
	b := newBrowser(t, h.URL)
	want := func(b *browser, code int, method, path, body string) string {
		t.Helper()
		c, x := b.do(method, path, body)
		if c != code {
			t.Fatalf("%s %s: %d zamiast %d: %s", method, path, c, code, x)
		}
		return x
	}
	want(b, 401, "GET", "/api/state", "")
	want(b, 403, "POST", "/api/login", `{"user":"admin","password":"zle"}`)
	if x := want(b, 200, "POST", "/api/login", `{"user":"Admin","password":"haslo-startowe"}`); !strings.Contains(x, "setup") {
		t.Fatal(x)
	}
	// samo hasło nie wystarcza: do czasu ustawienia MFA nic nie widać
	want(b, 403, "GET", "/api/state", "")
	want(b, 403, "GET", "/api/users", "")
	want(b, 403, "POST", "/api/password", `{"old":"haslo-startowe","new":"inne-dlugie-haslo"}`)
	want(b, 401, "GET", "/api/stream", "")
	var q struct{ Secret string }
	json.Unmarshal([]byte(want(b, 200, "POST", "/api/mfa/start", "")), &q)
	want(b, 400, "POST", "/api/mfa/enable", `{"code":"000000"}`)
	code, _ := totp.GenerateCode(q.Secret, time.Now())
	want(b, 200, "POST", "/api/mfa/enable", `{"code":"`+code+`"}`)
	want(b, 200, "GET", "/api/state", "")
	want(b, 400, "POST", "/api/mfa/start", "") // włączonego MFA nie da się podmienić

	c := newBrowser(t, h.URL)
	if x := want(c, 200, "POST", "/api/login", `{"user":"admin","password":"haslo-startowe"}`); !strings.Contains(x, "code") {
		t.Fatal(x)
	}
	want(c, 401, "GET", "/api/state", "")
	want(c, 403, "POST", "/api/login", `{"user":"admin","password":"haslo-startowe","code":"`+code+`"}`) // kod już zużyty
	next, _ := totp.GenerateCode(q.Secret, time.Now().Add(30*time.Second))
	want(c, 200, "POST", "/api/login", `{"user":"admin","password":"haslo-startowe","code":"`+next+`"}`)
	want(c, 200, "GET", "/api/state", "")

	// podgląd widzi, ale nie zmienia i nie zna tokenu agentów
	want(b, 400, "POST", "/api/users", `{"name":"ola","password":"krotkie","role":"podglad"}`)
	want(b, 200, "POST", "/api/users", `{"name":"ola","password":"dlugie-haslo-oli","role":"podglad"}`)
	if _, err := srv.st.db.Exec(`UPDATE users SET totp_on=0 WHERE name='ola'`); err != nil {
		t.Fatal(err)
	}
	srv.auth.mfa = false
	v := newBrowser(t, h.URL)
	want(v, 200, "POST", "/api/login", `{"user":"ola","password":"dlugie-haslo-oli"}`)
	want(v, 200, "GET", "/api/state", "")
	for _, x := range []*browser{v, b} {
		if x := want(x, 200, "GET", "/api/sources", ""); strings.Contains(x, "tajny") {
			t.Fatal("wspólny token nie powinien wychodzić z serwera")
		}
	}
	want(v, 403, "GET", "/api/backup", "")
	want(v, 403, "GET", "/api/tile", "")
	want(v, 403, "POST", "/api/tokens", `{"name":"SRV"}`)
	for _, x := range [][3]string{{"PUT", "/api/addresses", `{"ip":"1.1.1.1","name":"x"}`}, {"DELETE", "/api/addresses?ip=1.1.1.1", ""}, {"POST", "/api/ack?id=all", ""}, {"GET", "/api/users", ""}, {"POST", "/api/users", "{}"}, {"PATCH", "/api/users", `{"name":"ola","action":"role","value":"admin"}`}} {
		want(v, 403, x[0], x[1], x[2])
	}
	want(b, 400, "PATCH", "/api/users", `{"name":"admin","action":"delete"}`) // ostatni admin
	want(b, 200, "GET", "/api/state", "")
	want(b, 200, "PATCH", "/api/users", `{"name":"ola","action":"delete"}`)
	want(v, 401, "GET", "/api/state", "")

	// żądanie z cudzej strony
	rq, _ := http.NewRequest("POST", h.URL+"/api/ack?id=all", nil)
	rq.Header.Set("Origin", "https://zly.example")
	if rs, _ := b.c.Do(rq); rs.StatusCode != 403 {
		t.Fatal(rs.StatusCode)
	}
	// zgadywanie
	g := newBrowser(t, h.URL)
	last := 0
	for i := 0; i < 11; i++ {
		last, _ = g.do("POST", "/api/login", `{"user":"nikt","password":"x"}`)
	}
	if last != 429 {
		t.Fatal(last)
	}
}

// Udawany Keycloak: role tylko w access tokenie, tak jak domyślnie w prawdziwym.
func TestOIDC(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	b64 := base64.RawURLEncoding.EncodeToString
	var iss *httptest.Server
	role, nonce, challenge := "portier-podglad", "", ""
	sign := func(c map[string]any) string {
		c["iss"], c["sub"], c["exp"], c["iat"] = iss.URL, "u1", time.Now().Add(time.Hour).Unix(), time.Now().Unix()
		p, _ := json.Marshal(c)
		m := b64([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + b64(p)
		d := sha256.Sum256([]byte(m))
		sg, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
		return m + "." + b64(sg)
	}
	mux := http.NewServeMux()
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"issuer": iss.URL, "authorization_endpoint": iss.URL + "/auth", "token_endpoint": iss.URL + "/token", "jwks_uri": iss.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "k", "alg": "RS256", "use": "sig", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		nonce, challenge = q.Get("nonce"), q.Get("code_challenge")
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=c&state="+url.QueryEscape(q.Get("state")), 302)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		d := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if b64(d[:]) != challenge {
			w.WriteHeader(400)
			return
		}
		js(w, map[string]any{"token_type": "Bearer", "access_token": sign(map[string]any{"aud": "account", "realm_access": map[string]any{"roles": []string{role}}}),
			"id_token": sign(map[string]any{"aud": "portier", "nonce": nonce, "preferred_username": "adam"})})
	})
	iss = httptest.NewServer(mux)
	defer iss.Close()
	t.Setenv("OIDC_ISSUER", iss.URL)
	t.Setenv("OIDC_CLIENT_ID", "portier")
	t.Setenv("PORTIER_PUBLIC_URL", "http://tymczasowy")
	srv, h := panel(t)
	srv.auth.oidcCfg.RedirectURL = h.URL + "/auth/callback"

	b := newBrowser(t, h.URL)
	b.do("GET", "/auth/start", "")
	if _, x := b.do("GET", "/api/me", ""); !strings.Contains(x, `"role":"podglad"`) || !strings.Contains(x, `"adam"`) {
		t.Fatal(x)
	}
	role = "portier-admin"
	b.do("GET", "/auth/start", "")
	if c, x := b.do("GET", "/api/users", ""); c != 200 {
		t.Fatal(c, x)
	}
	role = "inna"
	n := newBrowser(t, h.URL)
	n.do("GET", "/auth/start", "")
	if c, _ := n.do("GET", "/api/me", ""); c != 401 {
		t.Fatal("wpuszczono bez roli", c)
	}
	// podstawiona odpowiedź bez rozpoczętego logowania
	f := newBrowser(t, h.URL)
	f.do("GET", "/auth/callback?code=c&state=x", "")
	if c, _ := f.do("GET", "/api/me", ""); c != 401 {
		t.Fatal(c)
	}
}

func ipv4(src, dst string, proto byte, sp, dp uint16, data []byte) []byte {
	hl := 8
	if proto == 6 {
		hl = 20
	}
	b := make([]byte, 20+hl, 20+hl+len(data))
	b[0], b[9] = 0x45, proto
	binary.BigEndian.PutUint16(b[2:], uint16(20+hl+len(data)))
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sp)
	binary.BigEndian.PutUint16(b[22:], dp)
	if proto == 6 {
		b[32] = 5 << 4
	}
	return append(b, data...)
}

func TestMeter(t *testing.T) {
	// prawdziwy ClientHello z biblioteki standardowej
	c1, c2 := net.Pipe()
	go tls.Client(c1, &tls.Config{ServerName: "video.example.com"}).Handshake()
	hello := make([]byte, 4096)
	n, _ := c2.Read(hello)
	c2.Close()

	m := NewMeter()
	m.iface = "eth0"
	m.setOwn([]string{"192.168.1.5"})
	m.packet(ipv4("192.168.1.5", "203.0.113.9", 6, 50000, 443, hello[:n]))
	m.packet(ipv4("203.0.113.9", "192.168.1.5", 6, 443, 50000, make([]byte, 960)))
	m.packet(ipv4("198.51.100.4", "192.168.1.5", 6, 41000, 22, make([]byte, 60)))
	q := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("Blog.example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("cdn.example."), Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 50}}}}}
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m.packet(ipv4("192.168.1.1", "192.168.1.9", 17, 53, 40000, raw))
	for i := range hello[:n] { // ucięte i uszkodzone pakiety nie mogą wywrócić agenta
		m2 := NewMeter()
		p := ipv4("192.168.1.5", "203.0.113.9", 6, 50000, 443, hello[:n])
		m2.packet(p[:i])
		p[40+i] ^= 0xff
		m2.packet(p)
	}
	s := m.sample(m.since.Add(3 * time.Second))
	if s.Names["203.0.113.9"] != "video.example.com" || s.Names["203.0.113.50"] != "blog.example.org" {
		t.Fatalf("%v", s.Names)
	}
	if s.Down != 1000+100 || s.Up != int64(n+40) {
		t.Fatalf("down %d up %d", s.Down, s.Up)
	}
	var web, ssh NetFlow
	for _, f := range s.Flows {
		switch f.Port {
		case 443:
			web = f
		case 22:
			ssh = f
		}
	}
	if web.In != "192.168.1.5" || web.Served || web.Down != 1000 || !ssh.Served || ssh.Out != "198.51.100.4" || ssh.Down != 100 {
		t.Fatalf("%+v %+v", web, ssh)
	}
	st := testStore(t)
	for i := 0; i < 2; i++ {
		if err := st.Ingest(&Payload{Agent: "srv", Net: s}); err != nil {
			t.Fatal(err)
		}
		if err := st.net.Save(st, 0); err != nil {
			t.Fatal(err)
		}
	}
	srv := &Server{st: st, book: st.book}
	u, err := srv.usage(0)
	if err != nil || len(u) == 0 || u[0].IP != "192.168.1.5" || u[0].Down != 2200 {
		t.Fatalf("%v %+v", err, u)
	}
	get := func(q string) map[string]any {
		t.Helper()
		v, err := srv.paths(httptest.NewRequest("GET", "/api/paths?agent=srv&h=1&"+q, nil))
		if err != nil {
			t.Fatal(err)
		}
		return v.(map[string]any)
	}
	for _, q := range []string{"", "by=country", "by=site", "live=1"} {
		d := get(q)
		in, out, mid := 0.0, 0.0, 0.0
		for _, x := range d["sources"].([]*pathNode) {
			in += x.V
		}
		for _, x := range d["dests"].([]*pathNode) {
			out += x.V
		}
		for _, x := range d["links"].([]*pathLink) {
			mid += x.V
		}
		if tot := d["total"].(float64); tot <= 0 || math.Abs(in-tot) > 1 || math.Abs(out-tot) > 1 || math.Abs(mid-tot) > 1 {
			t.Fatalf("%q: sumy się nie zgadzają: %v %v %v %v", q, in, out, mid, tot)
		}
	}
	d := get("src=198.51.100.4") // ktoś z zewnątrz łączy się do nas: my jesteśmy celem
	if x := d["dests"].([]*pathNode); len(x) != 1 || x[0].ID != "192.168.1.5" || x[0].V != 200 {
		t.Fatalf("%+v", x)
	}
	if x := get("by=site&src=192.168.1.5")["dests"].([]*pathNode); len(x) != 1 || x[0].ID != "example.com" {
		t.Fatalf("%+v", x[0])
	}
	// drugi agent widzący to samo nie podwaja zużycia
	if err := st.Ingest(&Payload{Agent: "lustro", Net: s}); err != nil {
		t.Fatal(err)
	}
	if err := st.net.Save(st, 0); err != nil {
		t.Fatal(err)
	}
	if u, _ := srv.usage(0); u[0].Down != 2200 {
		t.Fatalf("%+v", u)
	}
	many := &NetSample{Iface: "x", Secs: 1}
	for i := 0; i < 200; i++ {
		many.Flows = append(many.Flows, NetFlow{In: fmt.Sprintf("10.0.0.%d", i%50+1), Out: fmt.Sprintf("203.0.113.%d", i+1), Port: 443, Down: int64(i + 1)})
	}
	st.net.Add("srv", many, time.Now())
	if d := get("live=1"); len(d["sources"].([]*pathNode)) != pathSrcs || len(d["dests"].([]*pathNode)) != pathDests {
		t.Fatal("brak grupowania w Pozostałe")
	}
	v, err := srv.netState(httptest.NewRequest("GET", "/api/net?agent=srv", nil))
	if err != nil || v.(map[string]any)["agent"] != "srv" {
		t.Fatalf("%v %+v", err, v)
	}
}

func be(n int, v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b[8-n:]
}

// ipfix składa pakiet IPFIX: opcjonalny szablon i rekordy danych.
func ipfix(tpl bool, recs ...[]byte) []byte {
	var sets []byte
	set := func(id uint64, body []byte) {
		sets = append(append(append(sets, be(2, id)...), be(2, uint64(len(body)+4))...), body...)
	}
	if tpl {
		t := append(be(2, 256), be(2, 9)...)
		for _, f := range [][2]uint64{{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {1, 8}, {152, 8}, {153, 8}, {226, 4}} {
			t = append(append(t, be(2, f[0])...), be(2, f[1])...)
		}
		set(2, t)
	}
	set(256, bytes.Join(recs, nil))
	h := append(append(be(2, 10), be(2, uint64(16+len(sets)))...), make([]byte, 12)...)
	return append(h, sets...)
}

func nfRec(src, dst string, sp, dp, size, ms uint64, nat string) []byte {
	a, b, c := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4(), netip.MustParseAddr(nat).As4()
	return bytes.Join([][]byte{a[:], b[:], be(2, sp), be(2, dp), {6}, be(8, size), be(8, 1000000), be(8, 1000000+ms), c[:]}, nil)
}

func TestNetFlow(t *testing.T) {
	st := testStore(t)
	n := &NetFlowIn{exp: map[string]*exporter{}}
	now := time.Now()
	down := nfRec("203.0.113.9", "192.168.1.4", 443, 50000, 100000, 30000, "0.0.0.0") // 100 kB w 30 s
	n.packet("192.168.1.1", ipfix(false, down), now)
	if e := n.exp["192.168.1.1"]; e.records != 0 || !strings.Contains(e.err, "czekam") {
		t.Fatalf("bez szablonu: %+v", e)
	}
	n.packet("192.168.1.1", ipfix(true, down,
		nfRec("203.0.113.9", "198.51.100.1", 443, 50000, 100000, 30000, "192.168.1.4"), // to samo od strony WAN, z NAT
		nfRec("203.0.113.9", "198.51.100.1", 443, 50000, 100000, 30000, "0.0.0.0"),     // to samo bez informacji o NAT
		nfRec("192.168.1.4", "203.0.113.9", 50000, 443, 5000, 30000, "0.0.0.0"),
		nfRec("198.51.100.4", "192.168.1.5", 41000, 22, 700, 0, "0.0.0.0")), now)
	e := n.exp["192.168.1.1"]
	if e.records != 3 {
		t.Fatalf("policzono %d rozmów, miały być 3", e.records)
	}
	s := e.tick()
	if s.Down != 10000+700 || s.Up != 500 {
		t.Fatalf("pierwsze 3 s: %d %d", s.Down, s.Up)
	}
	for _, f := range s.Flows {
		if f.Port == 22 && (!f.Served || f.In != "192.168.1.5") || f.Port == 443 && (f.Served || f.In != "192.168.1.4" || f.Down != 10000) {
			t.Fatalf("%+v", f)
		}
	}
	total := s.Down + s.Up
	for i := 0; i < 20; i++ {
		x := e.tick()
		total += x.Down + x.Up
	}
	if total != 100000+5000+700 || len(e.pending) != 0 {
		t.Fatalf("zgubione bajty: %d", total)
	}
	n.flush(st, now)
	srv := &Server{st: st, book: st.book}
	st.net.Add("srv", &NetSample{Iface: "eth0", Secs: 3, Down: 1 << 40}, now)
	if v, _ := srv.netState(httptest.NewRequest("GET", "/api/net", nil)); v.(map[string]any)["agent"] != "192.168.1.1 (NetFlow)" {
		t.Fatalf("%+v", v)
	}
	good := ipfix(true, down)
	for i := range good { // śmieci z sieci
		n.packet("192.168.1.1", good[:i], now)
		x := append([]byte(nil), good...)
		x[i] ^= 0xff
		n.packet("192.168.1.1", x, now)
	}
	v5 := append(append(be(2, 5), be(2, 1)...), make([]byte, 20)...)
	r := make([]byte, 48)
	copy(r, []byte{192, 168, 1, 4, 203, 0, 113, 9})
	copy(r[20:], be(4, 900))
	copy(r[32:], append(be(2, 50000), be(2, 443)...))
	r[38] = 6
	n.packet("192.168.1.2", append(v5, r...), now)
	if s := n.exp["192.168.1.2"].tick(); s.Up != 900 || s.Iface != "NetFlow v5" {
		t.Fatalf("%+v", s)
	}
}

func TestRatingFadesAndManual(t *testing.T) {
	i := &IPInfo{Tags: map[string]int{}}
	day := int64(24 * 3600000)
	for n := 0; n < 25; n++ {
		i.weigh(wFail, 100*day)
	}
	for _, c := range []struct {
		days int64
		want string
	}{{0, "attack"}, {2, "watch"}, {6, "watch"}, {9, "normal"}} {
		if v := verdict(i, "", (100+c.days)*day); v != c.want {
			t.Errorf("po %d dniach %s (%d), miało być %s", c.days, v, score(i, (100+c.days)*day), c.want)
		}
	}
	i.weigh(wFail, 90*day) // zdarzenie doczytane z historii nie cofa zegara
	if i.WAt != 100*day || i.W[wFail] > 25.2 {
		t.Fatalf("%+v", i)
	}

	s := testStore(t)
	for n := 0; n < 25; n++ {
		send(t, s, "Failed password for root from 203.0.113.9 port 5 ssh2")
	}
	put := func(a Address) {
		t.Helper()
		if err := s.book.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	put(Address{IP: "203.0.113.9", Rating: "normal"})
	if v := s.IP("203.0.113.9"); v.Verdict != "normal" || !v.Manual || v.Score < 60 || v.Name != "" {
		t.Fatalf("%+v", v)
	}
	put(Address{IP: "203.0.113.0/24", Name: "Hosting", Rating: "attack"})
	if v := s.IP("203.0.113.77"); v.Verdict != "attack" || v.Name != "Hosting" {
		t.Fatalf("%+v", v)
	}
	if v := s.IP("203.0.113.9"); v.Verdict != "normal" || v.Name != "Hosting" { // dokładny wpis wygrywa, nazwa z sieci
		t.Fatalf("%+v", v)
	}
	b, err := OpenBook(s.book.path) // przeżywa restart
	if err != nil || b.Rating("203.0.113.9") != "normal" || b.Rating("203.0.113.77") != "attack" {
		t.Fatal(err)
	}
	if s.book.Put(Address{IP: "203.0.113.5"}) == nil || s.book.Put(Address{IP: "203.0.113.5", Rating: "zly"}) == nil {
		t.Fatal("przyjęto pusty lub błędny wpis")
	}
	send(t, s, "Accepted password for bob from 203.0.113.77 port 5 ssh2")
	if a, _ := s.Alerts(); len(a) != 1 || a[0].Sev != 3 {
		t.Fatalf("%+v", a)
	}
}

func TestOldDatabaseFades(t *testing.T) {
	i := &IPInfo{Tags: map[string]int{"secrets": 3}, LoginFail: 200, Last: time.Now().Add(-30 * 24 * time.Hour).UnixMilli()}
	i.adopt()
	if v := verdict(i, "", i.Last); v != "attack" {
		t.Fatal(v)
	}
	if v := verdict(i, "", time.Now().UnixMilli()); v != "normal" {
		t.Fatal(v)
	}
}

func TestWatch(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	s.started = now.Add(-time.Hour)
	if err := s.Ingest(&Payload{Agent: "SRV_1", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	s.silent(now)
	if a, _ := s.Alerts(); len(a) != 0 {
		t.Fatalf("%+v", a)
	}
	s.silent(now.Add(10 * time.Minute))
	s.silent(now.Add(11 * time.Minute)) // drugi raz nie dzwoni
	if a, _ := s.Alerts(); len(a) != 1 || !strings.Contains(a[0].Title, "SRV_1") {
		t.Fatalf("%+v", a)
	}
	s.silent(now) // wróciła
	if a, _ := s.Alerts(); len(a) != 0 {
		t.Fatalf("%+v", a)
	}

	hour := now.Truncate(time.Hour)
	ins := func(ip string, ago int, up int64) {
		if _, err := s.db.Exec(`INSERT INTO netflow VALUES(?,?,?,?,?,?,?,?,?)`, hour.Add(-time.Duration(ago)*time.Hour).UnixMilli(), "r", ip, "203.0.113.9", 443, 0, "", 0, up); err != nil {
			t.Fatal(err)
		}
	}
	for h := 1; h <= 60; h++ {
		ins("192.168.1.8", h, 1<<20)   // kamera: zwykle mało
		ins("192.168.1.9", h, 300<<20) // NAS: zawsze dużo
	}
	ins("192.168.1.8", 0, 900<<20)
	ins("192.168.1.9", 0, 900<<20)
	ins("192.168.1.10", 1, 1)
	ins("192.168.1.10", 0, 900<<20) // nowe urządzenie, brak porównania
	if err := s.book.Put(Address{IP: "192.168.1.0/24", Name: "Dom", Trusted: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.unusualUpload(now); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Alerts(); len(a) != 1 || a[0].IP != "192.168.1.8" { // mimo zaufania do sieci
		t.Fatalf("%+v", a)
	}

	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.Local)
	for d := 1; d <= 25; d++ {
		if _, err := s.db.Exec(`INSERT INTO events(ts,kind,outcome,user,service) VALUES(?,'login','ok','bob','ssh')`, at.Add(-time.Duration(d)*24*time.Hour).Add(12*time.Hour).UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	e := &Event{Ts: at.UnixMilli(), User: "bob", Service: "ssh"}
	if !s.oddHour(e, at) {
		t.Fatal("logowanie o 3 w nocy powinno dziwić")
	}
	e.Ts = at.Add(11 * time.Hour).UnixMilli()
	if s.oddHour(e, at.Add(11*time.Hour)) {
		t.Fatal("zwykła pora")
	}
	e.User, e.Ts = "nowy", at.UnixMilli()
	if s.oddHour(e, at) {
		t.Fatal("brak historii to nie powód do alarmu")
	}
}

func TestReport(t *testing.T) {
	d := func(h, m int) time.Time { return time.Date(2026, 12, 27, h, m, 0, 0, time.Local) }
	for _, c := range []struct {
		at   time.Time
		last string
		want bool
	}{{d(7, 59), "", false}, {d(8, 0), "", true}, {d(8, 1), "2026-12-27", false}, {d(8, 0), "2026-12-26", true}, {d(12, 0), "", false}} {
		if dueReport(c.at, 8, 0, c.last) != c.want {
			t.Errorf("%v %q", c.at, c.last)
		}
	}
	s := testStore(t)
	send(t, s, "Failed password for root from 203.0.113.9 port 5 ssh2", "Accepted password for bob from 192.168.1.4 port 5 ssh2")
	r, err := (&Server{st: s, book: s.book}).report(time.Now())
	if err != nil || !strings.Contains(r.text(), "bob przez SSH (192.168.1.4)") || !strings.Contains(r.text(), "1 nieudane logowanie") {
		t.Fatalf("%v %+v", err, r)
	}
	var got url.Values
	auth, status := "", 200
	n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, auth = r.URL.Query(), r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/strona":
			io.WriteString(w, "<html>")
		case r.URL.Path == "/dalej":
			http.Redirect(w, r, "/portier", 302)
		default:
			w.WriteHeader(status)
			io.WriteString(w, `{"id":"x"}`)
		}
	}))
	defer n.Close()
	nt, err := NewNtfy(s)
	if err != nil {
		t.Fatal(err)
	}
	if nt.Push("a", "b", 3) == nil {
		t.Fatal("wysłano donikąd")
	}
	for _, c := range []ntfyConfig{{URL: n.URL, Report: "08:00"}, {URL: n.URL + "/strona", Report: "08:00"}, {URL: n.URL + "/dalej", Report: "08:00"}, {URL: n.URL + "/portier", Report: "25:00"}} {
		if nt.Save(c, false) == nil {
			t.Fatalf("zapisano %+v", c)
		}
	}
	if err := nt.Save(ntfyConfig{URL: n.URL + "/portier", Token: "tk_1", Report: "07:30"}, false); err != nil || auth != "Bearer tk_1" {
		t.Fatal(err, auth)
	}
	if nt.Save(ntfyConfig{URL: n.URL + "/inny", Report: "07:30"}, false) == nil {
		t.Fatal("token poszedł pod nowy adres")
	}
	if err := nt.Save(ntfyConfig{URL: n.URL + "/portier", Report: "off"}, false); err != nil || auth != "Bearer tk_1" {
		t.Fatal(err, auth)
	}
	if err := nt.Push("Zażółć", "x", 3); err != nil || got.Get("title") != "Zażółć" {
		t.Fatal(err, got)
	}
	again, err := NewNtfy(s) // po restarcie
	if err != nil {
		t.Fatal(err)
	}
	if c, from := again.config(); from != "panel" || c.Report != "off" || c.Token != "tk_1" {
		t.Fatalf("%+v", c)
	}
	info, _ := json.Marshal(again.Info())
	if strings.Contains(string(info), "tk_1") {
		t.Fatal("token wyszedł z serwera")
	}
	if err := again.Save(ntfyConfig{URL: n.URL + "/portier", Report: "off"}, true); err != nil || auth != "" {
		t.Fatal(err, auth)
	}
	if err := again.Delete(); err != nil || again.Push("a", "b", 3) == nil {
		t.Fatal(err)
	}
}

func TestNewDevice(t *testing.T) {
	s := testStore(t)
	t0 := time.Now().Add(-48 * time.Hour)
	see := func(at time.Time, l ...Neigh) {
		t.Helper()
		if err := s.SeeDevices(l, "UniFi", at); err != nil {
			t.Fatal(err)
		}
	}
	count := func(want int) []Alert {
		t.Helper()
		a, err := s.Alerts()
		if err != nil || len(a) != want {
			t.Fatalf("alarmów %d, miało być %d: %v %+v", len(a), want, err, a)
		}
		return a
	}
	if err := s.book.Put(Address{IP: "192.168.1.0/24", Name: "Dom", Trusted: true}); err != nil {
		t.Fatal(err)
	}
	tv := Neigh{MAC: "00:16:6C:00:00:01", IP: "192.168.1.5", Name: "00:16:6c:00:00:01"}
	see(t0, tv)
	see(t0.Add(23*time.Hour), Neigh{MAC: "00-16-6c-00-00-02", IP: "192.168.1.6"}) // jeszcze się uczymy
	count(0)
	now := time.Now()
	tv.IP = "192.168.1.99" // nowy adres IP to wciąż to samo urządzenie
	see(now, tv, Neigh{MAC: "ff:ff:ff:ff:ff:ff", IP: "192.168.1.255"}, Neigh{MAC: "00:00:00:00:00:00"}, Neigh{MAC: "bzdura"})
	count(0)
	fresh := Neigh{MAC: "00:16:6c:00:00:03", IP: "192.168.1.7", How: "Wi-Fi"}
	see(now, fresh)
	see(now, fresh)
	a := count(1) // raz, mimo zaufania do całej sieci
	if a[0].Sev < 2 || !strings.Contains(a[0].Text, "Samsung") || !strings.Contains(a[0].Text, "192.168.1.7, Wi-Fi") {
		t.Fatalf("%+v", a[0])
	}
	if err := s.SaveDevice(fresh.MAC, "Telewizor"); err != nil {
		t.Fatal(err)
	}
	count(0)
	fresh.IP = "192.168.1.8"
	see(now, fresh)
	if n, _, _ := s.book.Find("192.168.1.8"); n != "Telewizor" { // nazwa idzie za urządzeniem
		t.Fatal(n)
	}
	if err := s.ForgetDevice(fresh.MAC); err != nil {
		t.Fatal(err)
	}
	see(now, fresh)
	count(1)
	if s.SaveDevice("00:16:6c:00:00:77", "x") == nil {
		t.Fatal("zapisano nieistniejące urządzenie")
	}
	var many []Neigh
	for i := 0; i < 9; i++ {
		many = append(many, Neigh{MAC: fmt.Sprintf("da:a1:19:00:00:%02x", i)})
	}
	see(now, many...)
	count(2) // zbiorczy zamiast dziewięciu
	if !randomMAC(many[0].MAC) || vendor(many[0].MAC) != "" {
		t.Fatal("losowy adres nie ma producenta")
	}
	arp := "IP address HW type Flags HW address Mask Device\n192.168.1.5 0x1 0x2 00:16:6c:00:00:01 * eth0\n172.17.0.2 0x1 0x2 02:42:ac:11:00:02 * docker0\n192.168.1.9 0x1 0x0 00:00:00:00:00:00 * eth0\n"
	if l := parseARP(arp); len(l) != 1 || l[0].IP != "192.168.1.5" {
		t.Fatalf("%+v", l)
	}
}

func TestUnifiDevices(t *testing.T) {
	s := testStore(t)
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/proxy/network/integration/v1")
		switch {
		case r.Header.Get("X-API-KEY") != "klucz":
			w.WriteHeader(401)
		case p == "/sites":
			io.WriteString(w, `{"data":[{"id":"a"}]}`)
		case p == "/sites/a/clients":
			io.WriteString(w, `{"totalCount":2,"data":[{"type":"WIRELESS","name":"iPhone Ani","ipAddress":"192.168.1.40","macAddress":"00:16:6c:00:00:09","access":{"type":"GUEST"}},{"type":"VPN","name":"vpn","ipAddress":"192.168.9.2"}]}`)
		default:
			io.WriteString(w, `{"totalCount":0,"data":[]}`)
		}
	}))
	defer h.Close()
	t.Setenv("UNIFI_URL", h.URL)
	t.Setenv("UNIFI_KEY", "klucz")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	u, err := NewUnifi(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	wait := func() {
		t.Helper()
		for i := 0; i < 100 && u.Info()["ok"] != true; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if u.Info()["ok"] != true {
			t.Fatalf("%+v", u.Info())
		}
	}
	wait()
	if u.Info()["from"] != "env" {
		t.Fatalf("%+v", u.Info())
	}
	for _, c := range []unifiConfig{{URL: h.URL, Key: "zly"}, {URL: "", Key: "klucz"}, {URL: "http://127.0.0.1:1", Key: "klucz"}, {URL: strings.Replace(h.URL, "127.0.0.1", "localhost", 1)}} {
		if u.Save(ctx, c) == nil { // ostatni: pusty klucz przy zmienionym adresie
			t.Fatalf("zapisano %+v", c)
		}
	}
	if err := u.Save(ctx, unifiConfig{URL: h.URL + "/network/default/dashboard"}); err != nil {
		t.Fatal(err)
	}
	wait()
	info, _ := json.Marshal(u.Info())
	if u.Info()["from"] != "panel" || strings.Contains(string(info), "klucz") {
		t.Fatal(string(info))
	}
	if err := u.Delete(); err != nil || u.Info()["from"] != "env" { // wraca .env
		t.Fatal(err, u.Info())
	}
	wait()
	d, err := s.Devices()
	if err != nil || len(d) != 1 || d[0].Name != "iPhone Ani" || d[0].How != "Wi-Fi" || !d[0].Guest {
		t.Fatalf("%v %+v", err, d)
	}
}

func post(t *testing.T, u, token, agent string) int {
	t.Helper()
	rq, _ := http.NewRequest("POST", u+"/api/ingest", strings.NewReader(`{"agent":"`+agent+`","os":"linux"}`))
	rq.Header.Set("Authorization", "Bearer "+token)
	rs, err := http.DefaultClient.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	rs.Body.Close()
	return rs.StatusCode
}

func TestMachineTokens(t *testing.T) {
	srv, h := panel(t)
	want := func(code int, token, agent string) {
		t.Helper()
		if c := post(t, h.URL, token, agent); c != code {
			t.Fatalf("%s jako %s: %d, miało być %d", token, agent, c, code)
		}
	}
	want(401, "", "serwer-www")
	want(401, "zly", "serwer-www")
	want(204, "tajny", "serwer-www")
	own, err := srv.st.NewToken("serwer-www")
	if err != nil {
		t.Fatal(err)
	}
	want(204, "tajny", "SERWER-WWW") // stary agent działa, póki nowy token nie wejdzie do użycia
	want(204, own, "PODSZYWAM-SIE")
	if _, a := srv.st.Sources(); len(a) != 2 { // serwer-www w dwóch zapisach, bez podszywającego się
		t.Fatalf("%+v", a)
	}
	want(401, "tajny", "serwer-www")
	want(204, "tajny", "serwer-2")
	if err := srv.st.setKV("shared_off", "1"); err != nil {
		t.Fatal(err)
	}
	want(401, "tajny", "serwer-2")
	want(204, own, "serwer-www")
	again, _ := srv.st.NewToken("serwer-www")
	want(401, own, "serwer-www")
	want(204, again, "serwer-www")
	srv.st.db.Exec(`DELETE FROM agent_tokens`)
	want(401, again, "serwer-www")
	for _, n := range []string{"", "a b", "$(id)", "-x", "x;y"} {
		if _, err := srv.st.NewToken(n); err == nil {
			t.Errorf("przyjęto nazwę %q", n)
		}
	}
}

func TestTile(t *testing.T) {
	srv, h := panel(t)
	get := func(key string) (int, string) {
		rq, _ := http.NewRequest("GET", h.URL+"/api/status", nil)
		rq.Header.Set("Authorization", "Bearer "+key)
		rs, err := http.DefaultClient.Do(rq)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Body.Close()
		b, _ := io.ReadAll(rs.Body)
		return rs.StatusCode, string(b)
	}
	if c, _ := get(""); c != 401 { // klucza jeszcze nie ma
		t.Fatal(c)
	}
	srv.st.setKV("status_key", "klucz")
	if c, _ := get("zly"); c != 401 {
		t.Fatal(c)
	}
	send(t, srv.st, "Accepted password for bob from 203.0.113.50 port 5 ssh2")
	if c, b := get("klucz"); c != 200 || !strings.Contains(b, `"sprawy":1`) || strings.Contains(b, "203.0.113.50") {
		t.Fatal(c, b)
	}
}

func TestBackupRestore(t *testing.T) {
	s := testStore(t)
	if _, err := NewAuth(s.db, false); err != nil {
		t.Fatal(err)
	}
	tok, _ := s.NewToken("serwer-www")
	if err := s.book.Put(Address{IP: "203.0.113.9", Name: "Biuro", Rating: "watch"}); err != nil {
		t.Fatal(err)
	}
	send(t, s, "Failed password for root from 203.0.113.9 port 5 ssh2")
	if err := s.SeeDevices([]Neigh{{MAC: "00:16:6c:00:00:01", IP: "192.168.1.5"}}, "x", time.Now()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, full := range []bool{false, true} {
		f := filepath.Join(dir, fmt.Sprint(full)+".zip")
		if err := s.Backup(f, full); err != nil {
			t.Fatal(err)
		}
		data := filepath.Join(dir, fmt.Sprint(full))
		t.Setenv("PORTIER_DATA", data)
		os.MkdirAll(data, 0o700)
		os.WriteFile(filepath.Join(data, "adresy.yaml"), []byte("stare"), 0o600)
		if err := restore(f); err != nil {
			t.Fatal(err)
		}
		if old, _ := filepath.Glob(filepath.Join(data, "przed-przywroceniem-*", "adresy.yaml")); len(old) != 1 {
			t.Fatal("poprzednie dane zginęły")
		}
		b, err := OpenBook(filepath.Join(data, "adresy.yaml"))
		if err != nil || b.Rating("203.0.113.9") != "watch" {
			t.Fatal(err)
		}
		r, err := OpenStore(filepath.Join(data, "portier.db"), b, &GeoDB{})
		if err != nil {
			t.Fatal(err)
		}
		ev, _ := r.Events("1=1", 10)
		dv, _ := r.Devices()
		var users int
		r.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users)
		rq := httptest.NewRequest("POST", "/", nil)
		rq.Header.Set("Authorization", "Bearer "+tok)
		name, ok := (&Server{st: r}).agentAuth(rq)
		if len(dv) != 1 || users != 1 || !ok || name != "serwer-www" || (len(ev) == 1) != full {
			t.Fatalf("pełna=%v urządzenia=%d konta=%d token=%v zdarzenia=%d", full, len(dv), users, ok, len(ev))
		}
		r.db.Close()
	}
	bad := filepath.Join(dir, "zla.zip")
	os.WriteFile(bad, []byte("to nie zip"), 0o600)
	if restore(bad) == nil {
		t.Fatal("przyjęto uszkodzoną kopię")
	}

	kop := filepath.Join(dir, "kopie")
	os.MkdirAll(kop, 0o700)
	os.WriteFile(filepath.Join(kop, "zdjecia.zip"), nil, 0o600)
	for d := 1; d <= 5; d++ {
		if err := s.backupOnce(kop, 3, time.Date(2026, 12, d, 3, 0, 0, 0, time.Local)); err != nil {
			t.Fatal(err)
		}
	}
	l, _ := filepath.Glob(filepath.Join(kop, "*"))
	if len(l) != 4 || !strings.HasSuffix(l[0], "2026-12-03.zip") || !strings.HasSuffix(l[3], "zdjecia.zip") {
		t.Fatal(l)
	}
}

func TestAdGuardPanel(t *testing.T) {
	s := testStore(t)
	fake := func(pass string) *httptest.Server {
		h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, p, _ := r.BasicAuth(); p != pass {
				w.WriteHeader(403)
				return
			}
			switch r.URL.Path {
			case "/control/querylog":
				io.WriteString(w, `{"data":[{"time":"`+time.Now().Format(time.RFC3339Nano)+`","client":"192.168.1.5","question":{"name":"a.example.com"},"answer":[],"reason":"NotFilteredNotFound"}],"oldest":""}`)
			case "/control/querylog/config":
				io.WriteString(w, `{"enabled":false}`)
			default:
				io.WriteString(w, `{}`)
			}
		}))
		t.Cleanup(h.Close)
		return h
	}
	a, b := fake("dobre"), fake("envowe")
	t.Setenv("ADGUARD_URL", b.URL)
	t.Setenv("ADGUARD_PASSWORD", "envowe")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	m := NewAdGuards(ctx, s)
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	save := func(c agConfig) error { _, err := m.Save(ctx, c); return err }
	if save(agConfig{URL: a.URL, Password: "zle"}) == nil || save(agConfig{URL: "ftp://x"}) == nil || save(agConfig{URL: b.URL, Password: "envowe"}) == nil {
		t.Fatal("zapisano błędne ustawienia")
	}
	if l := m.List(); len(l) != 1 || !l[0].Env {
		t.Fatalf("%+v", l)
	}
	w, err := m.Save(ctx, agConfig{URL: a.URL + "/login.html", Name: "Dom", Password: "dobre"})
	if err != nil || !strings.Contains(w, "dziennik") {
		t.Fatal(w, err)
	}
	if err := save(agConfig{URL: a.URL, Name: "Dom 2"}); err != nil { // puste hasło = bez zmian
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if l := m.List(); len(l) == 2 && l[0].OK && l[1].OK {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	l := m.List()
	raw, _ := json.Marshal(l)
	if len(l) != 2 || !l[0].OK || !l[1].OK || strings.Contains(string(raw), "dobre") {
		t.Fatal(string(raw))
	}
	m2 := NewAdGuards(ctx, s) // po restarcie wraca z bazy
	if err := m2.Load(); err != nil || len(m2.List()) != 2 {
		t.Fatal(err)
	}
	if m.Delete(b.URL) == nil {
		t.Fatal("usunięto wpis z .env")
	}
	if err := m.Delete(a.URL); err != nil || len(m.List()) != 1 {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"192.168.1.5:3000": "http://192.168.1.5:3000", " https://AG.dom.pl/ ": "https://ag.dom.pl", "http://x/#dns": "http://x", "https://x/adguard/login.html": "https://x/adguard"} {
		if got, _, err := cleanAdGuardURL(in); got != want || err != nil {
			t.Errorf("%q → %q %v", in, got, err)
		}
	}
}

func TestRealWorldLogs(t *testing.T) {
	p := NewParser()
	con := func(name, line string) (*Event, string) {
		return p.Parse("t", &Batch{Source: "container", Name: "Kontener " + name, Image: name}, Line{S: line}, 3600, tNow)
	}
	e, _ := con("docker-socket-proxy", `::ffff:192.168.1.58:35512 [27/Dec/2026:07:17:15.075] dockerfrontend dockerbackend/dockersocket 0/0/0/117/117 200 29042 - - ---- 5/5/0/0/0 0/0 "GET /containers/json?all=true HTTP/1.1"`)
	if e == nil || e.IP != "192.168.1.58" || e.Status != 200 || e.Path != "/containers/json?all=true" || e.Target != "dockerfrontend" || time.UnixMilli(e.Ts).UTC().Hour() != 6 {
		t.Fatalf("%+v", e)
	}
	e, _ = con("crowdsec", `time="2026-12-27T17:09:03+01:00" level=info msg="(localhost/crowdsec) crowdsecurity/http-probing by ip 203.0.113.9 (NL/64500) : 4h ban on Ip 203.0.113.9"`)
	if e == nil || e.Tag != "crowdsec" || e.IP != "203.0.113.9" || !strings.Contains(e.Text, "4h") {
		t.Fatalf("%+v", e)
	}
	for name, l := range map[string]string{
		"crowdsec": `time="2026-12-27T17:09:03+01:00" level=info msg="172.18.0.1 - [Sun, 27 Dec 2026 17:09:03 CET] \"GET /v1/decisions/stream?additional_pull=false HTTP/1.1 200 43.345416ms \"crowdsec-firewall-bouncer/v0.0.38\" \""`,
		"cadvisor": `E1227 16:09:06.867780       1 manager.go:1116] Failed to create existing container: /system.slice/docker-ed8d.scope: failed to identify the read-write layer ID for container`,
		"adguard":  `2026/12/27 05:01:31.995845 [info] filtering: updated filter id=1771275036 rules_count=3032 prev_rules_count=3010`,
	} {
		if e, _ := con(name, l); e != nil {
			t.Errorf("%s → %+v", name, e)
		}
		if name != "crowdsec" && reWorth.MatchString(l) {
			t.Errorf("agent wysłałby linię bez adresu: %s", l)
		}
	}
	for _, l := range []string{"from 2001:db8::7 port 5", "a 10.0.0.1 b", "[::ffff:10.0.0.1]"} {
		if !reWorth.MatchString(l) {
			t.Errorf("agent pominąłby %q", l)
		}
	}
	if got := parseSkipHeader(skipHeader([]string{"Logi żółw", `a"b\c`})); len(got) != 2 || got[0] != "Logi żółw" || got[1] != `a"b\c` {
		t.Fatalf("%q", got)
	}
}

func TestFilterEverywhere(t *testing.T) {
	s := testStore(t)
	b := Batch{Source: "file", Name: "npm"}
	for _, x := range [][3]string{{"200", "a.pl", "203.0.113.1"}, {"404", "a.pl", "203.0.113.2"}, {"502", "b.pl", "203.0.113.2"}} {
		b.Lines = append(b.Lines, Line{S: "[" + time.Now().Format("02/Jan/2006:15:04:05 -0700") + "] - - " + x[0] + " - GET https " + x[1] + ` "/x" [Client ` + x[2] + `] [Length 1] [Gzip -] [Sent-to x] "M" "-"`})
	}
	if err := s.Ingest(&Payload{Agent: "www", Batches: []Batch{b}}); err != nil {
		t.Fatal(err)
	}
	send(t, s, "Failed password for root from 203.0.113.3 port 5 ssh2", "Accepted password for bob from 192.168.1.4 port 5 ssh2")
	if err := s.book.Put(Address{IP: "203.0.113.2", Name: "Skaner 100%", Rating: "attack"}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: s, book: s.book}
	get := func(f func(*http.Request) (any, error), q string) map[string]any {
		t.Helper()
		v, err := f(httptest.NewRequest("GET", "/x?h=1&"+q, nil))
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v.(map[string]any)
	}
	for q, want := range map[string]int{
		"": 5, "f=agent:www": 3, "f=-agent:www": 2, "f=code:404": 1, "f=code:5xx": 1, "f=code:4xx&f=code:5xx": 2, "f=-code:404": 4,
		"f=site:a.pl&f=code:200": 1, "f=user:root": 1, "f=user:root&f=user:bob": 2, "f=-user:root&f=-user:bob": 3, "f=outcome:fail": 1,
		"f=verdict:attack": 2, "f=-verdict:attack": 3, "f=scope:lan": 1, "f=ip:203.0.113.0/24": 4, "f=-ip:203.0.113.0/24": 1, "f=ip:203.0.113.2&f=site:b.pl": 1,
		"q=skaner": 2, "q=b.pl": 1, "q=100%25": 2, "q=_": 0, "q=ROOT": 1, "f=kind:login&q=bob": 1,
	} {
		d := get(srv.eventList, q)
		n := 0
		for _, c := range d["chart"].([][4]int) {
			n += c[0] + c[1] + c[2] + c[3]
		}
		if len(d["events"].([]*Event)) != want || d["total"] != want || n != want {
			t.Errorf("%q: %d zdarzeń, razem %v, na wykresie %d, miało być %d", q, len(d["events"].([]*Event)), d["total"], n, want)
		}
	}
	for _, q := range []string{"f=haslo:x", "f=user", "f=ip:abc"} {
		if _, err := srv.eventList(httptest.NewRequest("GET", "/x?"+q, nil)); err == nil {
			t.Errorf("przyjęto %q", q)
		}
	}
	f, _ := s.newFilter(httptest.NewRequest("GET", "/x?h=1&f=site:a.pl&f=agent:www", nil))
	if l, err := f.list(); err != nil || len(l) != 2 {
		t.Fatalf("%v %+v", err, l)
	}
	if l, err := f.facets("site", ""); err != nil || len(l) != 2 { // podpowiedzi nie zawężają się same do siebie
		t.Fatalf("%v %+v", err, l)
	}
	if l, err := f.facets("verdict", "atak"); err != nil || len(l) != 1 || l[0].Label != "Atakuje" {
		t.Fatalf("%v %+v", err, l)
	}
	e := get(srv.entity, "f=site:a.pl")
	if e["n"] != 2 || e["ips"] != 2 || len(e["codes"].([]codeStat)) != 2 {
		t.Fatalf("%+v", e)
	}
	if g := get(srv.graph, ""); len(g["nodes"].([]map[string]any)) != 4 || g["nodes"].([]map[string]any)[0]["v"] != "attack" {
		t.Fatalf("%+v", g)
	}
	// filtr nie ukrywa trwającego ataku
	if st := get(srv.state, "f=scope:lan"); st["head"] != "Wykryto próby ataku" && st["head"] != "Alarmy do sprawdzenia" {
		t.Fatalf("%v", st["head"])
	}
	for _, x := range []func(*http.Request) (any, error){srv.timeline, srv.web, srv.loginList, srv.paths} {
		get(x, "f=verdict:attack&f=code:404&f=user:x&q=a")
	}
	id := get(srv.eventList, "f=code:404")["events"].([]*Event)[0].ID
	if d := get(srv.event, fmt.Sprint("id=", id)); len(d["why"].([]string)) < 2 || len(d["near"].([]*Event)) != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestScoreAddsUp(t *testing.T) {
	i := &IPInfo{Tags: map[string]int{"secrets": 4}, LoginFail: 7, Last: time.Now().UnixMilli()}
	i.adopt()
	at := i.Last + 36*3600000
	sum := 0.0
	for _, p := range i.why(at) {
		sum += p.Points
	}
	if s := score(i, at); s == 0 || math.Abs(sum-float64(s)) > 1.2 {
		t.Fatalf("składniki %v, ocena %d", sum, s)
	}
}

func TestSourcesAndSystem(t *testing.T) {
	s := testStore(t)
	b := Batch{Source: "container", Name: "Kontener cadvisor"}
	for i := 0; i < 50; i++ {
		b.Lines = append(b.Lines, Line{S: fmt.Sprintf("E1227 Failed to create container ed8dd1868b4d%04d", i)})
	}
	if err := s.Ingest(&Payload{Agent: "www", Batches: []Batch{b}}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: s, book: s.book}
	q := "/x?agent=www&name=" + url.QueryEscape("Kontener cadvisor")
	v, err := srv.sourceOne(httptest.NewRequest("GET", q, nil))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if sv := m["source"].(sourceView); sv.State != "none" || sv.Hint == "" || !sv.Skip || len(m["patterns"].([]pattern)) != 1 || m["patterns"].([]pattern)[0].N != 50 {
		t.Fatalf("%+v", m)
	}
	if err := s.setSkipped("www", "Kontener cadvisor", true); err != nil {
		t.Fatal(err)
	}
	if l := s.skipFor("www"); len(l) != 1 || len(s.skipFor("inna")) != 0 {
		t.Fatal(l)
	}
	d, err := s.dbStat(true)
	if err != nil || d.Bytes == 0 || len(d.Tables) < 5 {
		t.Fatalf("%v %+v", err, d)
	}
	if err := s.Vacuum(); err != nil {
		t.Fatal(err)
	}
	defer general.Store(nil)
	for _, g := range []General{{Days: 0, Fade: 1, UploadMB: 1, Silent: 1}, {Days: 5, Fade: 0, UploadMB: 1, Silent: 1}, {Days: 5, Fade: 1, UploadMB: 1, Silent: 1, Home: "abc"}} {
		if s.SaveGeneral(g) == nil {
			t.Errorf("przyjęto %+v", g)
		}
	}
	if err := s.SaveGeneral(General{Days: 7, Fade: 1, UploadMB: 50, Silent: 9, Home: "52.2, 21"}); err != nil || cfg().Days != 7 || len(cfg().point()) != 2 {
		t.Fatal(err)
	}
	if err := s.loadGeneral(); err != nil || cfg().Silent != 9 {
		t.Fatal(err)
	}
}

func TestConnHistory(t *testing.T) {
	s := testStore(t)
	t0 := time.Now().Add(-time.Hour)
	step := func(d time.Duration, os string, net *NetSample, c ...Conn) []*Alert {
		t.Helper()
		s.mu.Lock()
		defer s.mu.Unlock()
		p := &Payload{Agent: "srv", Conns: c, HasConn: true}
		s.agents["srv"] = &AgentStat{Name: "srv", OS: os, Last: t0.Add(d).UnixMilli()}
		_, al := s.updateConns(p, t0.Add(d))
		if net != nil {
			s.creditConns("srv", net, t0.Add(d))
		}
		if err := s.saveConns(true); err != nil {
			t.Fatal(err)
		}
		return s.saveAlerts(al)
	}
	s.agentIPs["srv"] = map[string]bool{"192.168.1.5": true}
	ssh := Conn{Dir: "in", Proc: "sshd", IP: "203.0.113.9", Port: 22, Open: 1}
	db := Conn{Dir: "in", Proc: "postgres", Container: "keycloak-db", IP: "203.0.113.9", Port: 5432, Open: 1}
	bt := Conn{Dir: "in", Proc: "qbittorrent", IP: "203.0.113.10", Port: 5900, Open: 1}
	flow := func(port int, down, up int64) *NetSample {
		return &NetSample{Flows: []NetFlow{{In: "192.168.1.5", Out: "203.0.113.9", Port: port, Proto: "TCP", Served: true, Down: down, Up: up}}}
	}
	if al := step(0, "linux", flow(22, 100, 200), ssh, bt); len(al) != 0 {
		t.Fatalf("torrent na porcie VNC i SSH nie alarmują: %+v", al)
	}
	// inny port niż w połączeniu (mapowanie), ale z adresem rozmawia tylko jeden program
	step(3*time.Second, "linux", flow(2222, 1, 2), ssh, bt)
	step(6*time.Second, "linux", nil) // koniec obu
	l, err := s.Conns("ip='203.0.113.9'")
	if err != nil || len(l) != 1 || l[0].Ended != t0.Add(3*time.Second).UnixMilli() || l[0].Down != 101 || l[0].Up != 202 || l[0].Lost || l[0].State != "ended" {
		t.Fatalf("%v %+v", err, l[0])
	}
	// powrót przed upływem minuty to to samo połączenie, po dłuższej przerwie nowe
	step(30*time.Second, "linux", nil, ssh)
	step(33*time.Second, "linux", nil)
	step(20*time.Minute, "linux", nil, ssh)
	if l, _ = s.Conns("ip='203.0.113.9' ORDER BY id"); len(l) != 2 || l[0].N != 2 || l[1].N != 1 || l[1].Ended != 0 {
		t.Fatalf("%+v", l)
	}
	if l[1].State != "unknown" {
		t.Fatal("agent milczy od 40 minut, więc stan jest nieznany", l[1].State)
	}
	// restart serwera: otwarte połączenia wracają, a koniec w czasie przerwy jest oznaczony
	s2, err := OpenStore(dbPath(t, s), s.book, s.geo)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.db.Close()
	if len(s2.conns["srv"]) != 1 {
		t.Fatalf("%+v", s2.conns)
	}
	s2.updateConns(&Payload{Agent: "srv", HasConn: true}, t0.Add(25*time.Minute))
	for _, x := range s2.conns["srv"] {
		if !x.Lost || x.Ended != t0.Add(20*time.Minute).UnixMilli() {
			t.Fatalf("%+v", x)
		}
	}
	// baza otwarta na internet: jeden alarm, bez powtórek
	if al := step(21*time.Minute, "linux", nil, db); len(al) != 1 || !strings.Contains(al[0].Title, "Baza") {
		t.Fatalf("%+v", al)
	}
	db.IP = "203.0.113.77"
	if al := step(22*time.Minute, "linux", nil, db); len(al) != 0 {
		t.Fatalf("%+v", al)
	}
}

func dbPath(t *testing.T, s *Store) (p string) {
	t.Helper()
	var a, b any
	if err := s.db.QueryRow(`PRAGMA database_list`).Scan(&a, &b, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConnClassAndLogin(t *testing.T) {
	for _, x := range []struct {
		c    Conn
		want string
	}{
		{Conn{Dir: "in", Proc: "qbittorrent", Port: 5913}, "p2p"}, {Conn{Dir: "in", Proc: "qbittorrent-nox", Port: 8080}, "p2ppanel"}, {Conn{Dir: "out", Proc: "qbittorrent", Port: 8080}, "p2p"},
		{Conn{Dir: "in", Proc: "tvnserver", Port: 5999}, "vnc"}, {Conn{Dir: "in", Proc: "svchost", Port: 3389}, "rdp"}, {Conn{Dir: "in", Proc: "nginx", Port: 3306}, "db"},
		{Conn{Dir: "in", Proc: "nginx", Port: 9443}, "web"}, {Conn{Dir: "in", Proc: "sshd", Port: 443}, "ssh"}, {Conn{Dir: "out", Proc: "psql", Port: 5432}, ""},
	} {
		if g := connClass(&x.c); g != x.want {
			t.Errorf("%+v: %q, ma być %q", x.c, g, x.want)
		}
	}
	s := testStore(t)
	ssh := Conn{Dir: "in", Proc: "sshd", IP: "203.0.113.50", Port: 22, Open: 1}
	bad := Conn{Dir: "in", Proc: "sshd", IP: "203.0.113.51", Port: 22, Open: 1}
	vnc := Conn{Dir: "in", Proc: "winvnc", IP: "203.0.113.50", Port: 5900, Open: 1}
	if err := s.Ingest(&Payload{Agent: "srv", OS: "linux", HasConn: true, Conns: []Conn{ssh, bad, vnc}}); err != nil {
		t.Fatal(err)
	}
	send(t, s, "Accepted password for bob from 203.0.113.50 port 5 ssh2", "Failed password for root from 203.0.113.51 port 5 ssh2")
	r := httptest.NewRequest("GET", "/api/conns?side=in&h=24", nil)
	v, err := (&Server{st: s, book: s.book}).connList(r)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range v.(map[string]any)["rows"].([]*ConnRow) {
		got[x.IP+"/"+x.Class] = x.State + " " + x.Login.State
	}
	want := map[string]string{"203.0.113.50/ssh": "live ok", "203.0.113.51/ssh": "live fail", "203.0.113.50/vnc": "live unknown"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%v", got)
	}
}

func TestUpdates(t *testing.T) {
	own, next := strings.Repeat("a", 40), strings.Repeat("b", 40)
	status := "ahead"
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/compare/") {
			fmt.Fprintf(w, `{"status":%q,"commits":[{"commit":{"message":"Stare\n\nopis"}},{"commit":{"message":"Merge pull request #1"}},{"commit":{"message":"Nowe"}}]}`, status)
			return
		}
		fmt.Fprintf(w, `{"workflow_runs":[{"head_sha":%q,"updated_at":"2026-12-27T10:00:00Z"}]}`, next)
	}))
	defer gh.Close()
	u := NewUpdates()
	u.base, u.dir = gh.URL, t.TempDir()
	x, newer, err := u.find(t.Context(), own)
	if err != nil || !newer || fmt.Sprint(x.Notes) != "[Nowe Stare]" {
		t.Fatalf("%v %v %+v", err, newer, x)
	}
	if _, newer, _ = u.find(t.Context(), next); newer {
		t.Fatal("ta sama wersja nie jest nowsza")
	}
	if status = "behind"; true {
		if _, newer, _ = u.find(t.Context(), own); newer {
			t.Fatal("starsza wersja nie jest nowsza")
		}
	}
	if u.start() == nil {
		t.Fatal("bez aktualizatora nie ma kogo prosić")
	}
	os.WriteFile(filepath.Join(u.dir, "zyje"), nil, 0o600)
	if err := u.start(); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(u.dir, "stan"), []byte("trwa|Pobieram\n"), 0o600)
	if s, tx, _ := u.progress(); s != "trwa" || tx != "Pobieram" || u.start() == nil {
		t.Fatal(s, tx)
	}
}
