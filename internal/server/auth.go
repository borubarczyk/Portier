package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

// Dwie role: admin zmienia ustawienia, podgląd tylko patrzy.
const (
	roleAdmin = "admin"
	roleView  = "podglad"
)

const authSchema = `
CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, hash TEXT, role TEXT, totp TEXT DEFAULT '', totp_on INTEGER DEFAULT 0, last_step INTEGER DEFAULT 0, created INTEGER);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, name TEXT, role TEXT, sso INTEGER, setup INTEGER, exp INTEGER);
CREATE INDEX IF NOT EXISTS se_name ON sessions(name);
` + sessionSchema

type Session struct {
	Name  string `json:"name"`
	Role  string `json:"role"`
	SSO   bool   `json:"sso"`
	Setup bool   `json:"setup"` // hasło poprawne, ale MFA trzeba dopiero ustawić
	key   string
}

type Auth struct {
	db      *sql.DB
	mfa     bool // MFA obowiązkowe dla kont lokalnych
	mu      sync.Mutex
	fails   map[string][]time.Time
	sec     *Security
	issuer  string
	oidcCfg oauth2.Config
	oidcMu  sync.Mutex
	prov    *oidc.Provider
	adminR  string
	viewR   string
}

var (
	reUserName = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)
	dummyHash  = sync.OnceValue(func() []byte { h, _ := bcrypt.GenerateFromPassword([]byte(randHex(8)), bcrypt.DefaultCost); return h })
)

func NewAuth(db *sql.DB, demo bool) (*Auth, error) {
	if _, err := db.Exec(authSchema); err != nil {
		return nil, err
	}
	// sesje sprzed aktualizacji: bezczynność liczymy im od teraz
	if _, err := db.Exec(`INSERT OR IGNORE INTO session_info SELECT id,0,?,'','',0 FROM sessions`, time.Now().UnixMilli()); err != nil {
		return nil, err
	}
	a := &Auth{db: db, sec: &Security{db: db}, fails: map[string][]time.Time{}, mfa: !demo && env("PORTIER_MFA", "required") != "optional",
		issuer: env("OIDC_ISSUER", ""), adminR: env("OIDC_ADMIN_ROLE", "portier-admin"), viewR: env("OIDC_VIEW_ROLE", "portier-podglad")}
	if c, err := a.sec.read(); err != nil {
		return nil, fmt.Errorf("ustawienia ochrony (pomoże: portier reset-ochrona): %w", err)
	} else {
		a.sec.cur = c
	}
	if a.issuer != "" {
		pub := strings.TrimRight(env("PORTIER_PUBLIC_URL", ""), "/")
		id := env("OIDC_CLIENT_ID", "")
		if pub == "" || id == "" {
			return nil, errors.New("logowanie przez OIDC wymaga PORTIER_PUBLIC_URL i OIDC_CLIENT_ID")
		}
		a.oidcCfg = oauth2.Config{ClientID: id, ClientSecret: env("OIDC_CLIENT_SECRET", ""), RedirectURL: pub + "/auth/callback", Scopes: []string{"openid", "profile", "email"}}
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 {
		pw := env("PORTIER_PASSWORD", "")
		if pw == "" {
			pw = randHex(8)
			log.Printf("Pierwsze konto: login admin, hasło %s", pw)
		} else {
			log.Println("Pierwsze konto: login admin, hasło z PORTIER_PASSWORD")
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("PORTIER_PASSWORD: %w", err)
		}
		if _, err := db.Exec(`INSERT INTO users(name,hash,role,created) VALUES('admin',?,?,?)`, string(h), roleAdmin, time.Now().UnixMilli()); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func hashPassword(pw string) (string, error) {
	if len([]rune(pw)) < 10 {
		return "", errors.New("hasło musi mieć co najmniej 10 znaków")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if errors.Is(err, bcrypt.ErrPasswordTooLong) {
		return "", errors.New("hasło jest za długie")
	}
	return string(h), err
}

// limit: najwyżej n prób w czasie win.
type limit struct {
	key string
	n   int
	win time.Duration
}

// take rezerwuje próbę, zanim sprawdzimy hasło. Liczenie dopiero po fakcie
// przepuszczało serię żądań wysłanych naraz.
func (a *Auth) take(ls ...limit) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if len(a.fails) > 10000 {
		for k, l := range a.fails {
			if len(l) == 0 || now.Sub(l[len(l)-1]) > time.Hour || (!strings.HasPrefix(k, "c:") && now.Sub(l[len(l)-1]) > time.Minute) {
				delete(a.fails, k)
			}
		}
	}
	for _, x := range ls {
		if l := a.fails[x.key]; len(l) >= x.n && now.Sub(l[len(l)-x.n]) < x.win {
			return false
		}
	}
	for _, x := range ls {
		l := append(a.fails[x.key], now)
		a.fails[x.key] = l[max(0, len(l)-x.n):]
	}
	return true
}

// forgive oddaje próbę, która okazała się udana.
func (a *Auth) forgive(ls ...limit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range ls {
		if l := a.fails[x.key]; len(l) > 0 {
			a.fails[x.key] = l[:len(l)-1]
		}
	}
}

// loginLimits: 10 błędów na minutę z adresu i na konto. Adresu, z którego to konto
// już się logowało, limit konta nie dotyczy: obcy nie może nim odciąć właściciela.
func (a *Auth) loginLimits(name, ip string) []limit {
	key := ip
	if x := toAddr(ip); x.Is6() { // jeden gość ma zwykle całą sieć /64
		p, _ := x.Prefix(64)
		key = p.String()
	}
	ls := []limit{{"ip:" + key, 10, time.Minute}}
	var known int
	if a.db.QueryRow(`SELECT 1 FROM audit WHERE who=? AND ip=? AND kind=? LIMIT 1`, name, ip, auditIn).Scan(&known) != nil {
		ls = append(ls, limit{"u:" + clip(name, 64), 10, time.Minute})
	}
	return ls
}

func (a *Auth) ip(r *http.Request) string { return a.sec.get().from(r).ip.String() }

func (a *Auth) newSession(w http.ResponseWriter, r *http.Request, s Session) error {
	id := randHex(32)
	life := 7 * 24 * time.Hour
	if s.SSO { // krócej, żeby odebranie roli w Keycloak szybko zadziałało
		life = 12 * time.Hour
	}
	if s.Setup {
		life = 15 * time.Minute
	}
	now := time.Now()
	old := ""
	if c, err := r.Cookie("portier"); err == nil { // nowe logowanie zastępuje poprzednie z tej przeglądarki
		old = sessionKey(c.Value)
	}
	if _, err := a.db.Exec(`DELETE FROM sessions WHERE exp<? OR id=?`, now.UnixMilli(), old); err != nil {
		return err
	}
	if _, err := a.db.Exec(`DELETE FROM session_info WHERE id NOT IN (SELECT id FROM sessions)`); err != nil {
		return err
	}
	o := a.sec.get().from(r)
	if _, err := a.db.Exec(`INSERT INTO session_info VALUES(?,?,?,?,?,?)`, sessionKey(id), now.UnixMilli(), now.UnixMilli(), o.ip.String(), clip(strings.ToValidUTF8(r.UserAgent(), "?"), 300), o.claimed); err != nil {
		return err
	}
	if _, err := a.db.Exec(`INSERT INTO sessions VALUES(?,?,?,?,?,?)`, sessionKey(id), s.Name, s.Role, s.SSO, s.Setup, now.Add(life).UnixMilli()); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: "portier", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: o.claimed, MaxAge: int(life.Seconds())})
	return nil
}

// w bazie leży tylko skrót, więc jej kopia nie pozwala przejąć sesji
func sessionKey(id string) string {
	h := sha256.Sum256([]byte(id))
	return hex.EncodeToString(h[:])
}

// secure wierzy każdemu proxy, bo zmyślony nagłówek szkodzi tylko temu, kto go
// wysłał: przeglądarka nie odeśle takiego ciasteczka po HTTP.
func secure(r *http.Request) bool {
	return r.TLS != nil || lastOf(r.Header, "X-Forwarded-Proto") == "https"
}

func (a *Auth) session(r *http.Request) *Session {
	c, err := r.Cookie("portier")
	if err != nil {
		return nil
	}
	s := &Session{key: sessionKey(c.Value)}
	now := time.Now().UnixMilli()
	var seen int64
	var tls bool
	if a.db.QueryRow(`SELECT s.name,s.role,s.sso,s.setup,COALESCE(i.seen,0),COALESCE(i.tls,0) FROM sessions s LEFT JOIN session_info i ON i.id=s.id WHERE s.id=? AND s.exp>?`, s.key, now).Scan(&s.Name, &s.Role, &s.SSO, &s.Setup, &seen, &tls) != nil {
		return nil
	}
	cf := a.sec.get()
	if idled(cf.Idle, seen, now) || (cf.HTTPS && !tls) { // ciasteczko wysłane kiedyś po HTTP mógł ktoś podsłuchać
		return nil
	}
	if r.Header.Get(humanHeader) == "1" && now-seen > 30000 {
		_, _ = a.db.Exec(`UPDATE session_info SET seen=?,ip=? WHERE id=?`, now, cf.from(r).ip.String(), s.key)
	}
	if !s.Setup { // samo hasło bez MFA to jeszcze nie „swój”
		noteOwn(a.db, "s|"+s.key, requestAddrs(r))
	}
	return s
}

// checkCode sprawdza kod TOTP i nie przyjmuje tego samego kodu dwa razy.
func (a *Auth) checkCode(name, secret, code string) bool {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	now := time.Now()
	for _, d := range []int64{0, -1, 1} {
		step := now.Unix()/30 + d
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*30, 0), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err != nil || subtle.ConstantTimeCompare([]byte(want), []byte(code)) != 1 {
			continue
		}
		res, err := a.db.Exec(`UPDATE users SET last_step=? WHERE name=? AND last_step<?`, step, name, step)
		if err != nil {
			return false
		}
		n, _ := res.RowsAffected()
		return n == 1
	}
	return false
}

func decode(r *http.Request, v any) error {
	if json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(v) != nil {
		return errors.New("niepoprawne dane")
	}
	return nil
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ User, Password, Code string }
	if err := decode(r, &in); err != nil {
		reply(w, nil, err)
		return
	}
	name := strings.ToLower(strings.TrimSpace(in.User))
	ip := a.ip(r)
	keys := a.loginLimits(name, ip)
	if !a.take(keys...) {
		w.WriteHeader(429)
		return
	}
	var hash, role, secret string
	var on bool
	err := a.db.QueryRow(`SELECT hash,role,totp,totp_on FROM users WHERE name=?`, name).Scan(&hash, &role, &secret, &on)
	if err != nil {
		hash = string(dummyHash()) // ten sam czas odpowiedzi dla nieistniejącego konta
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil || err != nil {
		a.audit(name, ip, auditRefuse, "Zły login lub hasło")
		w.WriteHeader(403)
		return
	}
	a.forgive(keys...)
	if on {
		if in.Code == "" {
			reply(w, map[string]string{"need": "code"}, nil)
			return
		}
		// kto zna hasło, nie może w spokoju zgadywać kodu przez całą dobę
		code := limit{"c:" + name, 10, time.Hour}
		if !a.take(code) {
			a.audit(name, ip, auditRefuse, "Za dużo złych kodów MFA przy poprawnym haśle")
			w.WriteHeader(429)
			return
		}
		if !a.checkCode(name, secret, in.Code) {
			a.audit(name, ip, auditRefuse, "Zły kod MFA przy poprawnym haśle")
			w.WriteHeader(403)
			return
		}
		a.forgive(code)
	}
	setup := a.mfa && !on
	if err := a.newSession(w, r, Session{Name: name, Role: role, Setup: setup}); err != nil {
		log.Println("sesja:", err)
		w.WriteHeader(500)
		return
	}
	a.audit(name, ip, auditIn, "Logowanie, "+device(r.UserAgent()))
	need := ""
	if setup {
		need = "setup"
	}
	reply(w, map[string]string{"need": need}, nil)
}

// mfaStart losuje nowy sekret i zwraca kod QR do aplikacji uwierzytelniającej.
func (a *Auth) mfaStart(s *Session) (any, error) {
	if s.SSO {
		return nil, errors.New("MFA dla tego konta ustawia się w Keycloak")
	}
	k, err := totp.Generate(totp.GenerateOpts{Issuer: "Portier", AccountName: s.Name})
	if err != nil {
		return nil, err
	}
	res, err := a.db.Exec(`UPDATE users SET totp=?, last_step=0 WHERE name=? AND totp_on=0`, k.Secret(), s.Name)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, errors.New("MFA jest już włączone")
	}
	img, err := k.Image(220, 220)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		return nil, err
	}
	return map[string]string{"qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes()), "secret": k.Secret()}, nil
}

func (a *Auth) mfaEnable(s *Session, code string) error {
	key := limit{"s:" + s.Name, 10, time.Minute}
	if !a.take(key) {
		return errors.New("za dużo prób, odczekaj minutę")
	}
	var secret string
	if err := a.db.QueryRow(`SELECT totp FROM users WHERE name=? AND totp_on=0 AND totp!=''`, s.Name).Scan(&secret); err != nil {
		return errors.New("zacznij konfigurację MFA od nowa")
	}
	if !a.checkCode(s.Name, secret, code) {
		return errors.New("kod się nie zgadza, spróbuj z następnym")
	}
	a.forgive(key)
	if _, err := a.db.Exec(`UPDATE users SET totp_on=1 WHERE name=?`, s.Name); err != nil {
		return err
	}
	_, err := a.db.Exec(`UPDATE sessions SET setup=0, exp=? WHERE id=?`, time.Now().Add(7*24*time.Hour).UnixMilli(), s.key)
	return err
}

func (a *Auth) changePassword(s *Session, old, pw string) error {
	if s.SSO {
		return errors.New("hasło do tego konta zmienia się w Keycloak")
	}
	key := limit{"s:" + s.Name, 10, time.Minute}
	if !a.take(key) {
		return errors.New("za dużo prób, odczekaj minutę")
	}
	var hash string
	if err := a.db.QueryRow(`SELECT hash FROM users WHERE name=?`, s.Name).Scan(&hash); err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(old)) != nil {
		return errors.New("obecne hasło się nie zgadza")
	}
	a.forgive(key)
	h, err := hashPassword(pw)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(`UPDATE users SET hash=? WHERE name=?`, h, s.Name); err != nil {
		return err
	}
	_, err = a.db.Exec(`DELETE FROM sessions WHERE name=? AND sso=0 AND id!=?`, s.Name, s.key)
	return err
}

type userRow struct {
	Name string `json:"name"`
	Role string `json:"role"`
	MFA  bool   `json:"mfa"`
}

func (a *Auth) users() ([]userRow, error) {
	rows, err := a.db.Query(`SELECT name,role,totp_on FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []userRow{}
	for rows.Next() {
		var u userRow
		if err := rows.Scan(&u.Name, &u.Role, &u.MFA); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func validRole(r string) bool { return r == roleAdmin || r == roleView }

func (a *Auth) addUser(name, pw, role string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if !reUserName.MatchString(name) {
		return errors.New("login: małe litery, cyfry oraz . _ @ -")
	}
	if !validRole(role) {
		return errors.New("nieznana rola")
	}
	h, err := hashPassword(pw)
	if err != nil {
		return err
	}
	res, err := a.db.Exec(`INSERT OR IGNORE INTO users(name,hash,role,created) VALUES(?,?,?,?)`, name, h, role, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("takie konto już istnieje")
	}
	return nil
}

// changeUser wykonuje zmianę konta i wylogowuje je ze wszystkich urządzeń.
// Warunek w zapytaniu pilnuje, żeby zawsze został choć jeden admin.
func (a *Auth) changeUser(q string, args ...any) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	name := args[len(args)-1]
	res, err := tx.Exec(q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("nie ma takiego konta")
	}
	var admins int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE role=?`, roleAdmin).Scan(&admins); err != nil {
		return err
	}
	if admins == 0 {
		return errors.New("musi zostać co najmniej jeden admin")
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE name=? AND sso=0`, name); err != nil {
		return err
	}
	return tx.Commit()
}

// openData otwiera bazę dla poleceń z wiersza poleceń, także obok działającego serwera.
func openData() (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+env("PORTIER_DATA", "data")+"/portier.db?mode=rw&_pragma=busy_timeout(10000)")
	if err == nil { // baza mogła powstać w starszej wersji
		_, err = db.Exec(auditSchema)
	}
	return db, err
}

// resetAccount to wyjście awaryjne z wiersza poleceń: nowe hasło i MFA od nowa.
func ResetAccount(name string) error {
	db, err := openData()
	if err != nil {
		return err
	}
	defer db.Close()
	pw := randHex(8)
	h, err := hashPassword(pw)
	if err != nil {
		return err
	}
	a := &Auth{db: db}
	if err := a.changeUser(`UPDATE users SET hash=?,totp='',totp_on=0,last_step=0 WHERE name=?`, h, strings.ToLower(name)); err != nil {
		return err
	}
	a.audit("serwer", "", auditChange, "Polecenie reset: nowe hasło i MFA konta "+strings.ToLower(name))
	fmt.Printf("Nowe hasło konta %s: %s\nMFA ustawisz przy następnym logowaniu.\n", name, pw)
	return nil
}

/* ---------- OpenID Connect (Keycloak i inne) ---------- */

func (a *Auth) provider(ctx context.Context) (*oidc.Provider, error) {
	a.oidcMu.Lock()
	defer a.oidcMu.Unlock()
	if a.prov == nil { // dopiero przy użyciu, żeby awaria Keycloak nie blokowała startu
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		p, err := oidc.NewProvider(ctx, a.issuer)
		if err != nil {
			return nil, err
		}
		a.prov = p
	}
	return a.prov, nil
}

func (a *Auth) back(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/#blad="+msg, http.StatusSeeOther)
}

func (a *Auth) oidcStart(w http.ResponseWriter, r *http.Request) {
	if a.issuer == "" {
		http.NotFound(w, r)
		return
	}
	p, err := a.provider(context.WithoutCancel(r.Context()))
	if err != nil {
		log.Println("OIDC:", err)
		a.back(w, r, "niedostepny")
		return
	}
	cfg := a.oidcCfg
	cfg.Endpoint = p.Endpoint()
	state, nonce, ver := randHex(16), randHex(16), oauth2.GenerateVerifier()
	http.SetCookie(w, &http.Cookie{Name: "portier_oidc", Value: state + "." + nonce + "." + ver, Path: "/auth/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure(r), MaxAge: 600})
	http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(ver)), http.StatusSeeOther)
}

func (a *Auth) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if a.issuer == "" {
		http.NotFound(w, r)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "portier_oidc", Path: "/auth/", MaxAge: -1})
	s, err := a.oidcFinish(r)
	if err != nil {
		log.Println("OIDC:", err)
		msg := "sso"
		if errors.Is(err, errNoRole) {
			msg = "rola"
			a.audit("", a.ip(r), auditRefuse, titleCase(err.Error()))
		}
		a.back(w, r, msg)
		return
	}
	if err := a.newSession(w, r, *s); err != nil {
		log.Println("sesja:", err)
		a.back(w, r, "sso")
		return
	}
	a.audit(s.Name, a.ip(r), auditIn, "Logowanie przez Keycloak, "+device(r.UserAgent()))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

var errNoRole = errors.New("konto nie ma roli Portiera")

func (a *Auth) oidcFinish(r *http.Request) (*Session, error) {
	c, err := r.Cookie("portier_oidc")
	if err != nil {
		return nil, errors.New("brak ciasteczka logowania")
	}
	f := strings.Split(c.Value, ".")
	if len(f) != 3 || !same(f[0], r.URL.Query().Get("state")) {
		return nil, errors.New("niezgodny state")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	p, err := a.provider(context.WithoutCancel(ctx))
	if err != nil {
		return nil, err
	}
	cfg := a.oidcCfg
	cfg.Endpoint = p.Endpoint()
	tok, err := cfg.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(f[2]))
	if err != nil {
		return nil, err
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := p.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	if !same(id.Nonce, f[1]) {
		return nil, errors.New("niezgodny nonce")
	}
	type claims struct {
		User   string   `json:"preferred_username"`
		Email  string   `json:"email"`
		Groups []string `json:"groups"`
		Roles  []string `json:"roles"`
		Realm  struct {
			Roles []string `json:"roles"`
		} `json:"realm_access"`
		Res map[string]struct {
			Roles []string `json:"roles"`
		} `json:"resource_access"`
	}
	var cl claims
	if err := id.Claims(&cl); err != nil {
		return nil, err
	}
	all := []claims{cl}
	// Keycloak domyślnie wpisuje role tylko do access tokenu; jego podpis też sprawdzamy
	if at, err := p.Verifier(&oidc.Config{SkipClientIDCheck: true}).Verify(ctx, tok.AccessToken); err == nil && at.Subject == id.Subject {
		var c2 claims
		if at.Claims(&c2) == nil {
			all = append(all, c2)
		}
	}
	s := &Session{SSO: true, Name: clip(orHost(cl.User, orHost(cl.Email, id.Subject)), 64)}
	for _, c := range all {
		roles := append(append(append([]string{}, c.Groups...), c.Roles...), c.Realm.Roles...)
		roles = append(roles, c.Res[cfg.ClientID].Roles...)
		for _, x := range roles {
			switch strings.TrimPrefix(x, "/") {
			case a.adminR:
				s.Role = roleAdmin
			case a.viewR:
				if s.Role == "" {
					s.Role = roleView
				}
			}
		}
	}
	if s.Role == "" {
		return nil, fmt.Errorf("%w: %s", errNoRole, s.Name)
	}
	return s, nil
}
