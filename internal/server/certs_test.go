package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const tDay = 24 * time.Hour

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64

// issue wystawia certyfikat; bez urzędu podpisuje się sam.
func (ca *testCA) issue(t *testing.T, left, life time.Duration, names ...string) (tls.Certificate, *testCA) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	end := time.Now().Add(left)
	x := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: end.Add(-life), NotAfter: end, DNSNames: names, Subject: pkix.Name{CommonName: fmt.Sprint("test ", serial)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	parent, sign := x, k
	if ca != nil {
		parent, sign = ca.cert, ca.key
	} else if len(names) == 0 {
		x.IsCA, x.BasicConstraintsValid, x.KeyUsage, x.ExtKeyUsage = true, true, x509.KeyUsageCertSign, nil
	}
	der, err := x509.CreateCertificate(rand.Reader, x, parent, &k.PublicKey, sign)
	if err != nil {
		t.Fatal(err)
	}
	y, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, &testCA{y, k}
}

func tlsServer(t *testing.T, c tls.Certificate) (*httptest.Server, string) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("Portier wysłał żądanie HTTP") }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, s.Listener.Addr().String()
}

func testCerts(t *testing.T, to func(addr string, strict bool) (string, error)) (*Certs, *testCA) {
	c := NewCerts(t.Context(), testStore(t), false)
	_, ca := (*testCA)(nil).issue(t, 3650*tDay, 3650*tDay)
	c.roots = x509.NewCertPool()
	c.roots.AddCert(ca.cert)
	c.dial = func(ctx context.Context, addr string, strict bool) (net.Conn, error) {
		a, err := to(addr, strict)
		if err != nil {
			return nil, err
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", a)
	}
	return c, ca
}

func openAlerts(t *testing.T, s *Store) string {
	t.Helper()
	l, err := s.Alerts()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range l {
		out = append(out, a.Title)
	}
	return strings.Join(out, "; ")
}

func TestCertAlerts(t *testing.T) {
	srv := ""
	c, ca := testCerts(t, func(string, bool) (string, error) { return srv, nil })
	use := func(left, life time.Duration, from *testCA, names ...string) *Cert {
		t.Helper()
		k, _ := from.issue(t, left, life, names...)
		_, srv = tlsServer(t, k)
		x, err := c.Add("Strona.example.com")
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	name, h := "strona.example.com", time.Hour
	for _, s := range []struct {
		left, life   time.Duration
		ca           *testCA
		name, state  string
		alert, title string
	}{
		{60 * tDay, 90 * tDay, ca, name, "ok", "", ""},
		{20*tDay + h, 90 * tDay, ca, name, "soon", "za 20 dni", ""},
		{6*tDay + h, 90 * tDay, ca, name, "soon", "za 6 dni", ""}, // poprzedni alarm znika
		{5*h + h/2, 90 * tDay, ca, name, "soon", "za 5 godzin", ""},
		{-h, 90 * tDay, ca, name, "expired", "wygasł", ""},
		{80 * tDay, 90 * tDay, ca, name, "ok", "", ""}, // odnowiony, alarm zamknięty
		{80 * tDay, 90 * tDay, ca, "inna.example.com", "name", "inną nazwę", ""},
		{20 * tDay, 45 * tDay, ca, name, "ok", "", ""}, // krótki certyfikat odnawia się później
		{300 * tDay, 365 * tDay, nil, name, "own", "", ""},
		{3 * tDay, 365 * tDay, nil, name, "soon", "za 2 dni", ""},
		{60 * tDay, 90 * tDay, ca, "*.example.com", "ok", "", ""},
	} {
		x := use(s.left, s.life, s.ca, s.name)
		got := openAlerts(t, c.st)
		if x.State != s.state || (s.alert == "") != (got == "") || !strings.Contains(got, s.alert) || strings.Contains(got, ";") {
			t.Fatalf("%v z %v (%s): stan %s (%s), alarmy %q", s.left, s.life, s.name, x.State, x.Text, got)
		}
	}
	// ten sam próg i certyfikat zgłasza się raz, także po ręcznym zamknięciu
	use(6*tDay, 90*tDay, ca, name)
	n := 0
	c.st.onLive = func(_ []*Event, a []*Alert) { n += len(a) }
	if _, err := c.st.db.Exec(`UPDATE alerts SET ack=1,ack_by='admin' WHERE ack=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Check(name + ":443"); err != nil || n != 0 || openAlerts(t, c.st) != "" {
		t.Fatal(err, n, openAlerts(t, c.st))
	}
	// brak odpowiedzi nie zamyka ani nie tworzy alarmu, a dane zostają
	use(4*tDay, 90*tDay, ca, name)
	before := openAlerts(t, c.st)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	srv = l.Addr().String()
	l.Close()
	x, err := c.Check(name + ":443")
	if err != nil || x.State != "err" || x.To == 0 || !strings.Contains(x.Text, "nic nie słucha na porcie 443") || before == "" || openAlerts(t, c.st) != before {
		t.Fatalf("%v %+v %q", err, x, openAlerts(t, c.st))
	}
	if err := c.SetOff(x.Addr, true); err != nil || openAlerts(t, c.st) != "" {
		t.Fatal(err, openAlerts(t, c.st))
	}
	if _, err := c.Check(x.Addr); err == nil {
		t.Fatal("wyłączona domena nie powinna być sprawdzana")
	}
}

// Serwer bez TLS i serwer, który milczy.
func TestCertNoTLS(t *testing.T) {
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	c, _ := testCerts(t, func(string, bool) (string, error) { return plain.Listener.Addr().String(), nil })
	if x, err := c.Add("a.example.com:8443"); err != nil || x.State != "err" || !strings.Contains(x.Err, "nie ma HTTPS") {
		t.Fatalf("%v %+v", err, x)
	}
	mute, _ := net.Listen("tcp", "127.0.0.1:0")
	defer mute.Close()
	c.dial = func(context.Context, string, bool) (net.Conn, error) { return net.Dial("tcp", mute.Addr().String()) }
	at := time.Now()
	_, _, err := c.fetch("a.example.com:443", "a.example.com", false, 200*time.Millisecond)
	if err == nil || time.Since(at) > 3*time.Second || !strings.Contains(certErr(err, "443"), "na czas") {
		t.Fatal(err, time.Since(at))
	}
}

// Router nie wpuszcza na własny publiczny adres, więc pytamy wprost serwer WWW.
func TestCertDirect(t *testing.T) {
	good, router := "", ""
	c, ca := testCerts(t, func(addr string, strict bool) (string, error) {
		if !strict {
			t.Error("nazwa z logu musi mieć ograniczony zakres adresów")
		}
		if addr == "192.168.1.5:443" {
			return good, nil
		}
		return router, nil
	})
	k, _ := ca.issue(t, 60*tDay, 90*tDay, "a.example.com")
	_, good = tlsServer(t, k)
	k, _ = (*testCA)(nil).issue(t, 60*tDay, 90*tDay, "router.example.com")
	_, router = tlsServer(t, k)
	c.st.agentIPs["www"] = map[string]bool{"192.168.1.5": true, "2001:db8::1": true}
	if _, err := c.st.db.Exec(`INSERT INTO certs(addr,agent,seen) VALUES('a.example.com:443','www',1),('b.example.com:443','www',1)`); err != nil {
		t.Fatal(err)
	}
	if x, err := c.Check("a.example.com:443"); err != nil || x.State != "ok" || !x.Direct || x.IP != "192.168.1.5" {
		t.Fatalf("%v %+v", err, x)
	}
	// domyślny certyfikat pod nazwą, która nigdy nie miała własnego, nie alarmuje
	if x, err := c.Check("b.example.com:443"); err != nil || x.State != "foreign" || openAlerts(t, c.st) != "" {
		t.Fatalf("%v %+v %s", err, x, openAlerts(t, c.st))
	}
}

func TestCertAllowed(t *testing.T) {
	c := NewCerts(t.Context(), testStore(t), false)
	c.st.agentIPs["www"] = map[string]bool{"192.168.1.5": true, "127.0.0.1": true}
	for ip, want := range map[string]bool{"203.0.113.5": true, "2001:db8::5": true, "192.168.1.5": true, "::ffff:192.168.1.5": true, "192.168.1.6": false, "::ffff:10.0.0.1": false,
		"127.0.0.1": false, "::1": false, "169.254.169.254": false, "0.0.0.0": false, "224.0.0.1": false, "fd00::1": false, "100.64.0.1": false} {
		if got := c.allowed(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	// prawdziwe połączenie: ograniczenie działa po rozwiązaniu nazwy
	k, _ := (*testCA)(nil).issue(t, tDay, tDay, "localhost")
	_, addr := tlsServer(t, k)
	_, port, _ := net.SplitHostPort(addr)
	if _, _, err := c.fetch("localhost:"+port, "localhost", true, 5*time.Second); err == nil || !strings.Contains(certErr(err, port), "sieci lokalnej") {
		t.Fatal(err)
	}
	if x, err := c.Add("127.0.0.1:" + port); err != nil || x.Got == 0 { // admin może wszędzie
		t.Fatalf("%v %+v", err, x)
	}
}

func TestCertDiscover(t *testing.T) {
	c := NewCerts(t.Context(), testStore(t), false)
	s, now := c.st, time.Now()
	if err := s.book.Put(Address{IP: "203.0.113.10", Name: "Dom", Trusted: true}); err != nil {
		t.Fatal(err)
	}
	add := func(host, ip string, status, n int, tag string, every time.Duration) {
		t.Helper()
		for i := range n {
			if _, err := s.db.Exec(`INSERT INTO events(ts,agent,kind,ip,target,status,path,tag) VALUES(?,'www','web',?,?,?,'/',?)`, now.Add(-time.Duration(i)*every).UnixMilli(), ip, host, status, tag); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("Dom.example.com:443", "203.0.113.10", 200, 3, "", time.Minute)
	add("blog.example.com", "203.0.113.77", 200, 25, "", 2*time.Hour)
	add("raz.example.com", "203.0.113.78", 200, 25, "", time.Minute)       // jeden dzień
	add("malo.example.com", "203.0.113.78", 200, 5, "", 20*time.Hour)      // za mało żądań
	add("przekierowanie.example.com", "203.0.113.78", 301, 60, "", tDay/8) // domyślna strona przekierowuje każdego
	add("skaner.example.com", "203.0.113.79", 200, 60, "scanner", tDay/8)
	add("inny-port.example.com:8443", "203.0.113.10", 200, 9, "", time.Hour)
	for _, h := range []string{"192.0.2.1", "192.0.2.1:443", "localhost", "a.localhost", "serwer", "[2001:db8::1]", "a b.example.com", "../etc/passwd", "x.123"} {
		add(h, "203.0.113.10", 200, 9, "", time.Hour)
	}
	if err := c.discover(now); err != nil {
		t.Fatal(err)
	}
	names := func() string {
		l, err := c.list()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range l {
			out = append(out, x.Addr)
		}
		return strings.Join(out, " ")
	}
	if got := names(); got != "blog.example.com:443 dom.example.com:443" {
		t.Fatal(got)
	}
	// limit: nowe się nie mieszczą, znane dalej się odświeżają
	for i := range certMax {
		add(fmt.Sprintf("s%d.example.com", i), "203.0.113.10", 200, 4, "", time.Minute)
	}
	if err := c.discover(now); err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(names())); n != certMax {
		t.Fatal(n)
	}
	// domena, z której nikt już nie korzysta, znika; wyłączona i ręczna zostają
	if _, err := s.db.Exec(`UPDATE certs SET off=1 WHERE addr LIKE 'blog%'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO certs(addr,manual) VALUES('nas.example.com:5001',1)`); err != nil {
		t.Fatal(err)
	}
	if err := c.discover(now.Add(60 * tDay)); err != nil {
		t.Fatal(err)
	}
	if got := names(); got != "nas.example.com:5001 blog.example.com:443" {
		t.Fatal(got)
	}
}

func TestCertAddr(t *testing.T) {
	for in, want := range map[string]string{"Blog.Example.com": "blog.example.com:443", " https://blog.example.com/a?b ": "blog.example.com:443", "nas.example.com:5001": "nas.example.com:5001", "nas": "nas:443",
		"192.168.1.2:8443": "192.168.1.2:8443", "2001:db8::1": "[2001:db8::1]:443", "[2001:db8::1]:8443": "[2001:db8::1]:8443", "żółw.example.com": "xn--w-uga1v8h.example.com:443",
		"": "", "a b": "", "a:0": "", "a:99999": "", "http://a.example.com": "", "a|b": "", "a%.example.com": "", "fe80::1%eth0": ""} {
		if got, err := certAddr(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

func TestCertDemoAndBackup(t *testing.T) {
	c := NewCerts(t.Context(), testStore(t), true)
	if err := c.demoData(time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := openAlerts(t, c.st); !strings.Contains(got, "nextcloud.example.com kończy się za 6 dni") {
		t.Fatal(got)
	}
	if _, err := c.Add("a.example.com"); err != errCertDemo {
		t.Fatal(err)
	}
	if err := c.Delete("nas.example.com:5001"); err != nil {
		t.Fatal(err)
	}
	l, err := c.list()
	if err != nil || len(l) != 6 || l[0].State != "soon" || l[5].State != "off" {
		t.Fatalf("%v %+v", err, l)
	}
}
