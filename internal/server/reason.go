package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// netReason mówi, na czym utknęło połączenie, zamiast ogólnego „nie odpowiada”.
func netReason(who string, err error) error {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var rec tls.RecordHeaderError
	switch {
	case errors.As(err, &cert):
		return fmt.Errorf("%s ma certyfikat, któremu serwer Portiera nie ufa.\nJeśli to Twój własny certyfikat, zaznacz jego akceptację. Jeśli to adres IP, wpisz zamiast niego nazwę z certyfikatu", who)
	case errors.As(err, &rec), strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"):
		return fmt.Errorf("%s pod tym adresem działa bez HTTPS.\nZmień początek adresu na http://", who)
	case errors.As(err, &dns):
		return fmt.Errorf("serwer Portiera nie zna nazwy z tego adresu (%s).\nSprawdź pisownię albo wpisz adres IP", who)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("maszyna odpowiada, ale na tym porcie nic nie działa (%s).\nSprawdź numer portu i czy usługa jest uruchomiona", who)
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return fmt.Errorf("%s nie odpowiada: minął czas oczekiwania.\nSprawdź adres i czy zapora przepuszcza połączenie z serwera, na którym działa Portier. To on się łączy, a nie Twoja przeglądarka", who)
	}
	return fmt.Errorf("nie udało się połączyć (%s).\nSprawdź adres i czy usługa działa", who)
}

func isTimeout(err error) bool {
	var n net.Error
	return errors.As(err, &n) && n.Timeout()
}

var errAdGuardAuth = errors.New("AdGuard nie wpuszcza Portiera")

// authReason ustala, dlaczego AdGuard nie wpuścił Portiera. Na zwykłe zapytanie
// odsyła to samo przy złym haśle i przy blokadzie po kilku próbach, więc pytamy
// drugi raz przez stronę logowania, która podaje powód.
func (a *AdGuard) authReason(ctx context.Context, first *http.Response) error {
	fail := func(t string, x ...any) error { return fmt.Errorf("%w: "+t, append([]any{errAdGuardAuth}, x...)...) }
	if first.Header.Get("WWW-Authenticate") != "" {
		return fail("hasła pyta proxy przed AdGuardem, a nie on sam.\nW Nginx Proxy Manager to „Access List” przypisana do tej domeny. Zdejmij ją albo wpisz tu bezpośredni adres AdGuarda, np. http://192.168.1.5:3000")
	}
	b, _ := json.Marshal(map[string]string{"name": a.user, "password": a.pass})
	rq, err := http.NewRequestWithContext(ctx, "POST", a.base+"/control/login", bytes.NewReader(b))
	if err != nil {
		return fail("zły login lub hasło")
	}
	rq.Header.Set("Content-Type", "application/json")
	rs, err := a.http.Do(rq)
	if err != nil {
		return netReason("AdGuard", err)
	}
	defer rs.Body.Close()
	txt, _ := io.ReadAll(io.LimitReader(rs.Body, 4096))
	switch {
	case rs.StatusCode == 429:
		wait := "około 15 minut"
		if n, err := strconv.Atoi(rs.Header.Get("Retry-After")); err == nil && n > 0 {
			wait = plural(n/60+1, "minutę", "minuty", "minut")
		}
		return fail("zablokował logowanie po kilku nieudanych próbach, spróbuj za %s.\nTo jeszcze nie znaczy, że hasło jest złe. Gdy AdGuard stoi za proxy, blokada obejmuje wszystkich, którzy przez nie wchodzą. Ponowne uruchomienie AdGuarda zdejmuje ją od razu", wait)
	case rs.StatusCode == 200:
		return fail("login i hasło są dobre, ale proxy po drodze nie przekazuje ich dalej.\nWpisz bezpośredni adres AdGuarda, np. http://192.168.1.5:3000")
	case (rs.StatusCode == 403 || rs.StatusCode == 400) && strings.Contains(string(txt), "invalid username or password"):
		return fail("zły login lub hasło.\nWpisz to samo konto, którym wchodzisz do panelu AdGuarda. Jeśli wchodzisz tam przez Keycloak lub inne wspólne logowanie, to inne konto: potrzebne jest to z pliku AdGuardHome.yaml (sekcja users). Wielkość liter ma znaczenie. Po 5 nieudanych próbach AdGuard zablokuje logowanie na 15 minut")
	}
	return fail("odmowa (kod %d) przyszła raczej od proxy lub wspólnego logowania przed AdGuardem niż od niego.\nWpisz bezpośredni adres AdGuarda, np. http://192.168.1.5:3000", first.StatusCode)
}

// adGuardPause: po odmowie czekamy dłużej niż trwa blokada, żeby jej nie przedłużać.
func adGuardPause(err error) time.Duration {
	if errors.Is(err, errAdGuardAuth) || errors.Is(err, errPiholeAuth) {
		return 20 * time.Minute
	}
	return 10 * time.Second
}
