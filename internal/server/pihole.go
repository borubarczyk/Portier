package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Pi-hole od wersji 6. Korzysta z tej samej drogi co AdGuard: zapytania
// zamieniamy na ten sam zapis, a dalej wszystko jest wspólne.

const kindPihole = "pihole"

var errPiholeAuth = errors.New("Pi-hole nie wpuszcza Portiera")

type piSession struct {
	sid  string
	open bool // Pi-hole bez hasła
}

type piAuth struct {
	Session *struct {
		Valid   bool    `json:"valid"`
		TOTP    bool    `json:"totp"`
		SID     *string `json:"sid"`
		Message string  `json:"message"`
	} `json:"session"`
}

// isPihole rozpoznaje Pi-hole po odpowiedzi, której nie daje żadna inna usługa.
func (a *AdGuard) isPihole(ctx context.Context) (bool, error) {
	rq, err := http.NewRequestWithContext(ctx, "GET", a.base+"/api/auth", nil)
	if err != nil {
		return false, err
	}
	rs, err := a.http.Do(rq)
	if err != nil {
		return false, netReason("serwer", err)
	}
	defer rs.Body.Close()
	var v piAuth
	return json.NewDecoder(io.LimitReader(rs.Body, 1<<16)).Decode(&v) == nil && v.Session != nil, nil
}

func (a *AdGuard) piLogin(ctx context.Context) error {
	b, _ := json.Marshal(map[string]string{"password": a.pass})
	rq, err := http.NewRequestWithContext(ctx, "POST", a.base+"/api/auth", bytes.NewReader(b))
	if err != nil {
		return err
	}
	rs, err := a.http.Do(rq)
	if err != nil {
		return netReason("Pi-hole", err)
	}
	defer rs.Body.Close()
	fail := func(t string) error { return fmt.Errorf("%w: "+t, errPiholeAuth) }
	if rs.StatusCode == 404 {
		return errors.New("pod tym adresem nie ma API Pi-hole.\nPotrzebna jest wersja 6 lub nowsza")
	}
	if rs.StatusCode == 429 {
		return fail("za dużo prób logowania albo otwartych sesji, spróbuj za kilka minut.\nTo jeszcze nie znaczy, że hasło jest złe")
	}
	var v piAuth
	if json.NewDecoder(io.LimitReader(rs.Body, 1<<16)).Decode(&v) != nil || v.Session == nil {
		return errors.New("pod tym adresem odpowiada coś innego niż Pi-hole.\nPewnie proxy pokazuje własne logowanie. Wpisz bezpośredni adres Pi-hole, np. http://192.168.1.5")
	}
	switch {
	case v.Session.Valid && v.Session.SID != nil:
		a.pi.sid = *v.Session.SID
	case v.Session.Valid:
		a.pi.open = true
	case v.Session.TOTP || rs.StatusCode == 400:
		return fail("to konto ma weryfikację dwuetapową.\nUtwórz w Pi-hole hasło aplikacji (Settings, Web interface / API, Configure app password) i wpisz je tutaj")
	default:
		return fail("złe hasło.\nWpisz hasło do panelu Pi-hole albo hasło aplikacji. Loginu nie ma")
	}
	return nil
}

// piGet loguje się w razie potrzeby. Sesja wygasa po pół godzinie bez użycia.
func (a *AdGuard) piGet(ctx context.Context, path string, out any) error {
	for try := 0; ; try++ {
		if a.pi.sid == "" && !a.pi.open {
			if err := a.piLogin(ctx); err != nil {
				return err
			}
		}
		rq, err := http.NewRequestWithContext(ctx, "GET", a.base+"/api/"+path, nil)
		if err != nil {
			return err
		}
		rq.Header.Set("X-FTL-SID", a.pi.sid)
		rs, err := a.http.Do(rq)
		if err != nil {
			return netReason("Pi-hole", err)
		}
		if rs.StatusCode == 401 && try == 0 {
			rs.Body.Close()
			*a.pi = piSession{}
			continue
		}
		defer rs.Body.Close()
		if rs.StatusCode != 200 {
			return fmt.Errorf("Pi-hole odpowiedział %s", rs.Status)
		}
		if json.NewDecoder(io.LimitReader(rs.Body, 32<<20)).Decode(out) != nil {
			return errors.New("Pi-hole zwrócił coś, czego nie rozumiem")
		}
		return nil
	}
}

// piLogout zwalnia miejsce: Pi-hole ma tylko kilkanaście sesji naraz.
func (a *AdGuard) piLogout() {
	if a.pi == nil || a.pi.sid == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if rq, err := http.NewRequestWithContext(ctx, "DELETE", a.base+"/api/auth", nil); err == nil {
		rq.Header.Set("X-FTL-SID", a.pi.sid)
		if rs, err := a.http.Do(rq); err == nil {
			rs.Body.Close()
		}
	}
	a.pi.sid = ""
}

func piBlocked(status string) bool {
	for _, p := range []string{"GRAVITY", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED", "SPECIAL_DOMAIN"} {
		if strings.HasPrefix(status, p) {
			return true
		}
	}
	return false
}

// piFetch zwraca zapytania nowsze niż ostatnio przeczytane, od najnowszego.
func (a *AdGuard) piFetch(ctx context.Context) ([]agEntry, error) {
	const page = 1000
	var all []agEntry
	newest, cursor := a.last, ""
	for start := 0; start < 40*page; start += page {
		var r struct {
			Queries []struct {
				Time   float64 `json:"time"`
				Domain string  `json:"domain"`
				Status string  `json:"status"`
				Client struct {
					IP   string `json:"ip"`
					Name string `json:"name"`
				} `json:"client"`
			} `json:"queries"`
			Cursor *int64 `json:"cursor"`
		}
		q := url.Values{"from": {strconv.FormatFloat(float64(a.last.UnixMicro())/1e6, 'f', 6, 64)}, "length": {strconv.Itoa(page)}, "start": {strconv.Itoa(start)}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		if err := a.piGet(ctx, "queries?"+q.Encode(), &r); err != nil {
			return nil, err
		}
		if r.Cursor != nil && cursor == "" { // dalsze strony liczymy od tego samego miejsca
			cursor = strconv.FormatInt(*r.Cursor, 10)
		}
		for _, x := range r.Queries {
			t := time.UnixMicro(int64(math.Round(x.Time * 1e6)))
			if !t.After(a.last) || x.Client.IP == "127.0.0.1" || x.Client.IP == "::1" { // własne pytania Pi-hole
				continue
			}
			if t.After(newest) {
				newest = t
			}
			e := agEntry{Time: t.Format(time.RFC3339Nano), Client: x.Client.IP}
			e.Info.Name, e.Question.Name = x.Client.Name, x.Domain
			if piBlocked(x.Status) {
				e.Reason = "Filtered"
			}
			all = append(all, e)
		}
		if len(r.Queries) < page {
			break
		}
	}
	a.last = newest
	return all, nil
}

// piCheck sprawdza dostęp i ustawienia, przez które danych byłoby mniej.
func (a *AdGuard) piCheck(ctx context.Context) (warning string, err error) {
	defer a.piLogout()
	var q struct {
		Queries []any `json:"queries"`
	}
	if err := a.piGet(ctx, "queries?length=1", &q); err != nil {
		return "", err
	}
	var c struct {
		Config struct {
			Misc struct {
				Privacy int `json:"privacylevel"`
			} `json:"misc"`
			DNS struct {
				Logging *bool `json:"queryLogging"`
			} `json:"dns"`
		} `json:"config"`
	}
	if a.piGet(ctx, "config", &c) == nil {
		if c.Config.DNS.Logging != nil && !*c.Config.DNS.Logging {
			return "W Pi-hole wyłączony jest dziennik zapytań. Włącz go w ustawieniach, inaczej nie będzie skąd brać danych.", nil
		}
		if c.Config.Misc.Privacy > 0 {
			return "Pi-hole ukrywa część danych (Privacy level), więc nie będzie widać wszystkich stron lub urządzeń.", nil
		}
	}
	return "", nil
}
