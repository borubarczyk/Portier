package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdGuardTellsWhy(t *testing.T) {
	for name, x := range map[string]struct {
		login func(http.ResponseWriter)
		first func(http.ResponseWriter)
		want  string
		auth  bool
	}{
		"złe hasło": {login: func(w http.ResponseWriter) {
			w.WriteHeader(403)
			io.WriteString(w, "invalid username or password\n")
		}, want: "zły login lub hasło", auth: true},
		"blokada": {login: func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "840")
			w.WriteHeader(429)
		}, want: "spróbuj za 15 minut", auth: true},
		"proxy gubi hasło": {login: func(w http.ResponseWriter) {}, want: "login i hasło są dobre", auth: true},
		"lista dostępu": {first: func(w http.ResponseWriter) {
			w.Header().Set("WWW-Authenticate", "Basic")
			w.WriteHeader(401)
		}, want: "Access List", auth: true},
		"strona logowania": {first: func(w http.ResponseWriter) { io.WriteString(w, "<html>") }, want: "zwykła strona"},
	} {
		h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/control/login":
				x.login(w)
			case x.first != nil:
				x.first(w)
			default:
				w.WriteHeader(401)
			}
		}))
		var v any
		err := newAdGuard(agConfig{URL: h.URL, User: "dom", Password: "tajne-haslo"}).get(t.Context(), "querylog", &v)
		h.Close()
		if err == nil || !strings.Contains(err.Error(), x.want) || strings.Contains(err.Error(), "tajne-haslo") {
			t.Errorf("%s: %v", name, err)
		}
		if long := adGuardPause(err) > 15*time.Minute; long != x.auth {
			t.Errorf("%s: przerwa %v", name, adGuardPause(err))
		}
	}
	dead := httptest.NewServer(nil)
	u := dead.URL
	var v any
	if err := newAdGuard(agConfig{URL: strings.Replace(u, "http:", "https:", 1)}).get(t.Context(), "x", &v); err == nil || !strings.Contains(err.Error(), "bez HTTPS") {
		t.Error(err)
	}
	dead.Close()
	if err := newAdGuard(agConfig{URL: u}).get(t.Context(), "x", &v); err == nil || !strings.Contains(err.Error(), "nic nie działa") {
		t.Error(err)
	}
}
