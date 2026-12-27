package server

import (
	"fmt"
	"net/http/httptest"
	"portier/internal/proto"
	"testing"
	"time"
)

func TestPanelLogins(t *testing.T) {
	const at = "2026-12-27T08:17:00"
	for _, c := range []struct{ name, line, service, ip, user, outcome string }{
		// treść i kolejność według src/webui/webapplication.cpp i src/app/filelogger.cpp
		{"qB sukces", "(N) " + at + " - WebAPI login success. IP: 203.0.113.9", "qbittorrent", "203.0.113.9", "", "ok"},
		{"qB IPv6", "(N) " + at + " - WebAPI login success. IP: 2001:db8::9\r", "qbittorrent", "2001:db8::9", "", "ok"},
		{"qB mapowany", "(N) " + at + " - WebAPI login success. IP: ::ffff:203.0.113.9", "qbittorrent", "203.0.113.9", "", "ok"},
		{"qB porażka", "(W) " + at + " - WebAPI login failure. Reason: invalid credentials, attempt count: 3, IP: 203.0.113.9, username: admin", "qbittorrent", "203.0.113.9", "admin", "fail"},
		{"qB blokada", "(W) " + at + " - WebAPI login failure. Reason: IP has been banned, IP: ::ffff:203.0.113.9, username: a: b", "qbittorrent", "203.0.113.9", "a: b", "fail"},
		{"qB konto udaje adres", "(W) " + at + " - WebAPI login failure. Reason: invalid credentials, attempt count: 1, IP: 203.0.113.9, username: 192.0.2.1", "qbittorrent", "203.0.113.9", "192.0.2.1", "fail"},
		{"qB po polsku", "(N) " + at + " - Sukces logowania WebAPI. IP: 203.0.113.9", "qbittorrent", "203.0.113.9", "", "ok"},
		{"qB po polsku źle", "(W) " + at + " - Błąd logowania WebAPI. Powód: nieprawidłowe dane uwierzytelniające, liczba prób: 1, IP:203.0.113.9, nazwa użytkownika: jan", "qbittorrent", "203.0.113.9", "jan", "fail"},
		{"qB po polsku IPv6", "(W) " + at + " - Błąd logowania WebAPI. Powód: nieprawidłowe dane uwierzytelniające, liczba prób: 1, IP:2001:db8::9, nazwa użytkownika: jan", "qbittorrent", "2001:db8::9", "jan", "fail"},
		{"qB po chińsku", "(W) " + at + " - WebAPI 登录失败。原因：凭证无效，尝试次数：2，IP：203.0.113.9，用户名：admin", "qbittorrent", "203.0.113.9", "admin", "fail"},
		{"qB po francusku", "(N) " + at + " - Authentification à l'API Web réussie. IP : 203.0.113.9", "qbittorrent", "203.0.113.9", "", "ok"},
		{"qB torrent", "(N) " + at + ` - Added new torrent. Torrent: "logged in from 192.0.2.1"`, "", "", "", ""},
		{"qB nasłuch", "(N) " + at + " - WebUI: Now listening on IP: 192.0.2.4, port: 8080", "", "", "", ""},
		// UltraVNC: addon/ms-logon/logging/logging.cpp
		{"Ultra hasło", "27/12/2026 08:17:00\tPassword authentication accepted from 203.0.113.9 (Interactive) (ID:4)", "vnc", "203.0.113.9", "", "ok"},
		{"Ultra konto", `27/12/2026 08:17:00	Authentication accepted from 203.0.113.9 using BIURO\jan account `, "vnc", "203.0.113.9", `BIURO\jan`, "ok"},
		{"Ultra źle", "27/12/2026 08:17:00\tInvalid attempt from client 203.0.113.9", "vnc", "203.0.113.9", "", "fail"},
		{"Ultra odmowa", "27/12/2026 08:17:00\tConnection rejected from client 203.0.113.9 using jan account ", "vnc", "203.0.113.9", "jan", "fail"},
		{"Ultra połączenie", "27/12/2026 08:17:00\tConnection received from 203.0.113.9", "", "", "", ""},
		{"Ultra koniec", "27/12/2026 08:17:00\tClient 203.0.113.9 using jan account disconnected (Interactive) (ID:4)", "", "", "", ""},
	} {
		e, f := NewParser().Parse("t", &Batch{Source: "file", Name: "x"}, Line{S: c.line}, 3600, tNow)
		if f == "" {
			t.Errorf("%s: nieznany format", c.name)
		}
		if c.service == "" {
			if e != nil {
				t.Errorf("%s: %+v", c.name, e)
			}
			continue
		}
		if e == nil || e.Kind != "login" || e.Service != c.service || e.IP != c.ip || e.User != c.user || e.Outcome != c.outcome {
			t.Errorf("%s: %+v", c.name, e)
			continue
		}
		if got := time.UnixMilli(e.Ts).UTC().Format("15:04"); got != "07:17" {
			t.Errorf("%s: czas %s", c.name, got)
		}
		if c.service == "qbittorrent" && !proto.QBitLogin.MatchString(c.line) {
			t.Errorf("%s: agent tego nie wyśle", c.name)
		}
	}
	if proto.QBitLogin.MatchString("(N) " + at + ` - Added new torrent. Torrent: "a"`) {
		t.Error("agent wysyła nazwy torrentów")
	}
}

func TestVNCWindowsEvents(t *testing.T) {
	for _, c := range []struct{ provider, text, ip, user, outcome string }{
		// TightVNC: tvnserver-app/WinEventLogWriter.cpp
		{"tvnserver", "Authentication passed by 203.0.113.9", "203.0.113.9", "", "ok"},
		{"tvnserver", "Authentication failed from 203.0.113.9", "203.0.113.9", "", "fail"},
		{"tvnserver", "Service has been started successfully", "", "", ""},
		{"UltraVNC", "27/12/2026 08:17:00\tInvalid attempt from client 203.0.113.9\n", "203.0.113.9", "", "fail"},
		{"UltraVNC", "27/12/2026 08:17:00\tConnection received from 203.0.113.9\n", "", "", ""},
		{"VNC Server", "Connections: authenticated: 203.0.113.9::55645 (UDP), as jan (d permissions)", "203.0.113.9", "jan", "ok"},
		{"VNC Server", "Connections: authenticated: jan@example.com (from 203.0.113.9::44205), as jan (f permissions)", "203.0.113.9", "jan", "ok"},
		{"VNC Server", "Connections: disconnected: 203.0.113.9::49826 (TCP) ([AuthFailure] The username was not recognized, or the password is incorrect)", "203.0.113.9", "", "fail"},
		{"VNC Server", "Connections: disconnected: [2001:db8::94]::51000 (TCP) ([AuthFailure] The username was not recognized)", "2001:db8::94", "", "fail"},
		{"VNC Server", "Connections: connected: 203.0.113.9::49826 (TCP)", "", "", ""},
		{"VNC Server", "Connections: disconnected: 203.0.113.9::60526 (UDP) ([IdleTimeout] The authentication period has timed out.)", "", "", ""},
	} {
		x := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='` + c.provider + `'/><EventID Qualifiers='2'>257</EventID><TimeCreated SystemTime='2026-12-27T07:17:00.1234567Z'/><Channel>Application</Channel></System><EventData><Data>` + c.text + `</Data></EventData></Event>`
		e, f := NewParser().Parse("t", &Batch{Source: "winevent", Name: "Windows: logowania VNC"}, Line{S: x}, 3600, tNow)
		if f == "" || (e == nil) != (c.outcome == "") {
			t.Errorf("%s: %q %+v", c.text, f, e)
			continue
		}
		if e != nil && (e.Service != "vnc" || e.IP != c.ip || e.User != c.user || e.Outcome != c.outcome || time.UnixMilli(e.Ts).UTC().Hour() != 7) {
			t.Errorf("%s: %+v", c.text, e)
		}
	}
}

func TestConnPanelLogin(t *testing.T) {
	s := testStore(t)
	now := time.Now().Format("2006-01-02T15:04:05")
	_, tz := time.Now().Zone()
	in := func(proc, ip string, port int) Conn { return Conn{Dir: "in", Proc: proc, IP: ip, Port: port, Open: 1} }
	if err := s.Ingest(&Payload{Agent: "srv", TZ: tz, HasConn: true, Conns: []Conn{in("winvnc", "203.0.113.50", 5900), in("winvnc", "203.0.113.51", 5900), in("winvnc", "203.0.113.52", 5900), in("qbittorrent", "203.0.113.50", 8080), in("qbittorrent", "203.0.113.51", 8080), in("deluge-web", "203.0.113.50", 8112)},
		Batches: []Batch{{Source: "file", Name: "x", Lines: []Line{
			{S: "(N) " + now + " - WebAPI login success. IP: 203.0.113.50"}, {S: "(W) " + now + " - WebAPI login failure. Reason: invalid credentials, attempt count: 1, IP: 203.0.113.51, username: admin"},
			{S: time.Now().Format("02/01/2006 15:04:05") + "\tAuthentication accepted from 203.0.113.51 using jan account "}, {S: time.Now().Format("02/01/2006 15:04:05") + "\tConnection received from 203.0.113.52"},
		}}}}); err != nil {
		t.Fatal(err)
	}
	v, err := (&Server{st: s, book: s.book}).connList(httptest.NewRequest("GET", "/api/conns?h=24", nil))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"203.0.113.50 5900": "unknown Brak śladu w logach", "203.0.113.51 5900": "ok Tak, konto jan", "203.0.113.52 5900": "unknown Brak śladu w logach",
		"203.0.113.50 8080": "ok Tak", "203.0.113.51 8080": "fail Nie, 1 nieudana próba", "203.0.113.50 8112": "unknown Nie wiadomo"}
	n := 0
	for _, x := range v.(map[string]any)["rows"].([]*ConnRow) {
		k := fmt.Sprint(x.IP, " ", x.Port)
		n++
		if got := x.Login.State + " " + x.Login.Text; got != want[k] {
			t.Errorf("%s: %q, ma być %q", k, got, want[k])
		}
	}
	if n != len(want) {
		t.Error(n)
	}
}
