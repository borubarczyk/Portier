package server

import (
	"fmt"
	"net/http/httptest"
	"portier/internal/proto"
	"strings"
	"testing"
	"time"
)

func TestAppFormats(t *testing.T) {
	for _, c := range []struct{ src, line, want string }{
		{"file", "2026-09-24 22:33:47.9|Warn|Auth|Auth-Failure ip 192.168.1.52 username 'admin'", "login 192.168.1.52 admin fail Nieudane logowanie przez Sonarr na konto admin"},
		{"file", "2026-09-24 22:33:54.0|Info|Auth|Auth-Success ip 192.168.1.52 username 'x' ip 192.0.2.1'", "login 192.168.1.52 x' ip 192.0.2.1 ok Zalogowanie przez Sonarr na konto x' ip 192.0.2.1"},
		{"nexterm", `{"account":"3","action":"entry.ssh_connect","rid":"5","ip":"192.168.1.20","ua":"M"}`, "login 192.168.1.20 nexterm#3 ok Sesja SSH przez Nexterm, konto nr 3, serwer nr 5"},
		{"nexterm", `{"account":"3","action":"entry.ssh_disconnect","ip":"192.168.1.20"}`, "logout 192.168.1.20 nexterm#3  Rozłączenie Nexterm, konto nexterm#3"},
		{"nexterm", `{"account":"","action":"user.login_failed","ip":"192.168.1.20"}`, "login 192.168.1.20  fail Logowanie do Nexterm, nieudane"},
	} {
		e, _ := NewParser().Parse("t", &Batch{Source: c.src, Name: "Logowania sonarr"}, Line{S: c.line}, 3600, tNow)
		if e == nil {
			t.Fatal(c.line)
		}
		if got := fmt.Sprintf("%s %s %s %s %s", e.Kind, e.IP, e.User, e.Outcome, e.Text); got != c.want {
			t.Errorf("%q\n%q", got, c.want)
		}
	}
	if e, f := parse1(NewParser(), "container", `172.20.0.4 - 29/Dec/2026:12:30:24 +0000 "GET /index.php" 200`); e != nil || f != webDup {
		t.Fatal(f, e)
	}
}

func TestGuestBehindProxy(t *testing.T) {
	st := testStore(t)
	now := time.Now().Add(-10 * time.Second)
	in := func(p *Payload) {
		t.Helper()
		if err := st.Ingest(p); err != nil {
			t.Fatal(err)
		}
	}
	npm := func(client, host string, at time.Time) Line {
		return Line{S: fmt.Sprintf(`[%s] - 200 200 - POST https %s "/login" [Client %s] [Length 1] [Gzip -] [Sent-to 192.168.1.55] "M" "-"`, at.Format("02/Jan/2006:15:04:05 -0700"), host, client)}
	}
	auth := func(what string, at time.Time) Line {
		return Line{S: at.UTC().Format("2006-01-02 15:04:05.0") + "|Warn|Auth|Auth-" + what + " ip 192.168.1.52 username 'admin'"}
	}
	in(&Payload{Agent: "www", IPs: []string{"192.168.1.52"}, Batches: []Batch{{Source: "file", Name: "Logi npm", Image: "nginx-proxy-manager", Lines: []Line{npm("203.0.113.9", "sonarr.example.com", now), npm("203.0.113.10", "inna.example.com", now)}}}})
	app := func(l ...Line) {
		in(&Payload{Agent: "app", IPs: []string{"192.168.1.55"}, Batches: []Batch{{Source: "file", Name: "Logowania sonarr", Lines: l}}})
	}
	app(auth("Failure", now), auth("Success", now.Add(-time.Minute))) // drugiego nie ma w logu proxy
	if st.ips["192.168.1.52"] != nil && st.ips["192.168.1.52"].LoginFail > 0 {
		t.Fatal("nieudane logowanie nie może obciążać proxy")
	}
	st.findGuests(time.Now())
	l, err := st.Events("service='sonarr' AND source='Logowania sonarr'", 5)
	if err != nil || len(l) != 2 {
		t.Fatal(err, l)
	}
	for _, e := range l {
		if e.Outcome == "fail" && (e.IP != "203.0.113.9" || !strings.Contains(e.Text, "dopasowany po czasie")) || e.Outcome == "ok" && e.IP != "192.168.1.52" {
			t.Fatalf("%+v", e)
		}
	}
	if st.ips["203.0.113.9"].LoginFail != 1 || len(st.held) != 1 {
		t.Fatal(st.ips["203.0.113.9"], len(st.held))
	}
	st.findGuests(time.Now().Add(5 * time.Minute))
	if len(st.held) != 0 {
		t.Fatal("po kilku minutach przestajemy szukać")
	}
	// dwie osoby w tej samej chwili: nie zgadujemy
	at := now.Add(5 * time.Second)
	in(&Payload{Agent: "www", IPs: []string{"192.168.1.52"}, Batches: []Batch{{Source: "file", Name: "Logi npm", Lines: []Line{npm("203.0.113.21", "sonarr.example.com", at.Add(time.Second)), npm("203.0.113.22", "sonarr.example.com", at.Add(time.Second))}}}})
	app(auth("Success", at.Add(3*time.Second)))
	st.findGuests(time.Now())
	if len(st.held) != 1 {
		t.Fatal("niepewny gość")
	}
}

func TestDockerBoxAndControl(t *testing.T) {
	st := testStore(t)
	in := func(b Batch) {
		t.Helper()
		if err := st.Ingest(&Payload{Agent: "srv", Boxes: map[string]string{"172.18.0.6": "nexterm"}, Batches: []Batch{b}}); err != nil {
			t.Fatal(err)
		}
	}
	in(Batch{Source: "container", Name: "Kontener adguard", Lines: []Line{{S: "2026/12/27 18:25:27.564461 [info] webapi: successful login user=home ip=172.18.0.6"}}})
	l, err := st.Events("kind='login'", 5)
	if err != nil || len(l) != 1 || l[0].Name != "nexterm" || !strings.HasSuffix(l[0].Text, "z kontenera nexterm") || l[0].User != "home" {
		t.Fatalf("%v %+v", err, l)
	}
	proxy := func(method string, code int) {
		in(Batch{Source: "container", Name: "Kontener docker-socket-proxy", Lines: []Line{{S: fmt.Sprintf(`::ffff:192.168.1.58:35512 [%s] dockerfrontend dockerbackend/dockersocket 0/0/0/1/1 %d 2 - - ---- 5/5/0/0/0 0/0 "%s /containers/x/stop HTTP/1.1"`, time.Now().Format("02/Jan/2006:15:04:05.000"), code, method)}}})
	}
	proxy("GET", 200)
	proxy("POST", 403)
	if x := titles(t, st); x != "" {
		t.Fatal(x)
	}
	proxy("POST", 204)
	proxy("DELETE", 204)
	if x := titles(t, st); x != "Ktoś steruje Dockerem przez sieć;" {
		t.Fatal(x)
	}
}

func TestSourceStates(t *testing.T) {
	st := testStore(t)
	srv := &Server{st: st, book: st.book}
	var ssh []Line
	at := time.Now().Add(-time.Hour)
	for i := range 40 {
		ssh = append(ssh, Line{T: at.Add(time.Duration(i) * 30 * time.Second).UnixMilli(), S: fmt.Sprintf("2026-12-30T08:00:00Z srv sshd[%d]: Connection closed by 192.168.1.55 port %d", i+1, 40000+i)})
	}
	if err := st.Ingest(&Payload{Agent: "srv", Offers: []string{"Sesje nexterm"}, Quiet: []proto.Quiet{{Name: "Kontener outline"}}, Batches: []Batch{{Source: "auth", Name: "Logowania systemowe", Lines: ssh}}}); err != nil {
		t.Fatal(err)
	}
	state := func(name, want string) {
		t.Helper()
		l, _ := st.sourceViews()
		for _, v := range l {
			if v.Name == name {
				if v.State != want {
					t.Fatal(name, v.State, v.Why)
				}
				return
			}
		}
		t.Fatal("brak", name)
	}
	state("Kontener outline", "silent")
	state("Sesje nexterm", "offer")
	if len(st.readFor("srv")) != 0 {
		t.Fatal("bez zgody nic nie czytamy")
	}
	if err := st.setRead("srv", "Sesje nexterm", true); err != nil {
		t.Fatal(err)
	}
	state("Sesje nexterm", "ok")
	if l := st.readFor("srv"); len(l) != 1 || l[0] != "Sesje nexterm" {
		t.Fatal(l)
	}
	v, err := srv.sourceOne(httptest.NewRequest("GET", "/api/source?agent=srv&name=Logowania+systemowe", nil))
	if err != nil {
		t.Fatal(err)
	}
	if p := v.(map[string]any)["probes"].([]probeView); len(p) != 1 || p[0].IP != "192.168.1.55" || p[0].N != 40 || p[0].Every != 30 {
		t.Fatal(p)
	}
}

func TestBlur(t *testing.T) {
	a, b := blur(`msg="ok" requestId=k3Jx9QpLmZ81aBcD`), blur(`msg="ok" requestId=Zz81mPq0LkXwRt55`)
	if a != b || !strings.Contains(a, "requestId") && !strings.Contains(a, "#") {
		t.Fatal(a, b)
	}
	if x := blur("Successfully synchronized ldap-federation-provider"); strings.Contains(x, "#") {
		t.Fatal(x)
	}
}
