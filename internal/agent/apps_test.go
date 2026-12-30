package agent

import (
	"database/sql"
	"net/netip"
	"os"
	"path/filepath"
	"portier/internal/proto"
	"strings"
	"testing"
	"time"
)

func TestWorth(t *testing.T) {
	docker := []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")}
	for s, want := range map[string]bool{
		"from 203.0.113.9 port 5": true, "a 10.0.0.1:5555 b": true, "[::ffff:192.168.1.5]:80": true, "user ip=192.168.1.5,": true, "ip:192.168.1.5": true, "from 2001:db8::7 port 5": true, "koniec 192.168.1.5.": true,
		"listening on 0.0.0.0:8080": false, "http://127.0.0.1/ping": false, "::1 ok": false, "Sonarr v4.0.20.3 started": false, "version 4.0.20.3014": false, "16:09:06.867780 start": false, "12:30:24 a": false, "beef cafe": false,
		"172.18.0.6 GET /": false, "successful login user=home ip=172.18.0.6": true, "172.18.0.6 dla 203.0.113.9": true, "172.19.0.6 GET /": true,
	} {
		if got := Worth(s, docker); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

func dockerRoot(t *testing.T, name, image string) (*Agent, string) {
	root := t.TempDir()
	dir := filepath.Join(root, "/var/lib/docker/containers/aaa")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "srv/logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := `{"ID":"aaa","Name":"/` + name + `","State":{"Running":true},"Config":{"Image":"` + image + `"},"MountPoints":{"/d":{"Source":"/srv","RW":true}},
 "NetworkSettings":{"Networks":{"a":{"IPAddress":"172.18.0.6","IPPrefixLen":16},"lan":{"IPAddress":"192.168.1.77","IPPrefixLen":24}}}}`
	for f, s := range map[string]string{"config.v2.json": cfg, "aaa-json.log": ""} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &Agent{root: root, backfill: 1 << 20, tails: map[string]*tail{}, state: map[string]int64{}, cursors: map[string]string{}, off: map[string]bool{}, read: map[string]bool{}, containers: map[string]string{}, quiet: map[string]int{}}, filepath.Join(root, "srv")
}

func TestArrLog(t *testing.T) {
	a, dir := dockerRoot(t, "prowlarr", "linuxserver/prowlarr")
	log := "2026-09-24 22:33:40.0|Info|Pobieranie|Tajny tytuł z 192.168.1.9\n2026-09-24 22:33:47.9|Warn|Auth|Auth-Failure ip 192.168.1.52 username 'admin'\n"
	for f, s := range map[string]string{"prowlarr.txt": log, "prowlarr.debug.txt": log, "prowlarr.0.txt": log} {
		if err := os.WriteFile(filepath.Join(dir, "logs", f), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a.discoverDocker()
	p := &proto.Payload{}
	a.collect(p)
	if len(p.Batches) != 1 || p.Batches[0].Name != "Logowania prowlarr" || len(p.Batches[0].Lines) != 1 || !strings.Contains(p.Batches[0].Lines[0].S, "Auth-Failure") {
		t.Fatalf("%+v", p.Batches)
	}
	if a.boxes["172.18.0.6"] != "prowlarr" || len(a.boxes) != 1 || len(a.dockerNets) != 1 {
		t.Fatal(a.boxes, a.dockerNets)
	}
	for _, x := range a.tails {
		x.f.Close()
	}
}

func TestDBURI(t *testing.T) {
	for in, want := range map[string]string{`C:\a b\nexterm.db`: "file:///C:/a%20b/nexterm.db", "/srv/x?y/nexterm.db": "file:///srv/x%3Fy/nexterm.db"} {
		if got := dbURI(in); got != want {
			t.Error(got, want)
		}
	}
}

func TestNexterm(t *testing.T) {
	a, dir := dockerRoot(t, "nexterm", "germannewsmaker/nexterm")
	path := filepath.Join(dir, "nexterm.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	run(`PRAGMA journal_mode=WAL`)
	run(`CREATE TABLE audit_logs(id INTEGER PRIMARY KEY, accountId INTEGER, action TEXT, resourceId INTEGER, ipAddress TEXT, userAgent TEXT, details TEXT, timestamp TEXT)`)
	run(`CREATE TABLE identities(password TEXT)`)
	add := func(act string) {
		run(`INSERT INTO audit_logs(accountId,action,resourceId,ipAddress,userAgent,details,timestamp) VALUES(3,?,5,'192.168.1.20','M','{"password":"tajne"}','2026-12-30 07:20:56.000 +00:00')`, act)
	}
	add("entry.ssh_connect")
	add("entry.create")
	a.discoverDocker()
	defer func() {
		for _, x := range a.tails {
			x.f.Close()
		}
	}()
	now := time.Now()
	read := func(want int) string {
		t.Helper()
		now = now.Add(time.Minute)
		p := &proto.Payload{}
		commit := a.sessions(p, now)
		n, out := 0, ""
		for _, b := range p.Batches {
			for _, l := range b.Lines {
				n++
				out += l.S
				if l.T != 1798615256000 || b.Source != "nexterm" {
					t.Fatal(l.T, b)
				}
			}
		}
		if n != want {
			t.Fatal(n, want, a.nextermErr)
		}
		commit()
		return out
	}
	if len(a.nexterm) != 1 || a.nexterm[0].name != "Sesje nexterm" {
		t.Fatal(a.nexterm)
	}
	read(0) // bez zgody nie dotykamy bazy
	a.read["Sesje nexterm"] = true
	if s := read(1); strings.Contains(s, "tajne") || !strings.Contains(s, `"ip":"192.168.1.20"`) || !strings.Contains(s, `"rid":"5"`) {
		t.Fatal(s)
	}
	read(0)
	add("entry.rdp_connect")
	// bez potwierdzenia serwera te same wpisy wrócą
	p := &proto.Payload{}
	now = now.Add(time.Minute)
	_ = a.sessions(p, now)
	if len(p.Batches) != 1 {
		t.Fatal(p.Batches)
	}
	read(1)
	read(0)
	add("x") // baza po czytaniu nadal przyjmuje zapisy
	if err := os.Symlink(path, filepath.Join(dir, "logs", "nexterm.db")); err != nil {
		t.Skip(err)
	}
	a.nexterm = nil
	if a.findNexterm("nexterm", "", filepath.Join(dir, "logs")); len(a.nexterm) != 0 {
		t.Fatal("dowiązanie do cudzej bazy")
	}
}
