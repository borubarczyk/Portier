package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"portier/internal/proto"
)

const (
	vOld = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	vNew = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	vBad = "cccccccccccccccccccccccccccccccccccccccc" // przedstawia się, ale nie działa
	vFix = "dddddddddddddddddddddddddddddddddddddddd"
)

// Prawdziwe programy, prawdziwe procesy i lokalne serwery udające Portiera i GitHuba.
func TestSelfUpdate(t *testing.T) {
	if testing.Short() {
		t.Skip("buduje cztery programy")
	}
	dir := t.TempDir()
	upd := filepath.Join(dir, "wersje")
	name := "portier-" + runtime.GOOS + "-" + runtime.GOARCH + exeExt

	var mu sync.Mutex
	offer, tamper := "", false
	var got []proto.Payload
	bin := map[string]string{}
	sums := map[string]string{}
	built := map[string]int64{vOld: 100, vNew: 200, vBad: 300, vFix: 400}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/ingest":
			var p proto.Payload
			_ = json.NewDecoder(r.Body).Decode(&p)
			p.Batches, p.Ports, p.Conns, p.Net = nil, nil, nil, nil
			got = append(got, p)
			if offer != "" && p.Version != offer {
				w.Header().Set("X-Portier-Update", offer)
			}
			w.WriteHeader(204)
		case r.URL.Path == "/dl/"+name:
			b, _ := os.ReadFile(bin[offer])
			if tamper {
				b = append(b, 'x')
			}
			w.Write(b)
		case strings.HasPrefix(r.URL.Path, "/gh/wersja-"):
			v := strings.Split(strings.TrimPrefix(r.URL.Path, "/gh/wersja-"), "/")[0]
			fmt.Fprintf(w, `{"version":%q,"built":%d,"files":{%q:%q}}`, v, built[v], name, sums[v])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	build := func(v, pkg string) {
		t.Helper()
		out := filepath.Join(dir, "portier-"+v[:3]+exeExt)
		x := "-X portier/internal/proto.Version=" + v + " -X portier/internal/proto.Built=" + fmt.Sprint(built[v]) +
			" -X portier/internal/agent.releases=" + srv.URL + "/gh/ -X portier/internal/agent.trialTime=20s -X main.v=" + v
		if !strings.Contains(upd, " ") {
			x += " -X portier/internal/agent.updateDir=" + upd
		}
		if o, err := exec.Command("go", "build", "-ldflags", x, "-o", out, pkg).CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, o)
		}
		sum, err := fileSum(out)
		if err != nil {
			t.Fatal(err)
		}
		bin[v], sums[v] = out, sum
	}
	fake := filepath.Join(dir, "zepsuty.go")
	if err := os.WriteFile(fake, []byte("package main\nimport (\"fmt\";\"os\")\nvar v string\nfunc main() { if os.Args[1] == \"version\" { fmt.Println(v); return }; os.Exit(3) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{vOld, vNew, vFix} {
		build(v, "portier/cmd/portier")
	}
	build(vBad, fake)

	var logs strings.Builder
	pr, pw := io.Pipe()
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := pr.Read(b)
			mu.Lock()
			logs.Write(b[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	// zastępuje systemd i Harmonogram zadań: uruchamia program ponownie, gdy się skończy
	start := func() (stop func()) {
		quit, over := make(chan bool), make(chan bool)
		go func() {
			defer close(over)
			for {
				c := exec.Command(bin[vOld], "agent")
				c.Env = append(os.Environ(), "PORTIER_URL="+srv.URL, "PORTIER_TOKEN=t", "PORTIER_NAME=proba", "PORTIER_STATE="+filepath.Join(dir, "stan.json"), "PORTIER_NET=off")
				c.Stdout, c.Stderr = pw, pw
				if err := c.Start(); err != nil {
					t.Error(err)
					return
				}
				end := make(chan bool)
				go func() { _ = c.Wait(); close(end) }()
				select {
				case <-quit:
					_ = c.Process.Kill()
					<-end
					return
				case <-end:
					time.Sleep(200 * time.Millisecond)
				}
			}
		}()
		return func() { close(quit); <-over }
	}
	stop := start()
	defer func() { stop() }()

	wait := func(what string, ok func(proto.Payload) bool) {
		t.Helper()
		end := time.Now().Add(90 * time.Second)
		for time.Now().Before(end) {
			mu.Lock()
			for _, p := range got {
				if ok(p) {
					got = nil
					mu.Unlock()
					return
				}
			}
			mu.Unlock()
			time.Sleep(200 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("nie doczekałem się: %s\n%s", what, logs.String())
	}
	set := func(v string, bad bool) { mu.Lock(); offer, tamper, got = v, bad, nil; mu.Unlock() }

	wait("start starej wersji", func(p proto.Payload) bool { return p.Version == vOld && p.Update == "self" })

	set(vFix, true)
	wait("odrzucenie podmienionego pliku", func(p proto.Payload) bool {
		return p.Version == vOld && strings.Contains(p.UpdateNote, "nie zgadza się z sumą") && !p.UpdateBack
	})
	set("", false)
	stop() // po ponownym starcie agent może spróbować od razu
	stop = start()
	wait("ponowny start", func(p proto.Payload) bool { return p.Version == vOld })

	set(vNew, false)
	wait("nowa wersja", func(p proto.Payload) bool { return p.Version == vNew })
	time.Sleep(2 * time.Second) // potwierdzenie próby zapisuje się po pierwszym udanym wysłaniu
	set("", false)
	stop()
	stop = start()
	wait("nowa wersja po restarcie", func(p proto.Payload) bool { return p.Version == vNew })

	set(vBad, false)
	wait("powrót po zepsutej wersji", func(p proto.Payload) bool { return p.Version == vNew && p.UpdateBack && p.UpdateFor == vBad })
	set(vOld, false)
	wait("odmowa starszej wersji", func(p proto.Payload) bool {
		return p.UpdateFor == vOld && strings.Contains(p.UpdateNote, "starszą") && p.Version == vNew
	})
	if b, _ := os.ReadFile(bin[vOld]); len(b) == 0 {
		t.Fatal("zainstalowany plik ma zostać nietknięty")
	}
}

func TestOldVersionRefused(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"version":%q,"built":50,"files":{%q:%q}}`, vOld, "portier-"+runtime.GOOS+"-"+runtime.GOARCH+exeExt, strings.Repeat("0", 64))
	}))
	defer gh.Close()
	r, d, b := releases, updateDir, proto.Built
	defer func() { releases, updateDir, proto.Built = r, d, b }()
	releases, updateDir, proto.Built = gh.URL+"/", t.TempDir(), "100"
	if err := (&Agent{url: gh.URL}).install(vOld); err == nil || !strings.Contains(err.Error(), "starszą") {
		t.Fatal(err)
	}
}

// Odczyt połączeń i portów na prawdziwym systemie, także na Windows.
func TestSystemReads(t *testing.T) {
	l := httptest.NewServer(http.NotFoundHandler())
	defer l.Close()
	s := newSystem(&Agent{cursors: map[string]string{}, containers: map[string]string{}})
	if _, err := s.conns(); err != nil {
		t.Fatal(err)
	}
	ports, err := s.ports()
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) == 0 {
		t.Fatal("test sam nasłuchuje, więc lista nie może być pusta")
	}
	t.Logf("portów: %d, np. %+v", len(ports), ports[0])
}

// Z katalogu, w którym pisać może każdy, nie wolno uruchamiać niczego jako root.
func TestUnsafeDir(t *testing.T) {
	d := updateDir
	defer func() { updateDir = d }()
	updateDir = ""
	t.Setenv("PORTIER_STATE", filepath.Join(t.TempDir(), "stan.json"))
	t.Setenv("ProgramFiles", filepath.Join(t.TempDir(), "Program Files"))
	if safeDir() {
		t.Fatal(updDir(), "nie jest bezpieczny")
	}
}
