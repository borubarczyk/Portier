package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// Logi proxy montuje też program do statystyk. Nazwę daje ten, kto je pisze.
func TestLogWriter(t *testing.T) {
	root := t.TempDir()
	put := func(p, s string) {
		t.Helper()
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	box := func(id, name, image, rw string) {
		put("/var/lib/docker/containers/"+id+"/config.v2.json", `{"ID":"`+id+`","Name":"/`+name+`","State":{"Running":true},"Config":{"Image":"`+image+`"},"MountPoints":{"/data":{"Source":"/srv/npm","RW":`+rw+`}}}`)
	}
	put("/srv/npm/logs/proxy-host-1_access.log", "x\n")
	a := &Agent{root: root, tails: map[string]*tail{}, state: map[string]int64{}, off: map[string]bool{}, containers: map[string]string{}, quiet: map[string]int{}}
	name := func(want string) {
		t.Helper()
		a.discoverDocker()
		for _, x := range a.tails {
			if x.src.kind == "file" && x.src.name == want {
				return
			}
		}
		t.Fatalf("brak %q: %+v", want, a.tails)
	}
	box("aaa", "goaccess", "allinurl/goaccess", "false")
	name("Logi goaccess") // na razie nikt inny
	box("bbb", "zapis", "busybox", "true")
	name("Logi zapis")
	box("ccc", "proxy", "jc21/nginx-proxy-manager", "true")
	name("Logi proxy")
	if err := os.Remove(filepath.Join(root, "/var/lib/docker/containers/ccc/config.v2.json")); err != nil {
		t.Fatal(err)
	}
	name("Logi proxy") // chwilowy brak kontenera nie zmienia nazwy
	for _, x := range a.tails {
		x.f.Close()
	}
}
