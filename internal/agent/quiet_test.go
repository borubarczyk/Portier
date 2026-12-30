package agent

import (
	"os"
	"path/filepath"
	"portier/internal/proto"
	"testing"
)

// Kontener, który nigdy nie podaje adresu IP, ma zostawić po sobie choć licznik.
func TestQuietContainer(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x-json.log")
	line := func(s string) string { return `{"log":"` + s + `\n","time":"2026-12-30T08:00:00Z"}` + "\n" }
	if err := os.WriteFile(p, []byte(line("Sync all users finished")+line("Sync changed users")), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a := &Agent{quiet: map[string]int{}, tails: map[string]*tail{p: {src: source{kind: "container", name: "Kontener keycloak", path: p}, f: f}}}
	for range 3 { // kolejne przebiegi nie liczą tych samych linii
		x := &proto.Payload{}
		if a.collect(x); len(x.Batches) != 0 || a.quiet["Kontener keycloak"] != 2 {
			t.Fatal(x.Batches, a.quiet)
		}
	}
}
