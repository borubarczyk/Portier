package server

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Nowa biblioteka musi mieć opis, nazwę licencji i jej treść.
func TestLibrariesHaveLicenses(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	full, err := os.ReadFile("../../web/licencje.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^\t(\S+) (v\S+)`).FindAllStringSubmatch(string(mod), -1) {
		if m[1] == "github.com/tdewolff/parse/v2" { // tylko testy
			continue
		}
		if libInfo[m[1]][1] == "" {
			t.Errorf("%s: dopisz w libInfo", m[1])
		}
		if !strings.Contains(string(full), m[1]+" "+m[2]) {
			t.Errorf("%s %s: brak treści licencji w web/licencje.txt", m[1], m[2])
		}
	}
	if l := libList(); len(l["code"]) == 0 || len(l["data"]) < 5 {
		t.Fatal(l)
	}
}
