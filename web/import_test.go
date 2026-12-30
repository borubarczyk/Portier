package web

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// Funkcja z ui.js użyta bez importu psuje cały widok dopiero w przeglądarce,
// i to czasem tylko przy rzadkich danych. Tu wychodzi to od razu.
func TestImports(t *testing.T) {
	ui, err := os.ReadFile("ui.js")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^export (?:const|let|function|async function) (\w+)`).FindAllStringSubmatch(string(ui), -1) {
		names = append(names, m[1])
	}
	if len(names) < 30 {
		t.Fatal("za mało funkcji w ui.js", names)
	}
	files, err := filepath.Glob("*.js")
	if err != nil {
		t.Fatal(err)
	}
	comment := regexp.MustCompile(`(?m)(?:^|\s)//.*$`)
	quoted := regexp.MustCompile(`'(?:[^'\\\n]|\\.)*'`)
	for _, f := range files {
		if f == "ui.js" || f == "sw.js" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, m := range missing(quoted.ReplaceAllString(comment.ReplaceAllString(src, ""), "''"), names) {
			t.Errorf("%s: %s jest użyte, a nie zaimportowane", f, m)
		}
	}
	if got := missing("import { h } from ''\nh(btn(''), x.nf(1))", []string{"h", "btn", "nf"}); len(got) != 1 || got[0] != "btn" {
		t.Fatal(got)
	}
}

func missing(src string, names []string) (out []string) {
	for _, n := range names {
		q := regexp.QuoteMeta(n)
		if !regexp.MustCompile(`(?m)(?:^|[^\w$.'])` + q + `\(`).MatchString(src) {
			continue
		}
		known := regexp.MustCompile(`(?m)^import \{[^}]*[ ,{]` + q + `[ ,}]|(?:const|let|function) (?:\w+ = [^;\n]*, )?` + q + `\b|[(,\[{] ?` + q + ` ?(?:[,)\]}]|=>)`)
		if !known.MatchString(src) {
			out = append(out, n)
		}
	}
	return out
}
