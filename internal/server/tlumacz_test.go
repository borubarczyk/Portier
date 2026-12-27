package server

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"

	"portier/web"
)

// texts zbiera teksty ze źródeł. Kawałek liczony w programie zamienia na {0},
// {1}..., czyli dokładnie na zapis ze słownika web/en.json.
type texts map[string]string // tekst → plik

func (t texts) add(file string, l []string) {
	s, n := "", 0
	for i, x := range l {
		if i > 0 {
			s, n = s+"{"+strconv.Itoa(n)+"}", n+1
		}
		s += x
	}
	if _, s, _ = trCore(s); t[s] == "" {
		t[s] = file
	}
}

// glue łączy teksty sklejane plusem: ostatni kawałek jednego z pierwszym drugiego.
func glue(a, b []string) []string {
	out := slices.Clone(a)
	out[len(out)-1] += b[0]
	return append(out, b[1:]...)
}

var hole = []string{"", ""}

var goVerb = regexp.MustCompile(`%[-+0-9.]*[a-z]`)

func goTexts(t *testing.T, out texts) {
	files, _ := filepath.Glob("*.go")
	for _, dir := range []string{"../agent/*.go", "../proto/*.go"} { // nazwy źródeł i błędy, które agent przysyła do panelu
		l, _ := filepath.Glob(dir)
		files = append(files, l...)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "demo.go" { // demo.go to zmyślone dane użytkownika
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		done := map[ast.Node]bool{}
		var read func(ast.Expr) []string
		read = func(e ast.Expr) []string {
			switch e := e.(type) {
			case *ast.BasicLit:
				if e.Kind == token.STRING && e.Value[0] == '"' {
					done[e] = true
					s, _ := strconv.Unquote(e.Value)
					l := goVerb.Split(strings.ReplaceAll(s, "%%", "\x00"), -1)
					for i := range l {
						l[i] = strings.ReplaceAll(l[i], "\x00", "%")
					}
					return l
				}
			case *ast.BinaryExpr:
				if e.Op == token.ADD {
					done[e] = true
					return glue(read(e.X), read(e.Y))
				}
			case *ast.CallExpr:
				if s, ok := e.Fun.(*ast.SelectorExpr); ok && len(e.Args) > 0 && s.Sel.Name == "Sprintf" {
					return read(e.Args[0])
				}
			}
			return hole
		}
		ast.Inspect(tree, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.Field:
				if n.Tag != nil {
					return false
				}
			case *ast.CallExpr:
				if s, ok := n.Fun.(*ast.SelectorExpr); ok { // logi serwera i polecenia w konsoli zostają po polsku
					if x, ok := s.X.(*ast.Ident); ok && (x.Name == "log" || x.Name == "fmt" && strings.HasPrefix(s.Sel.Name, "Print") || x.Name == "regexp") {
						return false
					}
				}
				if id, ok := n.Fun.(*ast.Ident); ok && (id.Name == "plural" || id.Name == "pl") {
					for _, a := range n.Args[1:] {
						out.add(f, glue([]string{"", " "}, read(a)))
					}
				}
			case ast.Expr:
				if !done[n] {
					if l := read(n); done[n] {
						out.add(f, l)
					}
				}
			}
			return true
		})
	}
}

type jsWalk struct {
	file string
	out  texts
	done map[js.INode]bool
}

func jsString(b []byte) string {
	s := string(b)
	s = strings.NewReplacer(`\n`, "\n", `\'`, "'", `\"`, `"`, "\\`", "`", `\\`, `\`).Replace(s)
	return s
}

func (w *jsWalk) read(e js.IExpr) []string {
	switch e := e.(type) {
	case *js.LiteralExpr:
		if e.TokenType == js.StringToken {
			w.done[e] = true
			return []string{jsString(e.Data[1 : len(e.Data)-1])}
		}
	case *js.TemplateExpr:
		if e.Tag == nil {
			w.done[e] = true
			var l []string
			for _, p := range e.List {
				l = append(l, jsString(p.Value[1:len(p.Value)-2]))
			}
			return append(l, jsString(e.Tail[1:len(e.Tail)-1]))
		}
	case *js.BinaryExpr:
		if e.Op == js.AddToken {
			w.done[e] = true
			return glue(w.read(e.X), w.read(e.Y))
		}
	}
	return hole
}

func (w *jsWalk) Enter(n js.INode) js.IVisitor {
	switch n.(type) {
	case *js.LiteralExpr, *js.TemplateExpr, *js.BinaryExpr:
		if e := n.(js.IExpr); !w.done[n] {
			if l := w.read(e); w.done[n] {
				w.out.add(w.file, l)
			}
		}
	}
	return w
}
func (w *jsWalk) Exit(js.INode) {}

var htmlText = regexp.MustCompile(`>([^<>{}]+)<|(?:aria-label|placeholder|title|alt)="([^"]+)"`)

func jsTexts(t *testing.T, out texts) {
	files, _ := fs.Glob(web.Files, "*.js")
	for _, f := range files {
		if f == "sw.js" || f == "tlumacz.js" {
			continue
		}
		b, _ := web.Files.ReadFile(f)
		tree, err := js.Parse(parse.NewInputBytes(b), js.Options{})
		if err != nil {
			t.Fatal(f, err)
		}
		js.Walk(&jsWalk{f, out, map[js.INode]bool{}}, tree)
	}
	b, _ := web.Files.ReadFile("index.html")
	for _, m := range htmlText.FindAllStringSubmatch(string(b), -1) {
		out.add("index.html", []string{m[1] + m[2]})
	}
}

// Teksty, które mają zostać po polsku także w angielskiej wersji.
var polishOnly = []string{
	"# Twoje adresy.",       // komentarz w pliku adresy.yaml
	"SIEC=$(",               // skrypt do skopiowania
	"- Portier:",            // konfiguracja Homepage
	"SIEC=$(docker inspect", // skrypt do skopiowania
	"{0} {1} {2} godz",      // span() w ui.js ma osobny angielski zapis
	"spokój", "śr", "września", "października",
	"Accepted password for", // zmyślony wpis z logu
	"[A-Za-z0-9]",           // wzór pola
}

var polishLetter = regexp.MustCompile(`[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]`)

// TestTlumaczenia: każdy polski tekst ze źródeł musi mieć tłumaczenie w web/en.json.
func TestTlumaczenia(t *testing.T) {
	all := texts{}
	goTexts(t, all)
	jsTexts(t, all)
	dict := map[string]string{}
	b, _ := web.Files.ReadFile("en.json")
	if err := json.Unmarshal(b, &dict); err != nil {
		t.Fatal(err)
	}
	// Tekst bez polskich liter poznajemy po słowach, które słownik już zna jako polskie.
	words := map[string]bool{}
	for k := range dict {
		for _, w := range trWords(k) {
			words[w] = len(w) > 1
		}
	}
	for _, v := range dict {
		for _, w := range trWords(v) {
			delete(words, w)
		}
	}
	tr, holes := newTranslator(dict), regexp.MustCompile(`\{\d+\}`)
	var bad []string
	for s, file := range all {
		polish := polishLetter.MatchString(s)
		if !polish && (strings.Contains(s, " ") || s != strings.ToLower(s)) {
			polish = slices.ContainsFunc(trWords(s), func(w string) bool { return words[w] })
		}
		if !polish || slices.ContainsFunc(polishOnly, func(p string) bool { return s == p || len(p) > 8 && strings.HasPrefix(s, p) }) {
			continue
		}
		if x := tr.run(holes.ReplaceAllString(s, "7"), 0); x.left > 0 || polishLetter.MatchString(x.text) {
			q, _ := json.Marshal(s)
			bad = append(bad, fmt.Sprintf("%s: %s: \"\"   (teraz: %q)", file, q, x.text))
		}
	}
	slices.Sort(bad)
	if len(bad) > 0 {
		t.Errorf("Bez tłumaczenia: %d. Dopisz je w web/en.json:\n%s", len(bad), strings.Join(bad, "\n"))
	}
}

// Pary do porównania Go z web/tlumacz.js. Pilnują też kolejności i surowych nazw.
var samples = [][2]string{
	{"Zdarzenia", "Events"},
	{"zły login lub hasło", "wrong username or password"},
	{"Pokaż więcej (1 200)", "Show more (1 200)"},
	{"Widać 5 z 12 adresów. Zawęź filtr, żeby zobaczyć resztę.", "Showing 5 of 12 addresses. Narrow the filter to see the rest."},
	{"Nieudane logowanie przez SSH na konto Alarmy (takiego konta nie ma)", "Failed login via SSH as Alarmy (there is no such account)"},
	{"Zalogowanie przez SSH na konto root kluczem", "Login via SSH as root with a key"},
	{"Próba ataku na bazę danych na www.example.com", "Attempted database attack on www.example.com"},
	{"Maszyna Konto zamilkła", "Machine Konto went silent"},
	{"Portier: Maszyna serwer-www zamilkła", "Portier: Machine serwer-www went silent"},
	{"• Nikt się nie logował.\n• Najwięcej danych: 192.0.2.7 12 MB.", "• Nobody logged in.\n• Most data: 192.0.2.7 12 MB."},
	{"Kraj: Niemcy, okolice: Berlin. Sieć należy do: Dom i Strony.", "Country: Germany, near: Berlin. The network belongs to: Dom i Strony."},
	{"Raport od 21 do 27 grudnia 2026 jest gotowy. Spokojny tydzień, bez oznak ataku.", "The report for Dec 21 to 27, 2026 is ready. A quiet week, no signs of an attack."},
	{"od 30 listopada do 6 grudnia 2026", "Nov 30 to Dec 6, 2026"},
	{"12\u00a0345 nieudanych logowań", "12,345 failed logins"},
	{"1,234", "1,234"},
	{"Ostatnio odezwała się 02.01 o 22:50.", "It last reported in on Jan 2 at 22:50."},
	{"Certyfikat kończy się za 6 dni, 02.01.2027 o 22:50.", "The certificate expires in 6 days, Jan 2, 2027 at 22:50."},
	{"1,5\u00a0GB", "1.5\u00a0GB"},
	{"serwer-www.example.com", "serwer-www.example.com"},
	{"coś zupełnie nieznanego", "coś zupełnie nieznanego"},
	{"", ""},
}

func TestTlumaczPary(t *testing.T) {
	for _, x := range samples {
		if got := english().T(x[0]); got != x[1] {
			t.Errorf("%q\n  jest     %q\n  ma być   %q", x[0], got, x[1])
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("brak node, nie porównano z web/tlumacz.js")
	}
	// Wszystkie teksty ze źródeł, z cyframi w miejscu treści, muszą dać to samo co w Go.
	all, in, holes := texts{}, [][2]string{}, regexp.MustCompile(`\{\d+\}`)
	goTexts(t, all)
	jsTexts(t, all)
	for s := range all {
		s = holes.ReplaceAllString(s, "7")
		in = append(in, [2]string{s, english().T(s)})
	}
	for _, x := range samples {
		in = append(in, [2]string{x[0], x[1]})
	}
	b, _ := json.Marshal(in)
	cmd := exec.Command(node, "--input-type=module", "-e", `
import { readFileSync } from 'node:fs'
import { translator } from '../../web/tlumacz.js'
const t = translator(JSON.parse(readFileSync('../../web/en.json')), () => new Map([['Niemcy', 'Germany']]))
const bad = JSON.parse(readFileSync(0)).filter(([a, b]) => t(a) !== b).map(([a, b]) => JSON.stringify([a, t(a), b]))
console.log(bad.slice(0, 20).join('\n')); process.exit(bad.length ? 1 : 0)`)
	cmd.Stdin = strings.NewReader(string(b))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("web/tlumacz.js tłumaczy inaczej niż Go [tekst, JS, Go]: %v\n%s", err, out)
	}
}

// Wybrany język dotyczy tego, co wychodzi z serwera. Domyślnie nic się nie zmienia.
func TestJezykPowiadomien(t *testing.T) {
	defer general.Store(nil)
	var title, body string
	n := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		title, body = r.URL.Query().Get("title"), string(b)
		io.WriteString(w, `{"id":"x"}`)
	}))
	defer n.Close()
	nt := &Ntfy{http: n.Client(), cfg: ntfyConfig{URL: n.URL + "/portier"}}
	for lang, want := range map[string]string{"": "Portier: Kopia zapasowa się nie udała", "pl": "Portier: Kopia zapasowa się nie udała", "en": "Portier: Backup failed"} {
		g := defaults()
		g.Lang = lang
		general.Store(&g)
		if err := nt.Push("Portier: Kopia zapasowa się nie udała", "Konto baza ma teraz rolę admin", 3); err != nil || title != want {
			t.Errorf("%q: %q, chciałem %q (%v)", lang, title, want, err)
		}
	}
	if general.Store(&General{Lang: "en"}); nt.Push("x", "Nie przysyłają danych: Konto, baza i 2 więcej. Sprawdź, czy działają i czy działa na nich agent.", 3) != nil || !strings.HasPrefix(body, "Not sending data: Konto, baza and 2 more. Check") {
		t.Error(body)
	}
}
