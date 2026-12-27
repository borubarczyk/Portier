package server

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"

	"portier/web"
)

// Tłumaczenie gotowych polskich tekstów według web/en.json. Kod zostaje po
// polsku, a słownik zna całe zdania i szablony, np. „Widać {0} z {1}”.
// Ten sam algorytm jest w web/tlumacz.js; test pilnuje, żeby dawały to samo.
//
// {0} po prawej stronie słownika wstawia przetłumaczony kawałek, {!0} surowy
// (nazwa maszyny, konto, adres), a {#0} pasuje tylko do samych cyfr.

type trPattern struct {
	lits []string // stałe kawałki; między nimi są miejsca na treść
	n    int      // ile liter w stałych kawałkach
	out  string
}

type translator struct {
	exact map[string]string
	word  map[string][]*trPattern // szablony według najdłuższego słowa
	any   []*trPattern            // bez całego słowa
	mu    sync.Mutex
	cache map[string]trResult
}

type trResult struct {
	text string
	left int // ile zostało bez tłumaczenia: surowa litera liczy się za 1, zwykła za 2
}

const (
	trEdgeL = " \u00a0\n,.;:•·("
	trEdgeR = " \u00a0\n,.;:•·)"
	trMax   = 4000 // dłuższy tekst to na pewno nie jest nasze zdanie
)

var trSeps = []string{"\n", ". ", "; ", " · ", ": ", ", ", " ("}

func letters(s string) int {
	n := 0
	for _, r := range s {
		if unicode.IsLetter(r) {
			n++
		}
	}
	return n
}

func trWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) })
}

func trCore(s string) (pre, core, post string) {
	core = strings.TrimLeft(s, trEdgeL)
	pre = s[:len(s)-len(core)]
	core = strings.TrimRight(core, trEdgeR)
	post = s[len(pre)+len(core):]
	if i := strings.IndexByte(post, ')'); i >= 0 && strings.Count(core, "(") > strings.Count(core, ")") {
		core, post = core+post[:i+1], post[i+1:]
	}
	return pre, core, post
}

// trSplit dzieli „Widać {0} z {1}” na stałe kawałki.
func trSplit(k string) (lits []string) {
	for {
		i := strings.IndexByte(k, '{')
		if i < 0 || i+2 >= len(k) || k[i+2] != '}' {
			return append(lits, k)
		}
		lits, k = append(lits, k[:i]), k[i+3:]
	}
}

func newTranslator(dict map[string]string) *translator {
	t := &translator{exact: map[string]string{}, word: map[string][]*trPattern{}, cache: map[string]trResult{}}
	for k, v := range dict {
		_, k, _ = trCore(k)
		_, v, _ = trCore(v)
		lits := trSplit(k)
		if len(lits) == 1 {
			t.exact[k] = v
			continue
		}
		p, best := &trPattern{lits: lits, out: v}, ""
		for i, l := range lits {
			p.n += letters(l)
			w := trWords(l)
			if r, _ := utf8.DecodeRuneInString(l); i > 0 && unicode.IsLetter(r) {
				w = w[1:] // urwane słowo
			}
			if r, _ := utf8.DecodeLastRuneInString(l); i < len(lits)-1 && unicode.IsLetter(r) && len(w) > 0 {
				w = w[:len(w)-1]
			}
			for _, x := range w {
				if len(x) > len(best) {
					best = x
				}
			}
		}
		if best == "" {
			t.any = append(t.any, p)
		} else {
			t.word[best] = append(t.word[best], p)
		}
	}
	return t
}

func flipCase(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if unicode.IsUpper(r) {
		return string(unicode.ToLower(r)) + s[n:]
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

func (p *trPattern) match(s string) []string {
	last := len(p.lits) - 1
	if len(s) < len(p.lits[0])+len(p.lits[last]) || !strings.HasPrefix(s, p.lits[0]) || !strings.HasSuffix(s, p.lits[last]) {
		return nil
	}
	s = s[len(p.lits[0]) : len(s)-len(p.lits[last])]
	var got []string
	for _, l := range p.lits[1:last] {
		i := strings.Index(s, l)
		if i < 0 {
			return nil
		}
		got, s = append(got, s[:i]), s[i+len(l):]
	}
	return append(got, s)
}

func (t *translator) T(s string) string { return t.run(s, 0).text }

func (t *translator) run(s string, depth int) trResult {
	if len(s) > trMax || depth > 8 {
		return trResult{s, 2 * letters(s)}
	}
	pre, core, post := trCore(s)
	n := 2 * letters(core)
	if n == 0 {
		return trResult{pre + trNumber(core) + post, 0}
	}
	t.mu.Lock()
	c, ok := t.cache[core]
	t.mu.Unlock()
	if !ok {
		c = t.find(core, n, depth)
		t.mu.Lock()
		if len(t.cache) > 5000 {
			clear(t.cache)
		}
		t.cache[core] = c
		t.mu.Unlock()
	}
	return trResult{pre + c.text + post, c.left}
}

func (t *translator) find(s string, n, depth int) trResult {
	if m := reDatePL.FindStringSubmatch(s); m != nil {
		if d, err := time.Parse("02.01.2006", m[1]+orHost(m[2], ".2000")); err == nil {
			return trResult{d.Format(map[bool]string{true: "Jan 2", false: "Jan 2, 2006"}[m[2] == ""]) + " at " + m[3], 0}
		}
	}
	if r, ok := t.whole(s, depth); ok && r.left == 0 {
		return r
	} else if ok {
		if x := t.parts(s, depth); x.left < r.left {
			return x
		}
		return r
	}
	if x := t.parts(s, depth); x.left < n {
		return x
	}
	return trResult{trNumber(s), n}
}

// whole szuka całego tekstu: najpierw dosłownie, potem jako szablon.
func (t *translator) whole(s string, depth int) (best trResult, ok bool) {
	alt := flipCase(s)
	if v, ok := t.exact[s]; ok {
		return trResult{v, 0}, true
	}
	if v, ok := t.exact[alt]; ok {
		return trResult{flipCase(v), 0}, true
	}
	if v := countryEN(s); v != "" {
		return trResult{v, 0}, true
	}
	score, seen := 0, map[*trPattern]bool{}
	try := func(p *trPattern) {
		if seen[p] {
			return
		}
		seen[p] = true
		got, flip := p.match(s), false
		if got == nil && p.lits[0] != "" {
			got, flip = p.match(alt), true
		}
		if got == nil {
			return
		}
		r := trResult{}
		for i, l := 0, p.out; ; i++ {
			j := strings.IndexByte(l, '{')
			if j < 0 {
				r.text += l
				break
			}
			r.text += l[:j]
			flag := l[j+1]
			if flag == '!' || flag == '#' {
				j++
			}
			x := trResult{got[l[j+1]-'0'], 0}
			if flag == '#' && (x.text == "" || strings.Trim(x.text, "0123456789") != "") {
				return
			}
			if flag == '!' {
				x.left = letters(x.text)
			} else {
				x = t.run(x.text, depth+1)
			}
			r.text, r.left, l = r.text+x.text, r.left+x.left, l[j+3:]
		}
		if flip {
			r.text = flipCase(r.text)
		}
		n := 2 * p.n
		if !flip { // zgodna wielkość litery wygrywa: „do 3 maja” i „Do 3 maja” to dwa wpisy
			n++
		}
		if !ok || r.left < best.left || r.left == best.left && (n > score || n == score && r.text < best.text) {
			best, score, ok = r, n, true
		}
	}
	for _, w := range trWords(s) {
		for _, p := range t.word[w] {
			try(p)
		}
	}
	for _, p := range t.any {
		try(p)
	}
	return best, ok
}

// parts tłumaczy tekst sklejony z kilku znanych: zdań, elementów listy.
func (t *translator) parts(s string, depth int) trResult {
	best := trResult{s, 2 * letters(s)}
	if len(s) > 4 && s[3] == ' ' && strings.Trim(s[:3], "0123456789") == "" { // kod HTTP z opisem
		best = t.run(s[4:], depth+1)
		best.text = s[:4] + best.text
	}
	seps := trSeps
	if utf8.RuneCountInString(s) > 600 {
		seps = seps[:2] // długi tekst dzielimy najpierw na zdania
	}
	for _, sep := range seps {
		l := strings.Split(s, sep)
		if len(l) == 1 || len(l) > 40 {
			continue
		}
		// Najtańszy podział: sąsiednie kawałki wolno złączyć, gdy razem są znanym tekstem.
		sum := make([]trResult, len(l)+1)
		for j := 1; j <= len(l); j++ {
			for i := max(0, j-8); i < j; i++ {
				if i == 0 && j == len(l) {
					continue // to cały tekst, już sprawdzony
				}
				piece, ok := strings.Join(l[i:j], sep), true
				var x trResult
				if j-i == 1 {
					x = t.run(piece, depth+1)
				} else {
					pre, core, post := trCore(piece)
					if x, ok = t.whole(core, depth+1); !ok {
						continue
					}
					x.text = pre + x.text + post
				}
				if i > 0 {
					x.text, x.left = sum[i].text+sep+x.text, x.left+sum[i].left
				}
				if sum[j].text == "" || x.left < sum[j].left {
					sum[j] = x
				}
			}
		}
		if r := sum[len(l)]; r.left < best.left {
			best = r
		}
	}
	return best
}

// Data w zdaniu, np. „27.12 o 14:05” albo „27.12.2026 o 14:05”.
var reDatePL = regexp.MustCompile(`^(\d\d\.\d\d)(\.\d{4})? o (\d\d:\d\d)$`)

// trNumber: „1 234,5 MB” to po angielsku „1,234.5 MB”.
func trNumber(s string) string {
	num, unit := s, ""
	if i := strings.IndexFunc(s, func(r rune) bool { return !(r >= '0' && r <= '9' || r == ',' || r == '\u00a0') }); i >= 0 {
		num, unit = s[:i], s[i:]
	}
	if _, dec, ok := strings.Cut(num, ","); ok && len(strings.TrimSuffix(dec, "\u00a0")) > 2 {
		return s // przeglądarka zapisała już tysiące po angielsku: 1,234
	}
	num, gap := strings.TrimSuffix(num, "\u00a0"), strings.HasSuffix(num, "\u00a0")
	if !strings.ContainsAny(num, ",\u00a0") || strings.Count(num, ",") > 1 || strings.HasPrefix(num, ",") || strings.HasSuffix(num, ",") {
		return s
	}
	if gap {
		unit = "\u00a0" + unit
	}
	if !slices.Contains([]string{"", "B", "kB", "MB", "GB", "TB", "%"}, strings.Trim(unit, " \u00a0")) {
		return s
	}
	return strings.ReplaceAll(strings.ReplaceAll(num, ",", "."), "\u00a0", ",") + unit
}

var countriesEN = sync.OnceValue(func() map[string]string {
	m, en := map[string]string{}, display.Regions(language.English)
	for a := 'A'; a <= 'Z'; a++ {
		for b := 'A'; b <= 'Z'; b++ {
			if r, err := language.ParseRegion(string([]rune{a, b})); err == nil && r.IsCountry() {
				m[regionsPL.Name(r)] = en.Name(r)
			}
		}
	}
	return m
})

func countryEN(pl string) string { return countriesEN()[pl] }

var english = sync.OnceValue(func() *translator {
	m := map[string]string{}
	b, err := web.Files.ReadFile("en.json")
	if err == nil {
		err = json.Unmarshal(b, &m)
	}
	if err != nil {
		panic(err) // plik jest wbudowany w program, sprawdza go test
	}
	return newTranslator(m)
})

// tr tłumaczy na język powiadomień i raportów wybrany w Ustawieniach.
func tr(s string) string {
	if cmp.Or(cfg().Lang, "pl") == "pl" {
		return s
	}
	return english().T(s)
}
