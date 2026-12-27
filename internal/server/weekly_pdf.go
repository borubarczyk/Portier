package server

import (
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"codeberg.org/go-pdf/fpdf"
	"golang.org/x/text/unicode/norm"

	"portier/internal/proto"
)

// Archivo z google/fonts, odmiany statyczne ograniczone do liter europejskich,
// z cyframi stałej szerokości. Zakres znaków opisuje inFont.
var (
	//go:embed data/Archivo-Regular.ttf
	fontRegular []byte
	//go:embed data/Archivo-Bold.ttf
	fontBold []byte
)

// Ile wierszy najwyżej, żeby raport mieścił się na 4 stronach także przy bardzo długich nazwach.
const (
	rowsAlerts   = 6
	rowsLogins   = 6
	rowsThreats  = 8
	rowsExposed  = 4
	rowsUsage    = 6
	rowsMachines = 7
)

const (
	pageW, pageH = 210.0, 297.0
	edge         = 18.0
	inner        = pageW - 2*edge
	bottom       = pageH - 20
)

type rgb [3]int

var (
	cInk   = rgb{15, 28, 41}
	cSoft  = rgb{82, 102, 122}
	cLine  = rgb{208, 218, 228}
	cBar   = rgb{113, 134, 153}
	cGreen = rgb{11, 127, 112}
	cAmber = rgb{168, 116, 0}
	cRed   = rgb{184, 28, 60}
	cTint  = map[string]rgb{"spokój": {232, 244, 242}, "uwaga": {250, 243, 226}, "alarm": {250, 233, 237}, "brak": {238, 242, 246}}
	cMood  = map[string]rgb{"spokój": cGreen, "uwaga": cAmber, "alarm": cRed, "brak": cSoft}
)

type cell struct {
	text, sub string
	color     *rgb
}

type column struct {
	title string
	w     float64
	right bool
}

type doc struct {
	*fpdf.Fpdf
	w *week
}

func inFont(r rune) bool {
	return r >= 0x20 && r < 0x7f || r >= 0xa0 && r < 0x180 || r >= 0x218 && r <= 0x21b || strings.ContainsRune("–‘’‚“”„•…€−→", r)
}

var reShort = regexp.MustCompile(`(^|[ \x{a0}])([aiouwzAIOUWZ]) `)

// clean: nazwy z logów piszą obcy ludzie, a znak spoza fontu dałby pusty kwadrat.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if !inFont(r) {
			return '?'
		}
		return r
	}, norm.NFC.String(clip(strings.ToValidUTF8(s, "?"), 600)))
	return reShort.ReplaceAllString(s, "$1$2\u00a0") // bez sierot na końcu wiersza
}

// rawText: nazwa maszyny, konta albo adresu, której nie wolno tłumaczyć.
func rawText(s string) string { return "\x00" + s }

// inLang tłumaczy napis na język raportu. Dopiero potem wolno go przycinać.
func inLang(s string) string {
	if raw, ok := strings.CutPrefix(s, "\x00"); ok {
		return raw
	}
	return tr(s)
}

// lines łamie tekst na najwyżej most wierszy; długie słowa (IPv6, nazwy) dzieli.
func (d *doc) lines(s string, w float64, most int) []string {
	var out []string
	cur := ""
	fits := func(x string) bool { return d.GetStringWidth(x) <= w }
	for _, word := range strings.Split(clean(inLang(s)), " ") {
		if word == "" {
			continue
		}
		if x := strings.TrimPrefix(cur+" "+word, " "); fits(x) {
			cur = x
			continue
		}
		if cur != "" {
			out, cur = append(out, cur), ""
		}
		for r := []rune(word); len(r) > 0 && len(out) <= most; {
			n := len(r)
			for n > 1 && !fits(string(r[:n])) {
				n--
			}
			if n == len(r) {
				cur = string(r)
				break
			}
			// adres najlepiej łamać po dwukropku, domenę po kropce
			if i := strings.LastIndexAny(string(r[:n]), ":./-_@"); i > len(string(r[:n]))/2 {
				n = len([]rune(string(r[:n])[:i])) + 1
			}
			out, r = append(out, string(r[:n])), r[n:]
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	if len(out) > most {
		r := []rune(out[most-1])
		for len(r) > 0 && !fits(string(r)+"…") {
			r = r[:len(r)-1]
		}
		out = append(out[:most-1], strings.TrimRight(string(r), " \u00a0,.;")+"…")
	}
	return out
}

func (d *doc) font(bold bool, size float64, c rgb) {
	d.SetFont("Archivo", map[bool]string{true: "B"}[bold], size)
	d.SetTextColor(c[0], c[1], c[2])
}

func (d *doc) fill(c rgb) { d.SetFillColor(c[0], c[1], c[2]) }

func (d *doc) rule(y float64) {
	d.SetDrawColor(cLine[0], cLine[1], cLine[2])
	d.SetLineWidth(0.2)
	d.Line(edge, y, pageW-edge, y)
}

// put pisze wiersze od y w dół i zwraca, gdzie skończył.
func (d *doc) put(x, y, w, lead float64, right bool, l []string) float64 {
	for _, t := range l { // wiersze są już przetłumaczone
		d.SetXY(x, y)
		d.CellFormat(w, lead, t, "", 0, map[bool]string{true: "RM", false: "LM"}[right], false, 0, "")
		y += lead
	}
	return y
}

// para pisze akapit na całą szerokość pod bieżącą pozycją.
func (d *doc) para(s string, size float64, c rgb, most int) {
	d.font(false, size, c)
	l := d.lines(s, inner, most)
	lead := size * 0.5
	d.room(lead * float64(len(l)))
	d.SetY(d.put(edge, d.GetY(), inner, lead, false, l))
}

func (d *doc) room(h float64) bool {
	if d.GetY()+h <= bottom {
		return false
	}
	d.AddPage()
	return true
}

func (d *doc) section(title, note string, keep float64) {
	d.SetY(d.GetY() + 8)
	d.room(keep + 14)
	d.font(true, 12.5, cInk)
	d.SetY(d.put(edge, d.GetY(), inner, 6.5, false, d.lines(title, inner, 1)))
	if note != "" {
		d.para(note, 8.5, cSoft, 4)
	}
	d.SetY(d.GetY() + 1.5)
}

func (d *doc) table(cols []column, rows [][]cell, more string) {
	head := func() {
		d.font(false, 7.8, cSoft)
		x, y := edge, d.GetY()
		for _, c := range cols {
			d.put(x, y, c.w-3, 5, c.right, []string{inLang(c.title)})
			x += c.w
		}
		d.rule(y + 5.4)
		d.SetY(y + 5.8)
	}
	const lead, small = 4.3, 3.8
	for n, r := range rows {
		h := 0.0
		text, sub := make([][]string, len(r)), make([][]string, len(r))
		for i, c := range r {
			d.font(i == 0, 9, cInk)
			text[i] = d.lines(c.text, cols[i].w-3, 2)
			d.font(false, 8, cSoft)
			sub[i] = d.lines(c.sub, cols[i].w-3, 2)
			h = max(h, float64(len(text[i]))*lead+float64(len(sub[i]))*small)
		}
		if n == 0 {
			d.room(h + 9)
			head()
		} else if d.room(h + 3) {
			head()
		}
		x, y := edge, d.GetY()+1.1
		for i, c := range r {
			ink := cInk
			if c.color != nil {
				ink = *c.color
			}
			d.font(i == 0 || c.color != nil, 9, ink)
			e := d.put(x, y, cols[i].w-3, lead, cols[i].right, text[i])
			d.font(false, 8, cSoft)
			d.put(x, e, cols[i].w-3, small, cols[i].right, sub[i])
			x += cols[i].w
		}
		d.rule(y + h + 1.1)
		d.SetY(y + h + 1.1)
	}
	if more != "" {
		d.SetY(d.GetY() + 1.5)
		d.para(more, 8.5, cSoft, 2)
	}
}

func moreText(total, shown int, where string) string {
	if total <= shown {
		return ""
	}
	return "Pokazano " + thou(shown) + " z " + thou(total) + ". Reszta jest w panelu, w widoku " + where + "."
}

// weekPDF rysuje raport.
func weekPDF(w *week, out io.Writer) (err error) {
	defer func() { // treść pochodzi z obcych logów, więc błąd biblioteki nie może zatrzymać serwera
		if r := recover(); r != nil {
			err = fmt.Errorf("składanie PDF: %v", r)
		}
	}()
	d := &doc{fpdf.New("P", "mm", "A4", ""), w}
	d.AddUTF8FontFromBytes("Archivo", "", fontRegular)
	d.AddUTF8FontFromBytes("Archivo", "B", fontBold)
	d.SetMargins(edge, edge, edge)
	d.SetAutoPageBreak(false, 0)
	d.SetCellMargin(0)
	d.SetLang(map[bool]string{true: "en-US", false: "pl-PL"}[cfg().Lang == "en"])
	d.SetTitle(inLang("Raport bezpieczeństwa "+spanPL(w.From, w.To)), true)
	d.SetAuthor("Portier", true)
	d.SetCreator("Portier "+shortVersion(), true)
	d.SetCreationDate(w.Made)
	d.AliasNbPages("{nb}")
	d.SetHeaderFunc(func() {
		if d.PageNo() > 1 {
			d.font(false, 8, cSoft)
			d.put(edge, 11, inner, 4, false, []string{inLang("Raport bezpieczeństwa " + spanPL(w.From, w.To))})
			d.rule(16.5)
			d.SetY(22)
		}
	})
	d.SetFooterFunc(func() {
		d.rule(pageH - 15)
		d.font(false, 8, cSoft)
		d.put(edge, pageH-13.5, inner, 4, false, []string{inLang("© 2026 borubarczyk. Portier, wersja " + shortVersion())})
		n := inLang(fmt.Sprintf("Strona %d z ", d.PageNo()))
		d.put(pageW-edge-d.GetStringWidth(n+"0"), pageH-13.5, 40, 4, false, []string{n + "{nb}"})
	})
	d.AddPage()
	d.top()
	d.numbers()
	d.todo()
	d.chart()
	d.alerts()
	d.logins()
	d.threats()
	d.exposed()
	d.usage()
	d.machines()
	d.method()
	return d.Output(out)
}

func shortVersion() string { return proto.Version[:min(7, len(proto.Version))] }

func (d *doc) top() {
	w := d.w
	d.font(true, 22, cInk)
	d.put(edge, 17, inner, 10, false, []string{inLang("Raport bezpieczeństwa")})
	d.font(false, 11.5, cSoft)
	d.put(edge, 27.5, inner, 6, false, []string{titleCase(inLang(spanPL(w.From, w.To)))})
	d.SetY(39)

	const pad = 6.0
	d.font(true, 14, cInk)
	head := d.lines(w.Head, inner-2*pad-3, 3)
	d.font(false, 10, cInk)
	sub := d.lines(w.Sub, inner-2*pad-3, 4)
	h := float64(len(head))*6.6 + float64(len(sub))*5 + 2*pad + 1
	d.fill(cTint[w.Mood])
	d.Rect(edge, 39, inner, h, "F")
	d.fill(cMood[w.Mood])
	d.Rect(edge, 39, 1.6, h, "F")
	d.font(true, 14, cInk)
	y := d.put(edge+pad+2, 39+pad, inner, 6.6, false, head) + 1
	d.font(false, 10, cInk)
	d.put(edge+pad+2, y, inner, 5, false, sub)
	d.SetY(39 + h)
	for _, g := range w.Gaps {
		d.SetY(d.GetY() + 2)
		d.para(g, 9, cAmber, 3)
	}
}

func (d *doc) numbers() {
	w := d.w
	c, p := w.Cur, w.Prev
	note := "Bez porównania z wcześniejszym tygodniem, bo Portier nie ma danych za cały ten czas."
	if w.HasPrev {
		note = "Pod liczbą: zmiana w porównaniu z poprzednim tygodniem (" + spanPL(w.From.AddDate(0, 0, -7), w.From) + ")."
	}
	d.section("Najważniejsze liczby", note, 44)
	const wide = inner / 4
	y := d.GetY() + 1
	for i, x := range []struct {
		name      string
		cur, prev int
		bad       bool
	}{{"Zapisane zdarzenia", c.Events, p.Events, false}, {"Różne adresy", c.IPs, p.IPs, false}, {"Podejrzane adresy", c.BadIPs, p.BadIPs, true}, {"Alarmy", c.Alerts, p.Alerts, true},
		{"Udane logowania", c.OK, p.OK, false}, {"Nieudane logowania", c.Fail, p.Fail, true}, {"Żądania do stron WWW", c.Web, p.Web, false}, {"Błędy stron WWW", c.Broken, p.Broken, true}} {
		px, py := edge+float64(i%4)*wide, y+float64(i/4)*21
		d.font(false, 8.5, cSoft)
		d.put(px, py, wide-3, 4.5, false, []string{inLang(x.name)})
		d.font(true, 17, cInk)
		n := inLang(thou(x.cur))
		if i == 3 && x.cur >= alertLimit {
			n = inLang(thou(alertLimit)) + "+"
		}
		d.put(px, py+4.8, wide-3, 7.5, false, []string{n})
		if w.HasPrev {
			d.font(false, 8.5, cSoft)
			d.put(px, py+12.6, wide-3, 4.5, false, []string{inLang(change(x.cur, x.prev))})
		}
	}
	d.SetY(y + 21 + map[bool]float64{true: 17.5, false: 13}[w.HasPrev])
}

func (d *doc) todo() {
	l := d.w.Todo
	d.section("Co warto zrobić", "", 24)
	if len(l) == 0 {
		t := "Z danych w tym raporcie nie wynika nic do zrobienia."
		if d.w.Cur.Events == 0 {
			t = "Podłącz maszyny albo sprawdź, dlaczego nie przysyłają danych. Bez danych nie ma z czego wyciągać wniosków."
		}
		d.para(t, 9.5, cInk, 3)
		return
	}
	for i, t := range l[:min(6, len(l))] {
		d.font(false, 9.5, cInk)
		text := d.lines(t.Text, inner-9, 4)
		d.room(float64(len(text))*4.7 + 8)
		y := d.GetY() + 0.8
		d.font(true, 10, cGreen)
		d.put(edge, y, 8, 5, false, []string{fmt.Sprintf("%d.", i+1)})
		d.font(true, 10, cInk)
		y = d.put(edge+8, y, inner-9, 5, false, []string{inLang(t.Title)})
		d.font(false, 9.5, cInk)
		d.SetY(d.put(edge+8, y, inner-9, 4.7, false, text) + 1.6)
	}
}

// chart: dwa wykresy z tą samą osią czasu, każdy we własnej skali, bo
// zwykłego ruchu jest zwykle setki razy więcej niż podejrzanego.
func (d *doc) chart() {
	w := d.w
	if w.Cur.Events == 0 {
		return
	}
	const high, left = 21.0, 14.0
	d.section("Kiedy się działo", "Każdy słupek to dwie godziny. Oba wykresy mają osobną skalę.", 2*(high+7)+8)
	from, span := w.From, w.To.Sub(w.From).Hours()
	wide := inner - left
	pos := func(t time.Time) float64 { return edge + left + wide*t.Sub(from).Hours()/span }
	first := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, from.Location())
	for _, x := range []struct {
		name string
		v    []int
		c    rgb
	}{{"Wszystkie zdarzenia", w.All, cBar}, {"Nieudane logowania i podejrzane zachowania", w.Bad, cRed}} {
		top := 0
		for _, n := range x.v {
			top = max(top, n)
		}
		y := d.GetY() + 1
		d.font(true, 8.5, cInk)
		d.put(edge+left, y, wide, 4.5, false, []string{inLang(x.name)})
		y += 5.5
		for i := 0; i <= 8; i++ {
			if t := first.AddDate(0, 0, i); !t.Before(from) && !t.After(w.To) {
				d.SetDrawColor(cLine[0], cLine[1], cLine[2])
				d.SetLineWidth(0.15)
				d.Line(pos(t), y, pos(t), y+high)
			}
		}
		d.fill(x.c)
		bar := wide * (weekStep / 3600000.0) / span
		for i, n := range x.v {
			if n > 0 {
				h := max(0.3, high*float64(n)/float64(top))
				px := edge + left + float64(i)*bar
				d.Rect(px+0.12, y+high-h, min(bar, pageW-edge-px)-0.24, h, "F")
			}
		}
		d.SetDrawColor(cSoft[0], cSoft[1], cSoft[2])
		d.SetLineWidth(0.25)
		d.Line(edge+left, y+high, pageW-edge, y+high)
		d.font(false, 7.5, cSoft)
		if top > 0 {
			d.put(edge, y-1.6, left-2, 3.5, true, []string{inLang(thou(top))})
		} else {
			d.put(edge+left, y+high/2, wide, 4, false, []string{inLang("Nic takiego nie zapisano.")})
		}
		d.put(edge, y+high-1.8, left-2, 3.5, true, []string{"0"})
		d.SetY(y + high + 1)
	}
	y := d.GetY()
	d.font(false, 7.8, cSoft)
	for i := 0; i < 8; i++ {
		t := first.AddDate(0, 0, i)
		a, b := max(pos(t), edge+left), min(pos(t.AddDate(0, 0, 1)), pageW-edge)
		if b-a > 12 {
			d.SetXY(a, y)
			day := daysPL[t.Weekday()] + " " + t.Format("2.01")
			if cfg().Lang == "en" {
				day = t.Format("Mon, Jan 2")
			}
			d.CellFormat(b-a, 4, day, "", 0, "CM", false, 0, "")
		}
	}
	d.SetY(y + 4)
}

func (d *doc) alerts() {
	w := d.w
	if len(w.Alerts) == 0 {
		d.section("Alarmy", "", 10)
		d.para("W tym okresie nie było alarmów i żaden wcześniejszy nie czeka na sprawdzenie.", 9.5, cInk, 2)
		return
	}
	n := thou(w.Cur.Alerts)
	if w.Cur.Alerts >= alertLimit {
		n = "co najmniej " + n
	}
	note := "W tym okresie: " + n + ". Na sprawdzenie czeka: " + thou(w.Open)
	if w.Old > 0 {
		note += ", w tym starsze: " + thou(w.Old)
	}
	if w.Crit > 0 {
		note += ", krytyczne: " + thou(w.Crit)
	}
	var kinds []string
	for _, k := range w.Kinds[:min(5, len(w.Kinds))] {
		kinds = append(kinds, k.Name+": "+thou(k.N))
	}
	if note += "."; len(kinds) > 1 {
		note += " Najczęstsze rodzaje: " + strings.Join(kinds, ", ") + "."
	}
	d.section("Alarmy", note, 30)
	var rows [][]cell
	for _, a := range w.Alerts[:min(rowsAlerts, len(w.Alerts))] {
		st := cell{text: "Sprawdzony"}
		switch {
		case !a.Ack && a.Sev >= 3:
			st = cell{text: "Krytyczny, do sprawdzenia", color: &cRed}
		case !a.Ack:
			st = cell{text: "Do sprawdzenia", color: &cAmber}
		case a.Muted:
			st = cell{text: "Zaufany adres"}
		case a.AckBy == "": // np. maszyna sama wróciła
			st = cell{text: "Zamknięty sam"}
		}
		rows = append(rows, []cell{{text: rawText(clip(inLang(a.Title), 60)), sub: a.Text}, {text: stampPL(time.UnixMilli(a.Ts))}, st})
	}
	d.table([]column{{"Co się stało", 104, false}, {"Kiedy", 38, false}, {"Stan", 32, false}}, rows, moreText(len(w.Alerts), len(rows), "Alarmy"))
}

func (d *doc) place(cc, ip string) string {
	switch {
	case isPrivate(ip):
		return "Sieć lokalna"
	case countryPL(cc) != "":
		return countryPL(cc)
	case !d.w.GeoOK:
		return "Brak bazy krajów"
	}
	return "Kraj nieznany"
}

// addr: nazwa nadana adresowi, a pod nią sam adres.
func addrCell(name, ip string) cell {
	if name == "" || strings.HasPrefix(name, "Sieć lokalna") {
		return cell{text: ip}
	}
	return cell{text: rawText(name), sub: ip}
}

func (d *doc) logins() {
	w := d.w
	if w.LoginN == 0 {
		d.section("Udane logowania z nowych miejsc", "", 10)
		t := "Nikt nie zalogował się z nowego ani podejrzanego adresu."
		if w.Cur.OK == 0 {
			t = "Portier nie zapisał w tym okresie żadnego udanego logowania."
		}
		d.para(t, 9.5, cInk, 2)
		return
	}
	d.section("Udane logowania z nowych miejsc", "Udane logowania z adresów, z których to konto wcześniej się nie logowało albo z których ktoś zgadywał hasła. Sprawdź, czy to ktoś znajomy.", 24)
	var rows [][]cell
	for _, l := range w.Logins {
		st := cell{text: "Sprawdzone"}
		if !l.Ack {
			st = cell{text: "Do sprawdzenia", color: &cAmber}
		}
		who := cell{text: "Nieznane konto", sub: inLang(l.Service)}
		if l.User != "" {
			who.text = rawText(clip(l.User, 26))
		}
		if l.Agent != "" {
			who.sub += ", " + l.Agent
		}
		who.sub = rawText(who.sub)
		from := addrCell(l.Name, l.IP)
		from.sub = strings.TrimPrefix(from.sub+", "+d.place(l.CC, l.IP), ", ")
		rows = append(rows, []cell{who, from, {text: stampPL(time.UnixMilli(l.Ts))}, st})
	}
	d.table([]column{{"Konto", 50, false}, {"Skąd", 58, false}, {"Kiedy", 38, false}, {"Stan", 28, false}}, rows, moreText(w.LoginN, len(rows), "Alarmy"))
}

func (d *doc) threats() {
	w := d.w
	if len(w.Threats) == 0 {
		d.section("Najgroźniejsze adresy", "", 10)
		d.para("Żaden adres nie zachowywał się na tyle podejrzanie, żeby trafić na tę listę.", 9.5, cInk, 2)
		return
	}
	d.section("Najgroźniejsze adresy", fmt.Sprintf("Atakujące: %s, podejrzane: %s. Liczą się nieudane logowania i szukanie luk w tym okresie. To, że adres jest na liście, nie znaczy, że atak się udał.", thou(w.AttackN), thou(w.WatchN)), 24)
	var rows [][]cell
	for _, t := range w.Threats {
		v := cell{text: verdictNames[t.Verdict], color: &cAmber}
		if t.Verdict == "attack" {
			v.color = &cRed
		}
		rows = append(rows, []cell{addrCell(t.Name, t.IP), {text: d.place(t.Geo.CC, t.IP), sub: rawText(clip(t.Geo.Org, 24))}, {text: t.Why}, {text: thou(t.N)}, v})
	}
	d.table([]column{{"Adres", 45, false}, {"Kraj i operator", 38, false}, {"Powód", 53, false}, {"Prób", 17, true}, {"Ocena", 21, true}}, rows, moreText(w.AttackN+w.WatchN, len(rows), "Adresy"))
}

func (d *doc) exposed() {
	l := d.w.Exposed
	if len(l) == 0 {
		d.section("Usługi dostępne z internetu", "", 10)
		d.para("Portier nie zauważył, żeby ktoś z internetu dotarł do usługi, która zwykle nie powinna być publiczna (np. baza danych, zdalny pulpit, udziały plików).", 9.5, cInk, 3)
		return
	}
	d.section("Usługi dostępne z internetu", "Do tych usług dotarł ktoś spoza sieci. Samo połączenie nie znaczy, że się zalogował, ale takie usługi zwykle powinny być zamknięte. Ostatnia kolumna: ile obcych adresów połączyło się w tym okresie.", 24)
	var rows [][]cell
	for _, x := range l[:min(rowsExposed, len(l))] {
		rows = append(rows, []cell{{text: x.Name, sub: x.Advice}, {text: rawText(clip(x.Agent, 24)), sub: "port " + x.Port}, {text: datePL(time.UnixMilli(x.Ts))}, {text: thou(x.IPs)}})
	}
	d.table([]column{{"Usługa", 76, false}, {"Maszyna", 44, false}, {"Od kiedy wiadomo", 30, false}, {"Obce adresy", 24, true}}, rows, moreText(len(l), len(rows), "Alarmy"))
}

func (d *doc) usage() {
	l := d.w.Usage
	if len(l) == 0 {
		d.section("Najwięcej przesłanych danych", "", 10)
		d.para("Nie ma pomiarów ruchu z tego okresu. Mierzy go agent na Linuksie albo router przez NetFlow.", 9.5, cInk, 2)
		return
	}
	d.section("Najwięcej przesłanych danych", "Tylko urządzenia, których ruch jest mierzony: przez agenta na Linuksie albo router z NetFlow.", 24)
	var rows [][]cell
	for _, u := range l {
		rows = append(rows, []cell{addrCell(u.Name, u.IP), {text: sizeText(u.Down)}, {text: sizeText(u.Up)}, {text: sizeText(u.Down + u.Up)}})
	}
	d.table([]column{{"Urządzenie", 84, false}, {"Pobrane", 30, true}, {"Wysłane", 30, true}, {"Razem", 30, true}}, rows, "")
}

func (d *doc) machines() {
	l := d.w.Machines
	if len(l) == 0 {
		d.section("Stan maszyn", "", 10)
		d.para("Nie ma jeszcze żadnej podłączonej maszyny.", 9.5, cInk, 2)
		return
	}
	d.section("Stan maszyn", "Stan z chwili utworzenia raportu: "+stampPL(d.w.Made)+".", 24)
	var rows [][]cell
	for _, m := range l[:min(rowsMachines, len(l))] {
		st := cell{text: m.State}
		if m.State == "Milczy" {
			st.color = &cRed
		}
		rows = append(rows, []cell{{text: rawText(clip(m.Name, 45)), sub: titleCase(m.Note)}, st, {text: stampPL(time.UnixMilli(m.Last))}, {text: thou(m.Events)}})
	}
	d.table([]column{{"Maszyna", 82, false}, {"Stan", 28, false}, {"Ostatnio", 38, false}, {"Zdarzenia", 26, true}}, rows, moreText(len(l), len(rows), "Źródła"))
}

func (d *doc) method() {
	d.section("Jak czytać ten raport", "", 12)
	d.para("Raport powstał automatycznie "+stampPL(d.w.Made)+" ze zdarzeń, które Portier odebrał od podłączonych maszyn. Nie obejmuje maszyn i usług, które nie są podłączone. Kraj adresu jest przybliżony, a napastnicy często używają cudzych serwerów. Adres uznajemy za podejrzany po stałych regułach: nieudane logowania, szukanie luk, znane narzędzia do skanowania. Dane o krajach: DB-IP (CC\u00a0BY\u00a04.0).", 8.5, cSoft, 8)
}

func (s *Server) weekFile(from, to, now time.Time) ([]byte, *week, error) {
	w, err := s.week(from, to, now)
	if err != nil {
		return nil, nil, err
	}
	var b bytes.Buffer
	err = weekPDF(w, &b)
	return b.Bytes(), w, err
}
