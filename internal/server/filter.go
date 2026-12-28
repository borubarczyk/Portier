package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Filter to jeden wspólny filtr dla wszystkich widoków. Warunki przychodzą jako
// f=pole:wartość (z minusem na początku: „oprócz”) oraz q=dowolny tekst.
// To samo pole podane kilka razy znaczy „lub”, różne pola znaczą „i”.
type Filter struct {
	st    *Store
	from  int64
	q     string
	terms []term
	ips   []IPInfo // wszystkie adresy z okresu, pobrane raz
	got   bool
}

type term struct {
	field, value string
	not          bool
}

// pola zapisane przy zdarzeniu
var eventCols = map[string]string{"user": "user", "agent": "agent", "kind": "kind", "service": "service", "site": "target", "outcome": "outcome", "tag": "tag", "source": "source", "method": "method"}

// pola wynikające z adresu
var ipFields = map[string]bool{"ip": true, "verdict": true, "country": true, "org": true, "scope": true, "list": true}

func (s *Store) newFilter(r *http.Request) (*Filter, error) {
	f := &Filter{st: s, from: since(r), q: strings.TrimSpace(r.URL.Query().Get("q"))}
	if len(f.q) > 200 {
		return nil, errors.New("za długi tekst wyszukiwania")
	}
	all := r.URL.Query()["f"]
	if len(all) > 30 {
		return nil, errors.New("za dużo filtrów naraz")
	}
	for _, x := range all {
		t := term{}
		x, t.not = strings.CutPrefix(x, "-")
		var ok bool
		t.field, t.value, ok = strings.Cut(x, ":")
		if !ok || (eventCols[t.field] == "" && !ipFields[t.field] && t.field != "code") {
			return nil, fmt.Errorf("nieznany filtr „%s”", clip(x, 40))
		}
		if t.field == "ip" {
			if _, err := parsePrefix(t.value); err != nil {
				return nil, err
			}
		}
		f.terms = append(f.terms, t)
	}
	return f, nil
}

func (f *Filter) empty() bool { return f.q == "" && len(f.terms) == 0 }

func (f *Filter) without(field string) *Filter {
	g := *f
	g.terms = nil
	for _, t := range f.terms {
		if t.field != field {
			g.terms = append(g.terms, t)
		}
	}
	return &g
}

func (f *Filter) allIPs() []IPInfo {
	if !f.got {
		f.ips, f.got = f.st.IPs(f.from), true
	}
	return f.ips
}

func scopeOf(i *IPInfo) string {
	if i.Private {
		return "lan"
	}
	return "wan"
}

func (t *term) matchIP(i *IPInfo) bool {
	switch t.field {
	case "ip":
		p, err := parsePrefix(t.value)
		a, err2 := netip.ParseAddr(i.IP)
		return err == nil && err2 == nil && p.Contains(a)
	case "verdict":
		return i.Verdict == t.value
	case "country":
		return strings.EqualFold(i.Geo.CC, t.value)
	case "org":
		return strings.EqualFold(i.Geo.Org, t.value)
	case "scope":
		return scopeOf(i) == t.value
	case "list":
		return slices.Contains(i.Lists, t.value)
	}
	return true
}

// group łączy warunki: dodatnie na tym samym polu przez „lub”, reszta przez „i”.
func (f *Filter) group(ip bool) map[string][]term {
	m := map[string][]term{}
	for _, t := range f.terms {
		if ipFields[t.field] == ip {
			k := t.field
			if t.not {
				k = fmt.Sprintf("-%s%d", t.field, len(m)) // każde „oprócz” osobno
			}
			m[k] = append(m[k], t)
		}
	}
	return m
}

func (f *Filter) matchIP(i *IPInfo) bool {
	for _, ts := range f.group(true) {
		ok := false
		for _, t := range ts {
			ok = ok || t.matchIP(i) != t.not
		}
		if !ok {
			return false
		}
	}
	return true
}

func (f *Filter) hasIPTerms() bool {
	for _, t := range f.terms {
		if ipFields[t.field] {
			return true
		}
	}
	return false
}

func has(q string, parts ...string) bool {
	return strings.Contains(strings.ToLower(strings.Join(parts, " ")), strings.ToLower(q))
}

func (i *IPInfo) textMatch(q string) bool {
	return has(q, i.IP, i.Name, countryPL(i.Geo.CC), i.Geo.City, i.Geo.Org)
}

func jsonList(l []string) string {
	b, _ := json.Marshal(l)
	return string(b)
}

// where buduje warunek SQL na tabelę zdarzeń, razem z okresem.
func (f *Filter) where() (string, []any) {
	w, args := []string{"ts>=?"}, []any{f.from}
	if f.hasIPTerms() {
		in, all := []string{}, f.allIPs()
		for n := range all {
			if f.matchIP(&all[n]) {
				in = append(in, all[n].IP)
			}
		}
		col := "ip"
		if len(in) > 50 { // dla wielu adresów szybciej przejrzeć okres niż szukać każdego osobno
			col = "+ip"
		}
		w, args = append(w, col+" IN (SELECT value FROM json_each(?))"), append(args, jsonList(in))
	}
	for _, ts := range f.group(false) {
		var or []string
		for _, t := range ts {
			var c string
			if t.field == "code" {
				if n, err := strconv.Atoi(t.value); err == nil && n >= 100 {
					c, args = isWeb+" AND status=?", append(args, n)
				} else {
					n, _ := strconv.Atoi(strings.TrimSuffix(t.value, "xx"))
					c, args = isWeb+" AND status/100=?", append(args, n)
				}
			} else {
				c, args = eventCols[t.field]+"=?", append(args, t.value)
			}
			if t.not {
				c = "NOT (" + c + ")"
			}
			or = append(or, "("+c+")")
		}
		w = append(w, "("+strings.Join(or, " OR ")+")")
	}
	if f.q != "" {
		in, all := []string{}, f.allIPs()
		for n := range all {
			if all[n].textMatch(f.q) {
				in = append(in, all[n].IP)
			}
		}
		like := "%" + likePrefix(f.q)
		or := []string{"+ip IN (SELECT value FROM json_each(?))"}
		args = append(args, jsonList(in))
		for _, c := range []string{"user", "target", "path", "text", "agent", "service", "source", "ua"} {
			or = append(or, c+` LIKE ? ESCAPE '\'`)
			args = append(args, like)
		}
		w = append(w, "("+strings.Join(or, " OR ")+")")
	}
	return strings.Join(w, " AND "), args
}

// list zwraca adresy pasujące do całego filtra, także do warunków na zdarzenia.
func (f *Filter) list() ([]IPInfo, error) {
	all := f.allIPs()
	var in map[string]bool
	if f.q != "" || len(f.group(false)) > 0 {
		w, args := f.where()
		rows, err := f.st.db.Query(`SELECT DISTINCT ip FROM events WHERE ip!='' AND `+w, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		in = map[string]bool{}
		for rows.Next() {
			var ip string
			if err := rows.Scan(&ip); err != nil {
				return nil, err
			}
			in[ip] = true
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	out := []IPInfo{}
	for i := range all {
		if f.matchIP(&all[i]) && (in == nil || in[all[i].IP]) {
			out = append(out, all[i])
		}
	}
	return out, nil
}

// listPeriod: jak list, ale liczniki obejmują tylko wybrany okres i filtr,
// a nie całą historię adresu. Dzięki temu zgadzają się z Przeglądem.
func (f *Filter) listPeriod() ([]IPInfo, error) {
	l, err := f.list()
	if err != nil {
		return nil, err
	}
	w, args := f.where()
	rows, err := f.st.db.Query(`SELECT ip,SUM(status>0 AND kind IN('web','login')),SUM(kind='login' AND outcome='ok'),SUM(kind='login' AND outcome='fail') FROM events WHERE ip!='' AND `+w+` GROUP BY ip`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	n := map[string][3]int{}
	for rows.Next() {
		var ip string
		var c [3]int
		if err := rows.Scan(&ip, &c[0], &c[1], &c[2]); err != nil {
			return nil, err
		}
		n[ip] = c
	}
	for i := range l {
		c := n[l[i].IP]
		l[i].Web, l[i].LoginOK, l[i].LoginFail = c[0], c[1], c[2]
	}
	return l, rows.Err()
}

// row sprawdza wiersz spoza tabeli zdarzeń (połączenie, przepływ): adres,
// maszynę, usługę i tekst. Pozostałe warunki tu nie mają zastosowania.
func (f *Filter) row(i *IPInfo, agent, service string, text ...string) bool {
	if !f.matchIP(i) {
		return false
	}
	for _, ts := range f.group(false) {
		ok, applies := false, false
		for _, t := range ts {
			v := ""
			switch t.field {
			case "agent":
				v = agent
			case "service":
				v = service
			default:
				continue
			}
			if v == "" { // ten widok nie zna tej cechy
				continue
			}
			applies = true
			ok = ok || (v == t.value) != t.not
		}
		if applies && !ok {
			return false
		}
	}
	return f.q == "" || i.textMatch(f.q) || has(f.q, append(text, agent, service)...)
}

type facet struct {
	Value string `json:"v"`
	Label string `json:"label"`
	N     int    `json:"n"`
}

var kindNames = map[string]string{"web": "Żądania WWW", "login": "Logowania", "logout": "Rozłączenia", "sudo": "Polecenia sudo", "conn": "Połączenia", "net": "Zapora i sieć"}
var outcomeNames = map[string]string{"ok": "Udane", "fail": "Nieudane"}
var verdictNames = map[string]string{"known": "Znany", "normal": "Zwykły", "watch": "Podejrzany", "attack": "Atakuje"}
var scopeNames = map[string]string{"lan": "Sieć lokalna", "wan": "Internet"}

func facetLabel(field, v string) string {
	l := ""
	switch field {
	case "kind":
		l = kindNames[v]
	case "outcome":
		l = outcomeNames[v]
	case "verdict":
		l = verdictNames[v]
	case "scope":
		l = scopeNames[v]
	case "country":
		l = countryPL(v)
	case "list":
		l = threatNames([]string{v})
	case "service":
		l = serviceLabel(v)
	case "tag":
		l = titleCase(tagName(v))
	case "code":
		if n, err := strconv.Atoi(v); err == nil {
			l = v + " " + codeName(n)
		}
	}
	return orHost(l, v)
}

// facets podpowiada wartości pola wraz z liczbą trafień w obecnym filtrze.
func (f *Filter) facets(field, search string) ([]facet, error) {
	g := f.without(field)
	m := map[string]int{}
	if ipFields[field] {
		l, err := g.list()
		if err != nil {
			return nil, err
		}
		for n := range l {
			i := &l[n]
			switch field {
			case "ip":
				m[i.IP] = i.Web + i.LoginFail + i.LoginOK + i.Conns
			case "verdict":
				m[i.Verdict]++
			case "country":
				m[i.Geo.CC]++
			case "org":
				m[i.Geo.Org]++
			case "scope":
				m[scopeOf(i)]++
			case "list":
				for _, id := range i.Lists {
					m[id]++
				}
			}
		}
	} else {
		col, extra := eventCols[field], ""
		if field == "code" {
			col, extra = "CAST(status AS TEXT)", " AND "+isWeb
		}
		if col == "" {
			return nil, errors.New("nieznane pole")
		}
		w, args := g.where()
		rows, err := f.st.db.Query(`SELECT `+col+`,COUNT(*) FROM events WHERE `+w+extra+` GROUP BY 1 ORDER BY 2 DESC LIMIT 500`, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var v string
			var n int
			if err := rows.Scan(&v, &n); err != nil {
				return nil, err
			}
			m[v] = n
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	delete(m, "")
	out := []facet{}
	for v, n := range m {
		x := facet{v, facetLabel(field, v), n}
		if field == "ip" {
			if name, _, _ := f.st.book.Find(v); name != "" {
				x.Label = name + " (" + v + ")"
			}
		}
		if search == "" || has(search, x.Label, v) {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].N != out[b].N {
			return out[a].N > out[b].N
		}
		return out[a].Value < out[b].Value
	})
	return out[:min(len(out), 40)], nil
}
