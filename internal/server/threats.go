package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Publiczne listy zagrożeń. Portier pobiera całe listy i porównuje adresy
// u siebie, więc nikt na zewnątrz nie dowiaduje się, kto się z Tobą łączy.

type threatList struct {
	id, name, home string
	what           string  // co zawiera lista
	means          string  // co z tego wynika dla adresu
	points         float64 // razem mniej niż 60, bo sama lista nie robi z adresu napastnika
	urls           []string
}

var threatLists = []threatList{
	{"ipsum", "IPsum", "https://github.com/stamparm/ipsum", "Adresy, które są naraz na co najmniej 3 publicznych listach skanerów i napastników.",
		"Inni administratorzy zgłaszali ten adres za skanowanie lub ataki. Mógł od tego czasu zmienić właściciela.", 20,
		[]string{"https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"}},
	{"spamhaus", "Spamhaus DROP", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/", "Całe sieci przejęte lub prowadzone przez przestępców.",
		"Sieć, z której pochodzi ten adres, według Spamhaus należy do przestępców. Zwykle nie ma powodu się z nią łączyć.", 25,
		[]string{"https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"}},
	{"tor", "Sieć Tor", "https://check.torproject.org/api/bulk", "Wyjścia z sieci Tor, która ukrywa adres użytkownika. To informacja, nie dodaje punktów.",
		"Ktoś ukrywa swój prawdziwy adres. Robią to i napastnicy, i zwykli ludzie dbający o prywatność, więc nie zmienia to oceny.", 0,
		[]string{"https://check.torproject.org/torbulkexitlist"}},
}

const (
	threatMax   = 8 << 20 // największa lista ma dziś około 0,3 MB
	threatRetry = time.Hour
)

type threatState struct {
	Off     bool         `json:"off,omitempty"`
	Tags    []threatETag `json:"tags,omitempty"`
	Fetched int64        `json:"fetched"` // kiedy ostatnio mieliśmy pewność, że lista jest świeża
	Tried   int64        `json:"tried"`
	Next    int64        `json:"next"`
	Err     string       `json:"err,omitempty"`
	set     *prefixSet
}

type threatETag struct{ ETag, Modified string }

type Threats struct {
	mu     sync.RWMutex
	busy   sync.Mutex // jedno pobieranie naraz
	dir    string
	st     *Store
	client *http.Client
	lists  []threatList
	state  map[string]*threatState
}

const threatKey = "threat_lists"

func OpenThreats(dir string, st *Store) *Threats {
	t := &Threats{dir: dir, st: st, lists: threatLists, state: map[string]*threatState{}, client: &http.Client{Timeout: time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 4 {
			return errors.New("niedozwolone przekierowanie")
		}
		return nil
	}}}
	if v := st.getKV(threatKey); v != "" {
		if err := json.Unmarshal([]byte(v), &t.state); err != nil {
			log.Println("listy zagrożeń:", err)
		}
	}
	for _, l := range t.lists {
		s := t.state[l.id]
		if s == nil {
			s = &threatState{}
			t.state[l.id] = s
		}
		var parts [][]byte
		for n := range l.urls {
			b, err := os.ReadFile(t.file(l.id, n))
			if err != nil {
				break
			}
			parts = append(parts, b)
		}
		set, err := parseThreats(parts)
		if len(parts) < len(l.urls) || err != nil { // np. baza przywrócona z kopii: pobierz od nowa
			s.Tags, s.Fetched, s.Next = nil, 0, 0
			continue
		}
		s.set = set
	}
	return t
}

func (t *Threats) file(id string, n int) string {
	return filepath.Join(t.dir, fmt.Sprintf("%s-%d.txt", id, n))
}

// hits: listy, na których jest adres.
func (t *Threats) hits(ip string) (out []string) {
	if t == nil || isPrivate(ip) {
		return nil
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, l := range t.lists {
		if s := t.state[l.id]; !s.Off && s.set.has(a) {
			out = append(out, l.id)
		}
	}
	return out
}

func threatByID(id string) *threatList {
	for i := range threatLists {
		if threatLists[i].id == id {
			return &threatLists[i]
		}
	}
	return nil
}

func threatPoints(ids []string) (n float64) {
	for _, id := range ids {
		if l := threatByID(id); l != nil {
			n += l.points
		}
	}
	return n
}

func threatNames(ids []string) string {
	var out []string
	for _, id := range ids {
		if l := threatByID(id); l != nil {
			out = append(out, l.name)
		}
	}
	return strings.Join(out, ", ")
}

type threatView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Home    string `json:"home"`
	What    string `json:"what"`
	Means   string `json:"means"`
	Points  int    `json:"points"`
	On      bool   `json:"on"`
	Entries int    `json:"entries"`
	Credit  string `json:"credit,omitempty"`
	Fetched int64  `json:"fetched"`
	Tried   int64  `json:"tried"`
	Err     string `json:"err,omitempty"`
}

// view opisuje wszystkie listy albo tylko wskazane.
func (t *Threats) view(only []string) []threatView {
	out := []threatView{}
	if t == nil {
		return out
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, l := range t.lists {
		if only != nil && !slices.Contains(only, l.id) {
			continue
		}
		s := t.state[l.id]
		v := threatView{ID: l.id, Name: l.name, Home: l.home, What: l.what, Means: l.means, Points: int(l.points), On: !s.Off, Fetched: s.Fetched, Tried: s.Tried, Err: s.Err}
		if s.set != nil {
			v.Entries, v.Credit = len(s.set.m), s.set.credit
		}
		out = append(out, v)
	}
	return out
}

func (t *Threats) save() error {
	t.mu.RLock()
	b, err := json.Marshal(t.state)
	t.mu.RUnlock()
	if err != nil {
		return err
	}
	return t.st.setKV(threatKey, string(b))
}

func (t *Threats) Switch(id string, on bool) error {
	t.mu.Lock()
	s := t.state[id]
	if s != nil {
		s.Off = !on
	}
	t.mu.Unlock()
	if s == nil {
		return errors.New("nie ma takiej listy")
	}
	return t.save()
}

// watch pobiera każdą listę mniej więcej raz na dobę, o zmiennej porze,
// żeby wszystkie Portiery świata nie pytały w tej samej minucie.
func (t *Threats) watch(ctx context.Context) {
	wait := time.Duration(5+rand.IntN(40)) * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = time.Minute
		t.refresh(ctx, false)
	}
}

// refresh pobiera listy, na które przyszła pora, a na żądanie wszystkie.
// Udane pobranie powtarzamy najwyżej co godzinę, bo tego wymaga Spamhaus.
func (t *Threats) refresh(ctx context.Context, force bool) {
	t.busy.Lock()
	defer t.busy.Unlock()
	now := time.Now()
	changed := false
	for _, l := range t.lists {
		t.mu.RLock()
		s := *t.state[l.id]
		t.mu.RUnlock()
		if s.Off || (now.UnixMilli() < s.Next && !(force && (s.Err != "" || now.Sub(time.UnixMilli(s.Tried)) > time.Hour))) {
			continue
		}
		set, tags, err := t.fetch(ctx, l, s)
		if ctx.Err() != nil {
			return
		}
		changed = true
		t.mu.Lock()
		p := t.state[l.id]
		p.Tried = now.UnixMilli()
		if err != nil {
			p.Err, p.Next = err.Error(), now.Add(threatRetry+time.Duration(rand.IntN(30))*time.Minute).UnixMilli()
			log.Printf("Lista %s: %v", l.name, err)
		} else {
			p.Err, p.Fetched, p.Tags, p.set = "", now.UnixMilli(), tags, set
			p.Next = now.Add(22*time.Hour + time.Duration(rand.IntN(240))*time.Minute).UnixMilli()
		}
		t.mu.Unlock()
	}
	if changed {
		if err := t.save(); err != nil {
			log.Println("listy zagrożeń:", err)
		}
	}
}

// fetch zastępuje listę dopiero, gdy wszystkie jej części są poprawne.
// Przy każdym błędzie zostaje poprzednia wersja, w pamięci i na dysku.
func (t *Threats) fetch(ctx context.Context, l threatList, s threatState) (*prefixSet, []threatETag, error) {
	tags := make([]threatETag, len(l.urls))
	if s.set != nil {
		copy(tags, s.Tags)
	}
	parts := make([][]byte, len(l.urls))
	fresh := make([]bool, len(l.urls))
	for n, u := range l.urls {
		b, err := t.get(ctx, u, &tags[n])
		if err != nil {
			return nil, nil, err
		}
		if fresh[n] = b != nil; !fresh[n] {
			if b, err = os.ReadFile(t.file(l.id, n)); err != nil {
				return nil, nil, errors.New("nie mogę odczytać zapisanej listy")
			}
		}
		parts[n] = b
	}
	if s.set != nil && !slices.Contains(fresh, true) {
		return s.set, tags, nil
	}
	set, err := parseThreats(parts)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(t.dir, 0o700); err != nil {
		return nil, nil, errors.New("nie mogę zapisać listy na dysku")
	}
	for n := range parts {
		if !fresh[n] {
			continue
		}
		tmp := t.file(l.id, n) + ".tmp"
		if err := errors.Join(os.WriteFile(tmp, parts[n], 0o600), os.Rename(tmp, t.file(l.id, n))); err != nil {
			log.Println("listy zagrożeń:", err)
			return nil, nil, errors.New("nie mogę zapisać listy na dysku")
		}
	}
	return set, tags, nil
}

// get zwraca treść albo nil, gdy lista nie zmieniła się od ostatniego razu.
func (t *Threats) get(ctx context.Context, addr string, tag *threatETag) ([]byte, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "https" {
		return nil, errors.New("listy pobieramy tylko przez HTTPS")
	}
	rq, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
	if err != nil {
		return nil, err
	}
	rq.Header.Set("User-Agent", "portier")
	if tag.ETag != "" {
		rq.Header.Set("If-None-Match", tag.ETag)
	}
	if tag.Modified != "" {
		rq.Header.Set("If-Modified-Since", tag.Modified)
	}
	r, err := t.client.Do(rq)
	if err != nil {
		return nil, fmt.Errorf("nie mogę połączyć się z %s", u.Host)
	}
	defer r.Body.Close()
	if r.StatusCode == 304 && *tag != (threatETag{}) {
		return nil, nil
	}
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("%s odpowiedział kodem %d", u.Host, r.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, threatMax+1))
	if err != nil {
		return nil, fmt.Errorf("%s przerwał pobieranie", u.Host)
	}
	if len(b) > threatMax {
		return nil, errors.New("lista jest podejrzanie duża, zostaje poprzednia")
	}
	*tag = threatETag{clip(r.Header.Get("ETag"), 200), clip(r.Header.Get("Last-Modified"), 100)}
	if b == nil {
		b = []byte{}
	}
	return b, nil
}

/* ---------- Dopasowanie ---------- */

// prefixSet: sieci w mapie. Adres sprawdzamy raz na każdą użytą długość
// maski, a jest ich najwyżej kilkanaście.
type prefixSet struct {
	m      map[netip.Prefix]struct{}
	b4, b6 []int
	credit string
}

func (s *prefixSet) has(a netip.Addr) bool {
	if s == nil {
		return false
	}
	bits := s.b6
	if a.Is4() {
		bits = s.b4
	}
	for _, n := range bits {
		p, err := a.Prefix(n)
		if err != nil {
			continue
		}
		if _, ok := s.m[p]; ok {
			return true
		}
	}
	return false
}

// Adresy, których na uczciwej liście być nie może.
var neverThreat = func() (out []netip.Prefix) {
	for _, p := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "::/8", "fc00::/7", "fe80::/10", "ff00::/8"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

func plausible(p netip.Prefix) bool {
	if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) || privateAddr(p.Addr()) {
		return false
	}
	return !slices.ContainsFunc(neverThreat, p.Overlaps)
}

// parseThreats rozumie zwykły tekst (adres lub sieć na początku linii) i JSON
// ze Spamhaus. Listę wyglądającą na uszkodzoną albo zatrutą odrzuca w całości.
func parseThreats(parts [][]byte) (*prefixSet, error) {
	s := &prefixSet{m: map[netip.Prefix]struct{}{}}
	var share4, share6 float64 // jaką część internetu obejmuje lista
	bad := 0
	for _, b := range parts {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			ln := strings.TrimSpace(sc.Text())
			if ln == "" || ln[0] == '#' || ln[0] == ';' {
				continue
			}
			if ln[0] == '{' {
				var j struct{ CIDR, Type, Copyright string }
				if json.Unmarshal([]byte(ln), &j) == nil && j.Type == "metadata" {
					s.credit = clip(strings.ToValidUTF8(j.Copyright, ""), 120)
					continue
				}
				ln = j.CIDR
			}
			f := strings.FieldsFunc(ln, func(r rune) bool { return r == ' ' || r == '\t' || r == ';' || r == ',' })
			if len(f) == 0 {
				bad++
				continue
			}
			p, err := parsePrefix(f[0])
			if err != nil || !plausible(p) {
				bad++
				continue
			}
			if _, dup := s.m[p]; dup {
				continue
			}
			s.m[p] = struct{}{}
			if p.Addr().Is4() {
				share4 += math.Exp2(-float64(p.Bits()))
				if !slices.Contains(s.b4, p.Bits()) {
					s.b4 = append(s.b4, p.Bits())
				}
			} else {
				share6 += math.Exp2(3 - float64(p.Bits())) // publiczne IPv6 to 2000::/3
				if !slices.Contains(s.b6, p.Bits()) {
					s.b6 = append(s.b6, p.Bits())
				}
			}
		}
		if sc.Err() != nil {
			return nil, errors.New("pobrany plik nie jest listą adresów")
		}
	}
	switch {
	case len(s.m) == 0 || bad > len(s.m)/10+10:
		return nil, errors.New("pobrany plik nie jest listą adresów")
	case share4 > 1.0/16 || share6 > 1.0/16:
		return nil, errors.New("lista obejmuje podejrzanie dużą część internetu, zostaje poprzednia")
	}
	return s, nil
}

// demo wypełnia listy zmyślonymi wpisami, bez łączenia z internetem.
func (t *Threats) demo(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, txt := range map[string]string{"ipsum": "198.51.100.4\n198.51.100.33\n192.0.2.44", "spamhaus": "198.51.100.0/27", "tor": "192.0.2.80\n198.51.100.58"} {
		s := t.state[id]
		s.set, _ = parseThreats([][]byte{[]byte(txt)})
		s.Fetched = now.Add(-3 * time.Hour).UnixMilli()
		s.Tried = s.Fetched
	}
}
