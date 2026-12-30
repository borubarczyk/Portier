package server

import (
	"errors"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
	"gopkg.in/yaml.v3"
)

// Address to wpis książki adresowej: pojedynczy adres albo cała sieć.
type Address struct {
	IP      string `yaml:"ip" json:"ip"`
	Name    string `yaml:"name" json:"name"`
	Group   string `yaml:"group,omitempty" json:"group"`
	Trusted bool   `yaml:"trusted" json:"trusted"`
	Rating  string `yaml:"rating,omitempty" json:"rating"` // attack | watch | normal, puste = ocena automatyczna
	Note    string `yaml:"note,omitempty" json:"note"`
	prefix  netip.Prefix
}

// Book trzyma adresy w pliku YAML; można go zmieniać ręcznie i w panelu.
type Book struct {
	mu    sync.RWMutex
	path  string
	mtime time.Time
	list  []Address
	auto  map[string]string // nazwy podpowiedziane przez UniFi i agentów
	dns   map[string]bool   // nazwę podał wskazany serwer DNS
	own   map[string]int64  // publiczne adresy własnego łącza → kiedy potwierdzone
	weak  map[string]bool   // te z AdGuarda, Pi-hole i DNS; pewniejsze źródło je zastąpi
}

func OpenBook(path string) (*Book, error) {
	b := &Book{path: path, auto: map[string]string{}, weak: map[string]bool{}, dns: map[string]bool{}}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return b, b.save()
	}
	return b, b.reload()
}

func (b *Book) reload() error {
	st, err := os.Stat(b.path)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if st.ModTime().Equal(b.mtime) {
		return nil
	}
	raw, err := os.ReadFile(b.path)
	if err != nil {
		return err
	}
	var f struct {
		Addresses []Address `yaml:"addresses"`
	}
	b.mtime = st.ModTime()
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return err
	}
	for i := range f.Addresses {
		p, err := parsePrefix(f.Addresses[i].IP)
		if err != nil {
			return errors.New(f.Addresses[i].IP + ": " + err.Error())
		}
		if !validRating(f.Addresses[i].Rating) {
			return errors.New(f.Addresses[i].IP + ": rating musi być jednym z: attack, watch, normal")
		}
		f.Addresses[i].prefix = p
	}
	b.list = f.Addresses
	b.sort()
	return nil
}

func (b *Book) sort() {
	sort.SliceStable(b.list, func(i, j int) bool { return b.list[i].prefix.Bits() > b.list[j].prefix.Bits() })
}

func (b *Book) save() error {
	list := b.list
	if list == nil {
		list = []Address{}
	}
	out, err := yaml.Marshal(map[string]any{"addresses": list})
	if err != nil {
		return err
	}
	head := "# Twoje adresy. Możesz edytować tu lub w panelu (panel nie zachowuje własnych komentarzy).\n# ip: adres albo sieć, np. 192.168.1.0/24; trusted: true = bez alarmów\n# rating: attack, watch lub normal = ocena ustawiona ręcznie (bez tego Portier ocenia sam)\n"
	tmp := b.path + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(head), out...), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, b.path); err != nil {
		return err
	}
	if st, err := os.Stat(b.path); err == nil {
		b.mtime = st.ModTime()
	}
	return nil
}

func (b *Book) Put(a Address) error {
	p, err := parsePrefix(a.IP)
	if err != nil {
		return err
	}
	a.Name, a.Group = strings.TrimSpace(a.Name), strings.TrimSpace(a.Group)
	if !validRating(a.Rating) {
		return errors.New("nieznana ocena")
	}
	if a.Trusted {
		a.Rating = ""
	}
	if a.Name == "" && a.Rating == "" && !a.Trusted {
		return errors.New("podaj nazwę albo wybierz ocenę")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	a.prefix, a.IP = p, p.String()
	if p.IsSingleIP() {
		a.IP = p.Addr().String()
	}
	old := append([]Address(nil), b.list...)
	b.remove(p)
	b.list = append(b.list, a)
	b.sort()
	if err := b.save(); err != nil {
		b.list = old
		return err
	}
	return nil
}

func (b *Book) remove(p netip.Prefix) {
	out := []Address{}
	for _, x := range b.list {
		if x.prefix != p {
			out = append(out, x)
		}
	}
	b.list = out
}

func (b *Book) Delete(ip string) error {
	p, err := parsePrefix(ip)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remove(p)
	return b.save()
}

func (b *Book) All() []Address {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return append([]Address{}, b.list...)
}

func (b *Book) SetAuto(ip, name string) {
	if ip = cleanIP(ip); ip == "" || name == "" {
		return
	}
	b.mu.Lock()
	b.auto[ip] = clip(name, 80)
	delete(b.weak, ip)
	b.mu.Unlock()
}

// SetDNS zapisuje nazwę od wskazanego serwera DNS. Ustępuje nazwom od agentów i
// z UniFi, ale jest ważniejsza niż z AdGuarda. Pusta usuwa poprzednią.
func (b *Book) SetDNS(ip, name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.auto[ip] != "" && !b.weak[ip]:
	case name != "":
		b.auto[ip], b.weak[ip], b.dns[ip] = clip(name, 80), true, true
	case b.dns[ip]:
		delete(b.auto, ip)
		delete(b.weak, ip)
		delete(b.dns, ip)
	}
}

// SuggestAuto podpowiada nazwę, ale nie nadpisuje już znanej (np. z UniFi).
func (b *Book) SuggestAuto(ip, name string) {
	if ip = cleanIP(ip); ip == "" || name == "" {
		return
	}
	b.mu.Lock()
	if b.auto[ip] == "" {
		b.auto[ip], b.weak[ip] = clip(name, 80), true
	}
	b.mu.Unlock()
}

func validRating(r string) bool {
	return r == "" || r == "attack" || r == "watch" || r == "normal"
}

// Rating zwraca ocenę ustawioną ręcznie; "" oznacza automatyczną.
func (b *Book) Rating(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for i := range b.list { // od najdokładniejszego wpisu
		x := &b.list[i]
		if !x.prefix.Contains(a) {
			continue
		}
		if x.Trusted {
			return "known"
		}
		if x.Rating != "" || x.prefix.IsSingleIP() {
			return x.Rating
		}
	}
	return ""
}

// Find: najpierw dokładny wpis, potem nazwa automatyczna, na końcu sieć.
func (b *Book) Find(ip string) (name string, trusted bool, labelled bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	auto := b.auto[ip]
	for i := range b.list {
		x := &b.list[i]
		if x.prefix.Contains(a) {
			if !labelled { // o zaufaniu decyduje najdokładniejszy wpis
				trusted, labelled = x.Trusted, true
			}
			if auto != "" && !x.prefix.IsSingleIP() {
				return auto, trusted, true
			}
			if x.Name != "" { // wpis z samą oceną nie ma nazwy, szukamy dalej
				return x.Name, trusted, true
			}
		}
	}
	if auto != "" {
		return auto, trusted, labelled
	}
	if dockerNet.Contains(a) {
		return "Sieć lokalna lub Docker", trusted, labelled
	}
	if isPrivate(ip) {
		return "Sieć lokalna", trusted, labelled
	}
	return "", trusted, labelled
}

type Geo struct {
	CC      string  `json:"cc"`
	Country string  `json:"country"`
	City    string  `json:"city"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	Org     string  `json:"org"`
}

// GeoDB czyta bazy z dysku; żaden adres nie jest wysyłany na zewnątrz.
type GeoDB struct {
	city4, city6, asn *maxminddb.Reader
	fixed             map[string]Geo // tylko tryb demo
}

func OpenGeo(dir string) *GeoDB {
	open := func(n string) *maxminddb.Reader {
		r, err := maxminddb.Open(dir + "/" + n)
		if err != nil {
			return nil
		}
		return r
	}
	return &GeoDB{city4: open("dbip-city-ipv4.mmdb"), city6: open("dbip-city-ipv6.mmdb"), asn: open("asn.mmdb")}
}

func (g *GeoDB) Ready() bool { return g.city4 != nil || g.fixed != nil }

func (g *GeoDB) Lookup(ip string) (out Geo) {
	if x, ok := g.fixed[ip]; ok {
		return x
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || isPrivate(ip) {
		return
	}
	db := g.city4
	if a.Is6() {
		db = g.city6
	}
	if db != nil {
		var r struct {
			CC   string  `maxminddb:"country_code"`
			City string  `maxminddb:"city"`
			Lat  float64 `maxminddb:"latitude"`
			Lon  float64 `maxminddb:"longitude"`
		}
		if db.Lookup(a).Decode(&r) == nil {
			out.CC, out.City, out.Lat, out.Lon = r.CC, r.City, r.Lat, r.Lon
		}
	}
	if g.asn != nil {
		var r struct {
			Org string `maxminddb:"autonomous_system_organization"`
		}
		if g.asn.Lookup(a).Decode(&r) == nil {
			out.Org = r.Org
		}
	}
	return
}
