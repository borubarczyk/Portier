package server

import (
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
)

// Cudze składniki pokazywane w „O systemie”. Wersje bibliotek zna sam program,
// a pełne treści licencji są w web/licencje.txt.
type lib struct {
	Name    string `json:"name"`
	What    string `json:"what"`
	Version string `json:"version,omitempty"`
	License string `json:"license"`
	URL     string `json:"url"`
}

// moduł → do czego służy i jaka licencja
var libInfo = map[string][2]string{
	"codeberg.org/go-pdf/fpdf":                {"Raport PDF", "MIT"},
	"github.com/boombuler/barcode":            {"Kod QR do weryfikacji dwuetapowej", "MIT"},
	"github.com/coreos/go-oidc/v3":            {"Logowanie przez Keycloak", "Apache-2.0"},
	"github.com/dustin/go-humanize":           {"Składnik bazy danych", "MIT"},
	"github.com/go-jose/go-jose/v4":           {"Podpisy przy logowaniu przez Keycloak", "Apache-2.0"},
	"github.com/google/uuid":                  {"Składnik bazy danych", "BSD-3-Clause"},
	"github.com/mattn/go-isatty":              {"Składnik bazy danych", "MIT"},
	"github.com/ncruces/go-strftime":          {"Składnik bazy danych", "MIT"},
	"github.com/netsampler/goflow2/v2":        {"Odczyt NetFlow i IPFIX", "BSD-3-Clause"},
	"github.com/oschwald/maxminddb-golang/v2": {"Odczyt baz geolokalizacji", "ISC"},
	"github.com/pquerna/otp":                  {"Kody weryfikacji dwuetapowej", "Apache-2.0"},
	"github.com/remyoudompheng/bigfft":        {"Składnik bazy danych", "BSD-3-Clause"},
	"golang.org/x/crypto":                     {"Szyfrowanie i skróty haseł", "BSD-3-Clause"},
	"golang.org/x/net":                        {"Odczyt i zapytania DNS", "BSD-3-Clause"},
	"golang.org/x/oauth2":                     {"Logowanie przez Keycloak", "BSD-3-Clause"},
	"golang.org/x/sync":                       {"Praca równoległa", "BSD-3-Clause"},
	"golang.org/x/sys":                        {"Dostęp do systemu operacyjnego", "BSD-3-Clause"},
	"golang.org/x/text":                       {"Nazwy krajów i języki", "BSD-3-Clause"},
	"gopkg.in/yaml.v3":                        {"Książka adresowa w pliku", "MIT, Apache-2.0"},
	"modernc.org/libc":                        {"Składnik bazy danych", "BSD-3-Clause, MIT"},
	"modernc.org/mathutil":                    {"Składnik bazy danych", "BSD-3-Clause"},
	"modernc.org/memory":                      {"Składnik bazy danych", "BSD-3-Clause"},
	"modernc.org/sqlite":                      {"Baza danych SQLite", "BSD-3-Clause, SQLite: domena publiczna"},
}

func libList() map[string][]lib {
	l := []lib{{"Go", "Język i biblioteka standardowa", strings.TrimPrefix(runtime.Version(), "go"), "BSD-3-Clause", "https://go.dev"}}
	if b, ok := debug.ReadBuildInfo(); ok {
		for _, d := range b.Deps {
			i := libInfo[d.Path]
			if i[1] == "" {
				i = [2]string{"Biblioteka", "zobacz pełną listę"}
			}
			v, _, _ := strings.Cut(strings.TrimPrefix(d.Version, "v"), "-")
			l = append(l, lib{d.Path, i[0], v, i[1], "https://pkg.go.dev/" + d.Path + "@" + d.Version})
		}
	}
	sort.SliceStable(l[1:], func(a, b int) bool { return l[a+1].Name < l[b+1].Name })
	return map[string][]lib{"code": l, "data": {
		{"DB-IP Lite", "Położenie adresów (miasto i kraj)", "", "CC BY 4.0", "https://db-ip.com"},
		{"ip-location-db", "Operatorzy sieci (dane RouteViews i DB-IP)", "", "CC BY 4.0 i warunki RouteViews", "https://github.com/sapics/ip-location-db"},
		{"Natural Earth", "Mapa świata", "", "domena publiczna", "https://www.naturalearthdata.com"},
		{"Archivo", "Krój pisma", "", "OFL 1.1", "https://github.com/Omnibus-Type/Archivo"},
		{"oui-data", "Producenci urządzeń według rejestru IEEE", "", "BSD-2-Clause", "https://github.com/silverwind/oui-data"},
		{"IPsum", "Lista zagrożeń", "", "Unlicense", "https://github.com/stamparm/ipsum"},
		{"Spamhaus DROP", "Lista zagrożeń", "", "warunki Spamhaus", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/"},
		{"Tor", "Lista wyjść sieci Tor", "", "warunki projektu Tor", "https://check.torproject.org/api/bulk"},
	}}
}
