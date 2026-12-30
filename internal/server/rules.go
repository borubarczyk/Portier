package server

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strings"
)

type rule struct {
	tag    string
	re     *regexp.Regexp
	weight float64
	what   string // „Szukał …”
	any    bool   // licz także, gdy serwer odpowiedział powodzeniem
	leak   bool   // odpowiedź 200 może oznaczać wyciek
}

var rules = []rule{
	{"rce", regexp.MustCompile(`(?i)(?:;|\||\$\(|&&|` + "`" + `)\s*(?:wget|curl|cat|id|sh|bash|nc)\b|/bin/(?:ba)?sh|eval-stdin|\$\{jndi:|allow_url_include|cmd\.exe`), 55, "próba uruchomienia poleceń na serwerze", true, false},
	{"traversal", regexp.MustCompile(`(?i)(?:\.\./){2,}|\.\.\\|/etc/passwd|win\.ini`), 45, "próba odczytania plików systemowych", true, false},
	{"sqli", regexp.MustCompile(`(?i)union[\s+/*]+(?:all[\s+/*]+)?select|'\s*or\s*'?1'?\s*=|sleep\(\d+\)|information_schema`), 45, "próba ataku na bazę danych", true, false},
	{"secrets", regexp.MustCompile(`(?i)/\.env|/\.aws/|/\.ssh/|id_rsa|credentials\.json|/\.docker/config|/wp-config\.php(?:\.|~|$)|secrets?\.ya?ml`), 30, "szukanie pliku z hasłami", false, true},
	{"git", regexp.MustCompile(`(?i)/\.(?:git|svn|hg)/`), 22, "szukanie kodu źródłowego", false, true},
	{"backup", regexp.MustCompile(`(?i)/(?:backup|dump|db|database|site|www)[\w.-]*\.(?:sql|zip|tar|gz|bak|rar|7z)(?:$|\?)`), 22, "szukanie kopii zapasowej", false, true},
	{"device", regexp.MustCompile(`(?i)/boaform|/GponForm|/HNAP1|/cgi-bin/|/goform|/setup\.cgi|/manager/html|/actuator|/_ignition|/solr/|/owa/|/autodiscover|/ecp/|/remote/login|/dana-na/`), 24, "szukanie znanej luki w urządzeniu lub aplikacji", false, false},
	{"admin", regexp.MustCompile(`(?i)/(?:phpmyadmin|pma|myadmin|adminer|mysql)(?:/|\.php|$)`), 18, "szukanie panelu bazy danych", false, false},
	{"wordpress", regexp.MustCompile(`(?i)/wp-(?:login|admin|content|includes|json)|/xmlrpc\.php|wlwmanifest\.xml`), 14, "szukanie WordPressa", false, false},
}

var (
	reScannerUA = regexp.MustCompile(`(?i)nikto|sqlmap|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|wpscan|censys|expanse|l9explore|shodan|internetmeasurement`)
	reBotUA     = regexp.MustCompile(`(?i)(googlebot|bingbot|yandexbot|duckduckbot|applebot|facebookexternalhit|gptbot|claudebot|ahrefsbot|semrushbot|uptime-kuma|[\w-]*(?:bot|crawler|spider)\b)`)
)

var ruleBy = func() map[string]*rule {
	m := map[string]*rule{}
	for i := range rules {
		m[rules[i].tag] = &rules[i]
	}
	return m
}()

var tagNames = map[string]string{
	"scanner": "narzędzie do skanowania", "no_user": "zgadywanie nazw kont", "threat": "zagrożenie wykryte przez UniFi", "crowdsec": "blokada CrowdSec",
	"fw_block": "zablokowane przez zaporę", "bot": "robot",
}

func tagName(t string) string {
	if r := ruleBy[t]; r != nil {
		return r.what
	}
	return tagNames[t]
}

var dockerNet = netip.MustParsePrefix("172.16.0.0/12")

func isDockerIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && dockerNet.Contains(a)
}

func titleCase(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	return strings.ToUpper(string(r[0])) + string(r[1:])
}

// siteName: "immich.example.com" → "Immich"
func siteName(host string) string {
	host, _, _ = strings.Cut(host, ":")
	if host == "" {
		return "stronę"
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	p := strings.Split(strings.TrimPrefix(host, "www."), ".")
	if len(p) >= 3 {
		return titleCase(p[0])
	}
	return host
}

func serviceLabel(s string) string {
	switch s {
	case "ssh":
		return "SSH"
	case "www":
		return "Strony WWW"
	case "rdp":
		return "RDP"
	case "docker":
		return "Sterowanie Dockerem"
	case "windows-local":
		return "Windows (na samej maszynie)"
	case "windows":
		return "Windows (RDP lub udziały)"
	case "unifi":
		return "UniFi"
	case "vpn":
		return "VPN"
	case "vnc":
		return "VNC"
	case "qbittorrent":
		return "qBittorrent"
	}
	return titleCase(s)
}

// enrich nadaje zdarzeniu znaczenie: co to było, po co i jak bardzo jest ważne.
func enrich(e *Event) {
	switch e.Kind {
	case "web":
		enrichWeb(e)
	case "login":
		if e.Service == "nexterm" {
			e.Sev, e.Text = 1, nextermText(e)
			return
		}
		if e.Service == "windows-local" {
			e.Sev, e.Text = 1, "Nieudane logowanie na samej maszynie"
			if e.User != "" {
				e.Text += " na konto " + e.User
			}
			e.Text += ", rodzaj: " + e.Method
			if e.UA != "" {
				e.Text += ", program " + e.UA
			}
			if e.Target != "" {
				e.Text += ", komputer " + e.Target
			}
			return
		}
		svc := serviceLabel(e.Service)
		who := ""
		if e.User != "" {
			who = " na konto " + e.User
		}
		if e.Outcome == "ok" {
			e.Text, e.Sev = "Zalogowanie przez "+svc+who, 1
			if e.Method == "reconnect" {
				e.Text = "Powrót do sesji " + svc + who
			}
			if e.Method == "publickey" {
				e.Text += " kluczem"
			} else if e.Method == "password" {
				e.Text += " hasłem"
			}
		} else {
			e.Text, e.Sev = "Nieudane logowanie przez "+svc+who, 1
			switch e.Tag {
			case "no_user":
				e.Text += " (takiego konta nie ma)"
			case "locked":
				e.Text += " (konto zablokowane)"
			case "disabled":
				e.Text += " (konto wyłączone)"
			}
		}
	case "logout":
		e.Text = "Rozłączenie " + serviceLabel(e.Service)
		if e.User != "" {
			e.Text += ", konto " + e.User
		}
	case "sudo":
		e.Text = e.User + " uruchamia jako " + e.Target + ": " + clip(e.Path, 120)
		if e.Outcome == "fail" {
			e.Text, e.Sev = "Odmowa sudo dla konta "+e.User+": "+clip(e.Path, 120), 2
		}
	case "net":
		if e.Tag == "crowdsec" {
			e.Sev = 1
		} else if e.Tag == "threat" {
			e.Sev = 2
			if e.Outcome == "fail" {
				e.Sev, e.Text = 1, "Zapora zatrzymała zagrożenie: "+orHost(e.UA, e.Text)
				if e.Status > 0 {
					e.Text += ", próba dojścia do " + portName(e.Status)
				}
			} else {
				e.Text = "Zagrożenie: " + e.Text
			}
		} else if e.Service == "zapora" {
			e.Text = "Ruch przez zaporę"
			if e.Tag == "fw_block" {
				e.Text = "Zapora zatrzymała połączenie"
			}
			if e.Status > 0 {
				e.Text += " do " + portName(e.Status)
			}
			if e.UA != "" {
				e.Text += ", reguła " + e.UA
			}
		}
	}
}

func enrichWeb(e *Event) {
	if e.Target == dockerAPI {
		e.Service, e.Text = "docker", "Odczyt z Dockera"
		if e.Method != "GET" && e.Method != "HEAD" {
			e.Sev, e.Text = 1, "Polecenie dla Dockera"
		}
		if e.Status >= 400 {
			e.Text += ", odrzucone"
		}
		return
	}
	site := siteName(e.Target)
	e.Service = "www"
	raw, query, _ := strings.Cut(e.Path, "?")
	full := unescapePath(e.Path)
	for i := range rules {
		r := &rules[i]
		if !r.re.MatchString(full) || (!r.any && e.Status < 400 && !r.leak) {
			continue
		}
		e.Tag, e.Sev = r.tag, 1
		if r.weight >= 40 {
			e.Sev = 2
		}
		e.Text = titleCase(r.what) + " na " + orHost(e.Target, "stronie")
		return
	}
	switch {
	case reScannerUA.MatchString(e.UA):
		e.Tag, e.Sev, e.Text = "scanner", 1, "Skaner internetu sprawdza "+orHost(e.Target, "stronę")
	case strings.HasPrefix(raw, "/.well-known/acme-challenge"):
		e.Text = "Odnowienie certyfikatu dla " + orHost(e.Target, "strony")
	case e.Method == "POST" && reLoginPath.MatchString(raw):
		e.Kind, e.Service = "login", site
		e.Sev = 1
		if e.Status == 401 || e.Status == 403 || e.Status == 429 {
			e.Outcome, e.Text = "fail", "Nieudane logowanie do "+site
		} else {
			e.Text = "Wysłany formularz logowania do " + site + " (wynik zna tylko aplikacja)"
		}
	case e.Status == 401 || e.Status == 403:
		e.Text = "Brak dostępu do " + site
	case reBotUA.MatchString(e.UA):
		e.Tag = "bot"
		e.Text = "Robot (przedstawia się jako " + clip(reBotUA.FindString(e.UA), 40) + ") czyta " + orHost(e.Target, "stronę")
	case e.Status == 404:
		e.Text = "Szukanie nieistniejącej strony na " + orHost(e.Target, "serwerze")
	case e.Status >= 500:
		e.Text, e.Sev = "Błąd serwera "+site, 1
	case e.User != "":
		e.Text = e.User + " korzysta z " + site
	default:
		e.Text = "Korzysta z " + site
		if e.Target == "" {
			e.Text = "Odwiedza stronę"
		}
	}
	_ = query
}

func portName(p int) string {
	names := map[int]string{20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnetu", 25: "poczty", 53: "DNS", 80: "WWW", 110: "poczty", 123: "czasu (NTP)", 143: "poczty", 443: "WWW", 445: "udziałów Windows", 465: "poczty", 587: "poczty", 853: "DNS", 993: "poczty", 1194: "OpenVPN", 1433: "bazy MSSQL", 3306: "bazy MySQL", 3389: "RDP", 5060: "telefonii VoIP", 5432: "bazy PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "WWW", 8123: "Home Assistant", 8443: "WWW", 27017: "MongoDB", 32400: "Plex", 51820: "WireGuard"}
	if n, ok := names[p]; ok {
		return fmt.Sprintf("%s (%d)", n, p)
	}
	return fmt.Sprintf("portu %d", p)
}

// fade: jaka część wagi zostaje po czasie ms. Połowa znika co cfg().Fade dni.
func fade(ms int64) float64 {
	if ms <= 0 {
		return 1
	}
	return math.Exp2(-float64(ms) / (cfg().Fade * 24 * 3600 * 1000))
}

// weigh dolicza zdarzenie do wag, które z czasem słabną.
func (i *IPInfo) weigh(what string, ts int64) {
	if i.W == nil {
		i.W = map[string]float64{}
	}
	if ts > i.WAt {
		f := fade(ts - i.WAt)
		for k := range i.W {
			i.W[k] *= f
		}
		i.WAt = ts
	}
	i.W[what] += fade(i.WAt - ts)
}

// tagPoints: ile punktów daje n (już osłabionych) wystąpień danego powodu.
func tagPoints(t string, n float64) float64 {
	w := 0.0
	switch t {
	case wFail:
		switch {
		case n >= 100:
			return 80
		case n >= 20:
			return 62
		case n >= 5:
			return 28
		}
		return n * 3
	case wWeb, wWebErr:
		return 0
	case "scanner":
		w = 22
	case "threat":
		w = 45
	case "crowdsec":
		w = 40
	case "no_user":
		w = 6
	case "fw_block":
		w = 4
	default:
		if r := ruleBy[t]; r != nil {
			w = r.weight
		}
	}
	if n >= 1 {
		n = math.Min(2, 1+0.25*math.Log2(n))
	}
	return w * n
}

func manyErrors(i *IPInfo, f float64) bool {
	e := i.W[wWebErr] * f
	return e >= 30 && e > i.W[wWeb]*f*0.6
}

// score: 0–100, jak bardzo adres zachowuje się jak napastnik w danej chwili.
func score(i *IPInfo, at int64) int {
	s, f := 0.0, fade(at-i.WAt)
	for t, raw := range i.W {
		s += tagPoints(t, raw*f)
	}
	if manyErrors(i, f) {
		s += 20
	}
	s += threatPoints(i.Lists)
	return int(math.Min(100, s))
}

const (
	wFail   = "login_fail"
	wWeb    = "web"
	wWebErr = "web_err"
)

// verdict: ocena ręczna wygrywa z wyliczoną.
func verdict(i *IPInfo, manual string, at int64) string {
	if manual != "" {
		return manual
	}
	switch s := score(i, at); {
	case s >= 60:
		return "attack"
	case s >= 20:
		return "watch"
	}
	return "normal"
}

// plural wybiera polską formę: 1 próba, 2 próby, 5 prób.
func plural(n int, one, few, many string) string {
	f := many
	if n == 1 {
		f = one
	} else if n%10 >= 2 && n%10 <= 4 && (n%100 < 12 || n%100 > 14) {
		f = few
	}
	return fmt.Sprintf("%d %s", n, f)
}
