package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Dziennik działań w samym Portierze: kto wszedł, kogo odrzucono i co zmieniono.
const auditSchema = `CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER, who TEXT, ip TEXT, kind TEXT, text TEXT);`

const (
	auditIn     = "wejscie"
	auditRefuse = "odmowa"
	auditChange = "zmiana"
)

func (a *Auth) audit(who, ip, kind, text string) {
	if _, err := a.db.Exec(`INSERT INTO audit(ts,who,ip,kind,text) VALUES(?,?,?,?,?)`, time.Now().UnixMilli(), clip(who, 64), ip, kind, clip(text, 400)); err != nil {
		log.Println("dziennik:", err)
	}
}

// Odmowy mają osobny limit, żeby zgadywaniem haseł nie dało się wypchnąć
// z dziennika śladów po prawdziwych zmianach.
const auditTrim = `DELETE FROM audit WHERE (kind='odmowa' AND id<=(SELECT id FROM audit WHERE kind='odmowa' ORDER BY id DESC LIMIT 1 OFFSET 500))
 OR (kind!='odmowa' AND id<=(SELECT id FROM audit WHERE kind!='odmowa' ORDER BY id DESC LIMIT 1 OFFSET 3000))`

type auditRow struct {
	ID   int64  `json:"id"`
	Ts   int64  `json:"ts"`
	Who  string `json:"who"`
	IP   string `json:"ip"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// wpisy sprzed poprawki miały czas w zapisie programistycznym, np. 12h0m0s
var reOldIdle = regexp.MustCompile(`(?:(\d+)h)?(\d+)m0s`)

func newIdle(t string) string {
	return reOldIdle.ReplaceAllStringFunc(t, func(x string) string {
		d, err := time.ParseDuration(x)
		if err != nil {
			return x
		}
		return idleText(int(d.Minutes()))
	})
}

func (s *Server) auditList() ([]auditRow, error) {
	rows, err := s.st.db.Query(`SELECT id,ts,who,ip,kind,text FROM audit ORDER BY id DESC LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []auditRow{}
	for rows.Next() {
		var x auditRow
		if err := rows.Scan(&x.ID, &x.Ts, &x.Who, &x.IP, &x.Kind, &x.Text); err != nil {
			return nil, err
		}
		if x.IP != "" {
			x.Name, _, _ = s.book.Find(x.IP)
		}
		x.Text = newIdle(x.Text)
		out = append(out, x)
	}
	return out, rows.Err()
}

// Opis każdej zmiany. g daje pole z adresu albo treści żądania; bierzemy tylko
// nazwy, nigdy haseł ani kluczy. Zmiana, której tu nie ma, też trafi do dziennika.
var audited = map[string]func(g func(string) string) string{
	"POST /api/general":       say("Zmieniono ustawienia ogólne"),
	"POST /api/system/vacuum": say("Uporządkowano bazę"),
	"POST /api/update/check":  nil,
	"POST /api/update/agents": say("Wznowiono aktualizację agentów"),
	"POST /api/update/start":  say("Zlecono aktualizację Portiera"),
	"POST /api/source": func(g func(string) string) string {
		if w := g("read"); w != "" {
			if w == "true" {
				return "Włączono czytanie źródła " + g("name") + " na maszynie " + g("agent")
			}
			return "Wyłączono czytanie źródła " + g("name") + " na maszynie " + g("agent")
		}
		if w := g("web"); w != "" {
			if w == "true" {
				return "Włączono czytanie żądań WWW ze źródła " + g("name") + " na maszynie " + g("agent")
			}
			return "Wyłączono czytanie żądań WWW ze źródła " + g("name") + " na maszynie " + g("agent")
		}
		return map[bool]string{true: "Pominięto", false: "Przywrócono"}[g("skip") == "true"] + " źródło " + g("name") + " na maszynie " + g("agent")
	},
	"PUT /api/addresses":    func(g func(string) string) string { return "Opisano adres " + g("ip") + " (" + g("name") + ")" },
	"DELETE /api/addresses": func(g func(string) string) string { return "Usunięto opis adresu " + g("ip") },
	"POST /api/ack": func(g func(string) string) string {
		if g("id") == "all" {
			return "Oznaczono wszystkie alarmy jako sprawdzone"
		}
		return "" // kto sprawdził pojedynczy alarm, widać przy alarmie
	},
	"POST /api/logout":     nil, // zapisuje samo wylogowanie
	"POST /api/mfa/start":  nil,
	"POST /api/mfa/enable": say("Włączono MFA"),
	"POST /api/password":   say("Zmieniono własne hasło"),
	"POST /api/mutes":      say("Wyciszono alarm"),
	"DELETE /api/mutes":    say("Cofnięto wyciszenie alarmu"),
	"PUT /api/devices": func(g func(string) string) string {
		switch g("watch") {
		case "true":
			return "Włączono pilnowanie urządzenia " + g("mac")
		case "false":
			return "Wyłączono pilnowanie urządzenia " + g("mac")
		}
		return "Nazwano urządzenie " + g("mac") + " (" + g("name") + ")"
	},
	"DELETE /api/devices":      func(g func(string) string) string { return "Zapomniano urządzenie " + g("mac") },
	"POST /api/config/unifi":   func(g func(string) string) string { return "Podłączono UniFi " + noSecrets(g("url")) },
	"DELETE /api/config/unifi": say("Odłączono UniFi"),
	"PUT /api/channels":        say("Zapisano kanał powiadomień"), // adresy webhooków są tajne
	"POST /api/channels":       say("Wysłano próbne powiadomienie"),
	"DELETE /api/channels":     say("Usunięto kanał powiadomień"),
	"POST /api/config/ntfy":    say("Zapisano powiadomienia ntfy"), // temat ntfy bywa tajny
	"DELETE /api/config/ntfy":  say("Odłączono ntfy"),
	"POST /api/adguard":        func(g func(string) string) string { return "Podłączono serwer DNS " + noSecrets(g("url")) },
	"DELETE /api/adguard":      func(g func(string) string) string { return "Odłączono serwer DNS " + noSecrets(g("url")) },
	"POST /api/resolvers":      func(g func(string) string) string { return "Zmieniono serwery nazw: " + g("addr") },
	"DELETE /api/resolvers":    func(g func(string) string) string { return "Usunięto serwer nazw " + g("addr") },
	"POST /api/resolvers/ask":  nil,
	"POST /api/tokens":         func(g func(string) string) string { return "Nowy token maszyny " + g("name") },
	"DELETE /api/tokens":       func(g func(string) string) string { return "Odebrano token maszynie " + g("name") },
	"POST /api/tile":           say("Zmieniono klucz kafelka"),
	"DELETE /api/agents":       func(g func(string) string) string { return "Usunięto z listy maszynę " + g("name") },
	"POST /api/report":         nil,
	"POST /api/start":          nil,
	"POST /api/security":       nil, // zapisuje saveSecurity, razem z wynikiem
	"DELETE /api/sessions":     nil,
	"POST /api/users":          func(g func(string) string) string { return "Dodano konto " + g("name") + " (" + g("role") + ")" },
	"PATCH /api/users": func(g func(string) string) string {
		switch g("action") {
		case "role":
			return "Konto " + g("name") + " ma teraz rolę " + g("value")
		case "mfa":
			return "Wyzerowano MFA konta " + g("name")
		}
		return "Usunięto konto " + g("name")
	},
	"POST /api/block":             func(g func(string) string) string { return "Zablokowano adres " + g("ip") + " w CrowdSec" },
	"DELETE /api/block":           func(g func(string) string) string { return "Odblokowano adres " + g("target") + " w CrowdSec" },
	"POST /api/config/crowdsec":   func(g func(string) string) string { return "Podłączono CrowdSec " + noSecrets(g("url")) },
	"DELETE /api/config/crowdsec": say("Odłączono CrowdSec"),
	"POST /api/certs":             func(g func(string) string) string { return "Dodano certyfikat do sprawdzania: " + g("addr") },
	"PATCH /api/certs":            func(g func(string) string) string { return "Zmieniono sprawdzanie certyfikatu " + g("addr") },
	"DELETE /api/certs":           func(g func(string) string) string { return "Usunięto certyfikat ze sprawdzania: " + g("addr") },
	"POST /api/certs/check":       nil,
	"POST /api/config/reports":    say("Zmieniono ustawienia raportów"),
	"POST /api/reports":           nil,
	"POST /api/lists":             say("Zmieniono listy zagrożeń"),
	"POST /api/lists/refresh":     nil,
	"POST /api/port": func(g func(string) string) string {
		if g("expected") == "true" {
			return "Oznaczono „tak ma być”: port " + g("port") + " na maszynie " + g("agent")
		}
		return "Cofnięto „tak ma być”: port " + g("port") + " na maszynie " + g("agent")
	},

	"POST /api/shared": func(g func(string) string) string {
		return map[bool]string{true: "Włączono", false: "Wyłączono"}[g("on") == "true"] + " wspólny token agentów"
	},
}

func say(t string) func(func(string) string) string {
	return func(func(string) string) string { return t }
}

// noSecrets: w adresie bywa wpisany login i hasło.
func noSecrets(u string) string {
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok {
		scheme, rest = "", u
	}
	rest = rest[strings.LastIndex(rest, "@")+1:]
	rest, _, _ = strings.Cut(rest, "?")
	if ok {
		return scheme + "://" + rest
	}
	return rest
}

// describe czyta treść żądania, zanim zrobi to właściwa funkcja, i zwraca opis zmiany.
func describe(pat string, r *http.Request) string {
	f, known := audited[pat]
	if known && f == nil {
		return ""
	}
	if !known {
		return "Zmiana ustawień: " + pat
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return f(func(k string) string {
		if v := r.URL.Query().Get(k); v != "" {
			return clip(v, 100)
		}
		for n, v := range m {
			if strings.EqualFold(n, k) {
				switch x := v.(type) {
				case string:
					return clip(strings.TrimSpace(x), 100)
				case float64:
					return strconv.FormatFloat(x, 'f', -1, 64)
				case bool:
					return map[bool]string{true: "true", false: "false"}[x]
				}
			}
		}
		return ""
	})
}

// demoAudit dopisuje zmyślone sesje i wpisy, żeby w trybie demo było co oglądać.
func (a *Auth) demoAudit(now time.Time) {
	run := func(q string, args ...any) {
		if _, err := a.db.Exec(q, args...); err != nil {
			log.Println("demo:", err)
		}
	}
	for _, x := range []struct {
		name, role, ip, ua string
		ago                time.Duration
	}{{"admin", roleAdmin, "203.0.113.10", "Android Chrome", 40 * time.Minute}, {"ania", roleView, "192.168.1.31", "iPhone Safari", 3 * time.Hour}} {
		id, t := sessionKey(randHex(32)), now.Add(-x.ago)
		run(`INSERT INTO sessions VALUES(?,?,?,0,0,?)`, id, x.name, x.role, t.Add(7*24*time.Hour).UnixMilli())
		run(`INSERT INTO session_info VALUES(?,?,?,?,?,1)`, id, t.Add(-time.Hour).UnixMilli(), t.UnixMilli(), x.ip, x.ua)
	}
	for i, x := range [][4]string{{"admin", "192.168.1.20", auditIn, "Logowanie, Firefox, Windows"}, {"admin", "192.168.1.20", auditChange, "Dodano konto ania (podglad)"}, {"admin", "192.168.1.20", auditChange, "Nowy token maszyny serwer-www"},
		{"root", "198.51.100.4", auditRefuse, "Zły login lub hasło"}, {"admin", "198.51.100.4", auditRefuse, "Zły login lub hasło"}, {"ania", "192.168.1.31", auditIn, "Logowanie, Safari, iPhone"}} {
		run(`INSERT INTO audit(ts,who,ip,kind,text) VALUES(?,?,?,?,?)`, now.Add(time.Duration(i-9)*time.Hour).UnixMilli(), x[0], x[1], x[2], x[3])
	}
}
