package server

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// Osobna tabela, a nie nowe kolumny w sessions: starsza wersja Portiera, do
// której wraca aktualizator, nie umiałaby wtedy zapisać sesji.
const sessionSchema = `CREATE TABLE IF NOT EXISTS session_info(id TEXT PRIMARY KEY, created INTEGER, seen INTEGER, ip TEXT, ua TEXT, tls INTEGER);`

// humanHeader dokłada panel, gdy ktoś naprawdę go używa. Odświeżanie w tle
// i strumień zdarzeń go nie mają, więc nie przedłużają sesji.
const humanHeader = "X-Portier-Czlowiek"

type sessionRow struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Role    string `json:"role"`
	SSO     bool   `json:"sso"`
	Setup   bool   `json:"setup"`
	Exp     int64  `json:"exp"`
	Created int64  `json:"created"`
	Seen    int64  `json:"seen"`
	IP      string `json:"ip"`
	Where   string `json:"where"`
	Device  string `json:"device"`
	TLS     bool   `json:"tls"`
	Current bool   `json:"current"`
}

func (s *Server) sessionList(x *Session) ([]sessionRow, error) {
	now := time.Now().UnixMilli()
	rows, err := s.st.db.Query(`SELECT s.id,s.name,s.role,s.sso,s.setup,s.exp,COALESCE(i.created,0),COALESCE(i.seen,0),COALESCE(i.ip,''),COALESCE(i.ua,''),COALESCE(i.tls,0)
 FROM sessions s LEFT JOIN session_info i ON i.id=s.id WHERE s.exp>? ORDER BY i.seen DESC LIMIT 500`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	idle := s.auth.sec.get().Idle
	out := []sessionRow{}
	for rows.Next() {
		var v sessionRow
		var ua string
		if err := rows.Scan(&v.ID, &v.Name, &v.Role, &v.SSO, &v.Setup, &v.Exp, &v.Created, &v.Seen, &v.IP, &ua, &v.TLS); err != nil {
			return nil, err
		}
		if idled(idle, v.Seen, now) {
			continue
		}
		v.Current, v.ID, v.Device = v.ID == x.key, v.ID[:min(16, len(v.ID))], device(ua)
		if v.IP != "" {
			if v.Where, _, _ = s.book.Find(v.IP); v.Where == "" {
				g := s.st.geo.Lookup(v.IP)
				v.Where = strings.Trim(g.City+", "+countryPL(g.CC), ", ")
			}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func idled(idle int, seen, now int64) bool { return idle > 0 && now-seen > int64(idle)*60000 }

// dropSessions kończy jedną sesję albo wszystkie poza bieżącą.
func (s *Server) dropSessions(r *http.Request, x *Session) error {
	id, what := r.URL.Query().Get("id"), "Wylogowano wszystkie inne sesje"
	if id == "inne" {
		if _, err := s.st.db.Exec(`DELETE FROM sessions WHERE id!=?`, x.key); err != nil {
			return err
		}
	} else {
		var name string
		if len(id) != 16 || s.st.db.QueryRow(`DELETE FROM sessions WHERE substr(id,1,16)=? RETURNING name`, id).Scan(&name) != nil {
			return errors.New("tej sesji już nie ma")
		}
		what = "Wylogowano sesję konta " + name
	}
	s.auth.audit(x.Name, s.auth.ip(r), auditChange, what)
	return nil
}

// device skraca opis przeglądarki do „Firefox, Windows”.
func device(ua string) string {
	pick := func(l ...string) string {
		for i := 0; i < len(l); i += 2 {
			if strings.Contains(ua, l[i]) {
				return l[i+1]
			}
		}
		return ""
	}
	b := pick("Edg", "Edge", "OPR/", "Opera", "SamsungBrowser", "Samsung Internet", "Firefox", "Firefox", "FxiOS", "Firefox", "CriOS", "Chrome", "Chrome", "Chrome", "Safari", "Safari")
	o := pick("iPhone", "iPhone", "iPad", "iPad", "Android", "Android", "Windows", "Windows", "Macintosh", "macOS", "CrOS", "ChromeOS", "Linux", "Linux")
	if b+o == "" {
		return "Nieznana przeglądarka"
	}
	return strings.Trim(b+", "+o, ", ")
}
