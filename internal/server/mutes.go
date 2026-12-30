package server

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"
)

// Wyciszenia: „nie alarmuj o tym więcej”. Wyciszony alarm nadal zapisuje się w
// historii, ale nie dzwoni i nie czeka na sprawdzenie.

const (
	muteSchema = `CREATE TABLE IF NOT EXISTS mutes(scope TEXT PRIMARY KEY, kind TEXT, place TEXT, until INTEGER, who TEXT, ts INTEGER);`
	muteBy     = "wyciszenie"
	muteShort  = 7 // dni; dłużej nie wyciszamy oznak włamania
)

type mute struct {
	Scope string `json:"scope"`
	Kind  string `json:"kind"`
	Place string `json:"where"`
	Until int64  `json:"until"` // 0 = na stałe
	Who   string `json:"who"`
	Ts    int64  `json:"ts"`
}

// ile początkowych części klucza określa sprawę; reszta to data albo szczegół
var muteParts = map[string]int{
	"guess": 3, "marked": 3, "newlogin": 3, "hour": 3, "leak": 3, "outbad": 3, "threat": 2, "inside": 2, "outflow": 2,
	"exposed": 4, "port": 4, "ports": 2, "agentupd": 2, "silent": 2, "upload": 2, "device": 2, "devices": 1, "cert": 2, "backup": 1, "weekly": 1, "scan": 3, "dockerctl": 3, "link": 1, "linkok": 1, "gone": 2, "newcc": 3,
}

var muteCritical = map[string]bool{"guess": true, "marked": true, "inside": true}

// muteScope zwraca początek klucza wspólny dla kolejnych alarmów o tej samej sprawie.
func muteScope(key string) (scope string, critical bool) {
	rest, own := strings.CutPrefix(key, ownAlert)
	p := strings.Split(rest, "|")
	n := muteParts[p[0]]
	if n == 0 || len(p) < n {
		return "", false
	}
	scope = strings.Join(p[:n], "|") + "|"
	if own {
		scope = ownAlert + scope
	}
	return scope, muteCritical[p[0]]
}

func (s *Store) loadMutes() error {
	l, err := s.Mutes()
	if err != nil {
		return err
	}
	m := map[string]int64{}
	for _, x := range l {
		m[x.Scope] = x.Until
	}
	s.muteMu.Lock()
	s.mutes = m
	s.muteMu.Unlock()
	return nil
}

func (s *Store) muted(key string, now int64) bool {
	scope, _ := muteScope(key)
	if scope == "" {
		return false
	}
	s.muteMu.RLock()
	defer s.muteMu.RUnlock()
	until, ok := s.mutes[scope]
	return ok && (until == 0 || until > now)
}

func (s *Store) Mutes() ([]mute, error) {
	rows, err := s.db.Query(`SELECT scope,kind,place,until,who,ts FROM mutes WHERE until=0 OR until>? ORDER BY ts DESC`, time.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []mute{}
	for rows.Next() {
		var m mute
		if err := rows.Scan(&m.Scope, &m.Kind, &m.Place, &m.Until, &m.Who, &m.Ts); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Mute wycisza sprawę, której dotyczy alarm id, na days dni (0 = na stałe).
func (s *Store) Mute(id int64, days int, who string) error {
	l, err := s.alertRows("id=?", id)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		return errors.New("tego alarmu nie ma już w historii")
	}
	a := l[0]
	scope, critical := muteScope(a.Key)
	switch {
	case scope == "":
		return errors.New("tego rodzaju alarmu nie da się wyciszyć")
	case days < 0 || days > 365:
		return errors.New("wyciszenie: od 1 do 365 dni albo na stałe")
	case critical && (days == 0 || days > muteShort):
		return errors.New("oznak włamania nie wyciszamy na dłużej niż 7 dni")
	}
	now := time.Now()
	until := int64(0)
	if days > 0 {
		until = now.AddDate(0, 0, days).UnixMilli()
	}
	place := a.Where
	if place == "" {
		place = a.IP
	}
	if _, err := s.db.Exec(`INSERT INTO mutes VALUES(?,?,?,?,?,?) ON CONFLICT(scope) DO UPDATE SET until=excluded.until,who=excluded.who,ts=excluded.ts`, scope, a.Kind, place, until, who, now.UnixMilli()); err != nil {
		return err
	}
	if err := s.loadMutes(); err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE alerts SET ack=1,ack_by=?,ack_ts=? WHERE ack=0 AND key||'|' LIKE ? ESCAPE '\'`, muteBy, now.UnixMilli(), likePrefix(scope))
	return err
}

func (s *Store) Unmute(scope string) error {
	if _, err := s.db.Exec(`DELETE FROM mutes WHERE scope=?`, scope); err != nil {
		return err
	}
	return s.loadMutes()
}

func (s *Store) loadMutesOrLog() {
	if err := s.loadMutes(); err != nil {
		log.Println("wyciszenia:", err)
	}
}

func (s *Server) muteRoutes(admin func(string, func(*http.Request, *Session) (any, error))) {
	admin("GET /api/mutes", func(*http.Request, *Session) (any, error) { return s.st.Mutes() })
	admin("POST /api/mutes", func(r *http.Request, x *Session) (any, error) {
		var in struct {
			ID   int64 `json:"id"`
			Days int   `json:"days"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return "ok", s.st.Mute(in.ID, in.Days, x.Name)
	})
	admin("DELETE /api/mutes", func(r *http.Request, _ *Session) (any, error) {
		return "ok", s.st.Unmute(r.URL.Query().Get("scope"))
	})
}
