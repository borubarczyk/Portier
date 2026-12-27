package server

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Każda maszyna może mieć własny token. Wyciek jednego nie zagraża pozostałym:
// odbiera się go w panelu, a wysyłać dane da się nim tylko pod nazwą tej maszyny.
const tokenSchema = `CREATE TABLE IF NOT EXISTS agent_tokens(name TEXT PRIMARY KEY COLLATE NOCASE, hash TEXT UNIQUE, created INTEGER, last INTEGER DEFAULT 0);`

type tokenRow struct {
	Name    string `json:"name"`
	Created int64  `json:"created"`
	Last    int64  `json:"last"`
}

// nazwa trafia do poleceń instalacyjnych, więc tylko bezpieczne znaki
var reMachine = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$`)

func (s *Store) NewToken(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !reMachine.MatchString(name) {
		return "", errors.New("nazwa maszyny: litery bez polskich znaków, cyfry oraz . _ -")
	}
	t := "pt_" + randHex(24)
	_, err := s.db.Exec(`INSERT INTO agent_tokens(name,hash,created) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET hash=excluded.hash,created=excluded.created,last=0`, name, sessionKey(t), time.Now().UnixMilli())
	return t, err
}

func (s *Store) Tokens() ([]tokenRow, error) {
	rows, err := s.db.Query(`SELECT name,created,last FROM agent_tokens ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []tokenRow{}
	for rows.Next() {
		var t tokenRow
		if err := rows.Scan(&t.Name, &t.Created, &t.Last); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// agentAuth rozpoznaje maszynę po tokenie. Dla tokenu własnego zwraca jej nazwę.
func (s *Server) agentAuth(r *http.Request) (name string, ok bool) {
	t := bearer(r)
	if t == "" {
		return "", false
	}
	var last int64
	if s.st.db.QueryRow(`SELECT name,last FROM agent_tokens WHERE hash=?`, sessionKey(t)).Scan(&name, &last) == nil {
		if now := time.Now().UnixMilli(); now-last > 60000 {
			_, _ = s.st.db.Exec(`UPDATE agent_tokens SET last=? WHERE name=?`, now, name)
		}
		return name, true
	}
	return "", s.sharedOn() && same(t, s.token)
}

func (s *Server) sharedOn() bool { return s.st.getKV("shared_off") != "1" }

// reserved: maszyna używa już własnego tokenu, więc wspólny jej nie zastąpi.
func (s *Server) reserved(name string) bool {
	var last int64
	return s.st.db.QueryRow(`SELECT last FROM agent_tokens WHERE name=?`, name).Scan(&last) == nil && last > 0
}
