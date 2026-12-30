package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"portier/internal/proto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

/* ---------- Sonarr, Radarr, Prowlarr i pokrewne ---------- */

// Logowania są tylko w plikach. Zwykłych wpisów z nich nie wysyłamy.
var (
	reArr     = regexp.MustCompile(`(?i)(sonarr|radarr|prowlarr|lidarr|readarr|whisparr)`)
	reArrFile = regexp.MustCompile(`(?i)^(?:sonarr|radarr|prowlarr|lidarr|readarr|whisparr)\.txt$`)
	reArrLine = regexp.MustCompile(`\|Auth\|Auth-(?:Success|Failure|Logout) `)
)

func (a *Agent) arr(box, image, dir string) {
	if !reArr.MatchString(box + " " + image) {
		return
	}
	for _, sub := range []string{"/logs/*.txt", "/config/logs/*.txt"} {
		l, _ := filepath.Glob(dir + sub)
		for _, p := range l {
			if reArrFile.MatchString(filepath.Base(p)) {
				a.add(source{kind: "file", name: "Logowania " + box, path: p, want: reArrLine})
			}
		}
	}
}

/* ---------- Nexterm ---------- */

// Nexterm łączy się z serwerami w imieniu ludzi, więc serwery widzą tylko jego
// adres. Kto i skąd otworzył sesję, wie wyłącznie jego baza. Leżą w niej też
// hasła do serwerów, dlatego czytamy ją dopiero po zgodzie w panelu, tylko do
// odczytu i tylko tabelę audit_logs.

const (
	nextermEvery = 30 * time.Second
	nextermMost  = 500
	nextermFirst = 200 // tyle ostatnich wpisów przy pierwszym czytaniu
)

type nextermDB struct{ name, path string }

func (a *Agent) findNexterm(box, image, dir string) {
	if !strings.Contains(strings.ToLower(box+" "+image), "nexterm") {
		return
	}
	for _, sub := range []string{"/nexterm.db", "/data/nexterm.db"} {
		p := dir + sub
		// dowiązanie mogłoby prowadzić do cudzej bazy
		if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() {
			continue
		}
		x := nextermDB{"Sesje " + box, p}
		if !slices.Contains(a.nexterm, x) {
			a.nexterm = append(a.nexterm, x)
		}
	}
}

var reNextermAct = regexp.MustCompile(`(?i)connect|login|logout|session|auth`)

type nextermRow struct {
	Account  string `json:"account"`
	Action   string `json:"action"`
	Resource string `json:"resource,omitempty"`
	RID      string `json:"rid,omitempty"`
	IP       string `json:"ip"`
	UA       string `json:"ua,omitempty"`
}

func parseDBTime(s string) int64 {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n < 1e11 {
			n *= 1000
		}
		return n
	}
	for _, f := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999 -07:00", "2006-01-02 15:04:05.999999999 -0700 MST", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(f, s); err == nil {
			return t.UnixMilli()
		}
	}
	return 0
}

// dbURI: na Windows ścieżka zaczyna się od litery dysku, a adres musi od ukośnika.
func dbURI(path string) string {
	path = strings.ReplaceAll(path, `\`, "/")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return (&url.URL{Scheme: "file", Path: path}).String()
}

// readNexterm zwraca wpisy nowsze niż after i numer ostatniego przejrzanego.
func readNexterm(path string, after int64, first bool) (lines []proto.Line, last int64, err error) {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	db, err := sql.Open("sqlite", dbURI(path)+"?mode=ro&_pragma=query_only(1)&_pragma=trusted_schema(0)&_pragma=busy_timeout(300)")
	if err != nil {
		return nil, after, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	cols := map[string]bool{}
	rows, err := db.QueryContext(ctx, `SELECT name FROM pragma_table_info('audit_logs')`)
	if err != nil {
		return nil, after, err
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, after, err
		}
		cols[n] = true
	}
	if err := rows.Close(); err != nil {
		return nil, after, err
	}
	if !cols["id"] || !cols["action"] || !cols["ipAddress"] || !cols["timestamp"] {
		return nil, after, errors.New("ta wersja Nexterm ma inny układ dziennika")
	}
	col := func(n string) string {
		if cols[n] {
			return `CAST(COALESCE("` + n + `",'') AS TEXT)`
		}
		return `''`
	}
	var top int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id),0) FROM audit_logs`).Scan(&top); err != nil {
		return nil, after, err
	}
	if first {
		after = max(0, top-nextermFirst)
	} else if top < after { // baza założona od nowa
		after = 0
	}
	last = after
	rows, err = db.QueryContext(ctx, fmt.Sprintf(`SELECT id,%s,%s,%s,%s,%s,%s,%s FROM audit_logs WHERE id>? ORDER BY id LIMIT %d`,
		col("accountId"), col("action"), col("resource"), col("resourceId"), col("ipAddress"), col("userAgent"), col("timestamp"), nextermMost), after)
	if err != nil {
		return nil, after, err
	}
	defer rows.Close()
	for rows.Next() {
		var r nextermRow
		var at string
		if err := rows.Scan(&last, &r.Account, &r.Action, &r.Resource, &r.RID, &r.IP, &r.UA, &at); err != nil {
			return nil, after, err
		}
		if !reNextermAct.MatchString(r.Action) {
			continue
		}
		b, err := json.Marshal(r)
		if err != nil {
			return nil, after, err
		}
		lines = append(lines, proto.Line{T: parseDBTime(at), S: string(b)})
	}
	return lines, last, rows.Err()
}

// sessions dokłada do paczki nowe wpisy z włączonych baz. Zwrócona funkcja
// przesuwa pozycję, gdy serwer potwierdzi odbiór.
func (a *Agent) sessions(p *proto.Payload, now time.Time) func() {
	if now.Sub(a.nextermAt) < nextermEvery {
		return func() {}
	}
	a.nextermAt = now
	done := map[string]string{}
	for _, x := range a.nexterm {
		if !a.read[x.name] || a.off[x.name] {
			continue
		}
		k := "nexterm|" + x.path
		at, known := a.cursors[k]
		after, _ := strconv.ParseInt(at, 10, 64)
		l, last, err := readNexterm(x.path, after, !known)
		if err != nil {
			if msg := err.Error(); a.nextermErr != msg {
				a.nextermErr = msg
				log.Printf("%s: %v", x.name, err)
			}
			continue
		}
		done[k] = strconv.FormatInt(last, 10)
		if len(l) > 0 {
			p.Batches = append(p.Batches, proto.Batch{Source: "nexterm", Name: x.name, Lines: l})
		} else {
			a.cursors[k] = done[k]
			delete(done, k)
		}
	}
	return func() {
		for k, v := range done {
			a.cursors[k] = v
		}
	}
}
