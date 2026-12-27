package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"portier/internal/proto"
	"strings"
	"sync"
	"time"
)

// Aktualizacje. Portier tylko pyta GitHuba o nową wersję i zostawia prośbę w
// katalogu wspólnym z aktualizatorem. Sam nie ma dostępu do Dockera, a prośba
// nie niesie żadnych danych, więc nie da się nią uruchomić niczego innego.

const repoName = "borubarczyk/Portier"

type release struct {
	Version string   `json:"version"`
	Date    int64    `json:"date"`
	Notes   []string `json:"notes"`
}

type Updates struct {
	mu      sync.Mutex
	base    string
	dir     string
	client  *http.Client
	latest  *release
	newer   bool
	checked time.Time
	tried   time.Time
	err     string
}

func NewUpdates() *Updates {
	return &Updates{base: "https://api.github.com/repos/" + repoName, dir: env("PORTIER_UPDATE_DIR", "/aktualizacja"), client: &http.Client{Timeout: 15 * time.Second}}
}

func (u *Updates) get(ctx context.Context, path string, v any) error {
	rq, err := http.NewRequestWithContext(ctx, "GET", u.base+path, nil)
	if err != nil {
		return err
	}
	rq.Header.Set("Accept", "application/vnd.github+json")
	rq.Header.Set("User-Agent", "portier")
	r, err := u.client.Do(rq)
	if err != nil {
		return errors.New("nie mogę połączyć się z GitHubem")
	}
	defer r.Body.Close()
	switch {
	case r.StatusCode == 403 || r.StatusCode == 429:
		return errors.New("GitHub chwilowo ogranicza liczbę zapytań, spróbuj za godzinę")
	case r.StatusCode != 200:
		return fmt.Errorf("GitHub odpowiedział kodem %d", r.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(v)
}

// find szuka ostatniej wersji, która przeszła testy i ma gotowy obraz.
func (u *Updates) find(ctx context.Context, own string) (*release, bool, error) {
	var runs struct {
		Runs []struct {
			SHA     string    `json:"head_sha"`
			Updated time.Time `json:"updated_at"`
		} `json:"workflow_runs"`
	}
	if err := u.get(ctx, "/actions/workflows/ci.yml/runs?branch=main&event=push&status=success&per_page=1", &runs); err != nil {
		return nil, false, err
	}
	if len(runs.Runs) == 0 || len(runs.Runs[0].SHA) != 40 {
		return nil, false, errors.New("na GitHubie nie ma jeszcze gotowej wersji")
	}
	x := &release{Version: runs.Runs[0].SHA, Date: runs.Runs[0].Updated.UnixMilli(), Notes: []string{}}
	if x.Version == own || len(own) != 40 {
		return x, false, nil
	}
	var cmp struct {
		Status  string `json:"status"`
		Commits []struct {
			Commit struct {
				Message string `json:"message"`
			} `json:"commit"`
		} `json:"commits"`
	}
	if err := u.get(ctx, "/compare/"+own+"..."+x.Version, &cmp); err != nil {
		return nil, false, err
	}
	for _, c := range cmp.Commits {
		t, _, _ := strings.Cut(c.Commit.Message, "\n")
		if !strings.HasPrefix(t, "Merge ") {
			x.Notes = append([]string{clip(t, 200)}, x.Notes...)
		}
	}
	x.Notes = x.Notes[:min(len(x.Notes), 20)]
	return x, cmp.Status == "ahead", nil
}

func (u *Updates) check(ctx context.Context) error {
	u.mu.Lock()
	if time.Since(u.tried) < 30*time.Second {
		u.mu.Unlock()
		return nil
	}
	u.tried = time.Now()
	u.mu.Unlock()
	x, newer, err := u.find(ctx, proto.Version)
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		u.err = err.Error()
		return err
	}
	u.latest, u.newer, u.checked, u.err = x, newer, time.Now(), ""
	return nil
}

func (u *Updates) watch(ctx context.Context) {
	wait := time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 12 * time.Hour
		if cfg().Updates {
			if err := u.check(ctx); err != nil {
				log.Println("nowa wersja:", err)
				wait = time.Hour
			}
		}
	}
}

func (u *Updates) ready() bool {
	st, err := os.Stat(filepath.Join(u.dir, "zyje"))
	return err == nil && time.Since(st.ModTime()) < 30*time.Second
}

// progress czyta, co aktualizator zapisał: „kod|opis”.
func (u *Updates) progress() (state, text string, at int64) {
	p := filepath.Join(u.dir, "stan")
	st, err := os.Stat(p)
	if err != nil {
		return "", "", 0
	}
	b, _ := os.ReadFile(p)
	state, text, _ = strings.Cut(strings.TrimSpace(clip(strings.ToValidUTF8(string(b), "?"), 300)), "|")
	if state == "trwa" && time.Since(st.ModTime()) > 15*time.Minute {
		return "blad", "Aktualizacja utknęła. Sprawdź na serwerze: docker logs portier-aktualizator", st.ModTime().UnixMilli()
	}
	return state, text, st.ModTime().UnixMilli()
}

func (u *Updates) start() error {
	if !u.ready() {
		return errors.New("aktualizator nie działa, włącz go na serwerze")
	}
	if s, _, _ := u.progress(); s == "trwa" {
		return errors.New("aktualizacja już trwa")
	}
	return os.WriteFile(filepath.Join(u.dir, "prosba"), nil, 0o600)
}

func (u *Updates) view() map[string]any {
	st, text, at := u.progress()
	ready := u.ready()
	u.mu.Lock()
	defer u.mu.Unlock()
	return map[string]any{"version": proto.Version, "latest": u.latest, "newer": u.newer, "checked": max(0, u.checked.UnixMilli()), "error": u.err,
		"ready": ready, "state": st, "text": text, "at": at, "auto": cfg().Updates, "repo": repoName}
}

// health sprawdza działający serwer z wnętrza kontenera. Używa tego aktualizator.
func Health() error {
	a := env("PORTIER_LISTEN", ":8099")
	r, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://127.0.0.1" + a[strings.LastIndex(a, ":"):] + "/healthz")
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("kod %d", r.StatusCode)
	}
	return nil
}
