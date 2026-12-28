package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"portier/internal/proto"
)

// Aktualizacja agenta. Zainstalowany program („baza”) zostaje nietknięty i przy
// starcie uruchamia nowszą wersję z katalogu, w którym pisze tylko administrator.
// Plik pochodzi z serwera Portiera, ale jego suma musi się zgadzać z opublikowaną
// na GitHubie, więc przejęty serwer nie podsunie obcego programu.

// Zmieniane tylko przy budowaniu, w testach.
var (
	releases  = "https://github.com/borubarczyk/Portier/releases/download/"
	updateDir = ""
	trialTime = "5m"
)

const (
	childEnv = "PORTIER_BASE" // ustawia baza, gdy uruchamia nowszą wersję
	maxTries = 3
	maxFile  = 150 << 20
	badFor   = 24 * time.Hour
)

var errRestart = errors.New("ponowny start po aktualizacji")

type slot struct {
	Version string `json:"version"`
	File    string `json:"file"`
	Sum     string `json:"sum"`
	Built   int64  `json:"built"`
}

type upState struct {
	Base  string           `json:"base"` // wersja bazy; po ręcznej instalacji zaczynamy od nowa
	Now   *slot            `json:"now,omitempty"`
	Prev  *slot            `json:"prev,omitempty"`
	Trial bool             `json:"trial,omitempty"` // nowa wersja nie wysłała jeszcze danych
	Tries int              `json:"tries,omitempty"`
	Bad   map[string]int64 `json:"bad,omitempty"`
	For   string           `json:"for,omitempty"` // której wersji dotyczy uwaga
	Note  string           `json:"note,omitempty"`
	Back  bool             `json:"back,omitempty"` // cofnięto do poprzedniej
}

func statePath() string { return filepath.Join(updDir(), "stan.json") }

func loadUp() (s upState) {
	if b, err := os.ReadFile(statePath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	if s.Bad == nil {
		s.Bad = map[string]int64{}
	}
	return s
}

func (s *upState) save() error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath())
}

func (s *upState) revert(why string) {
	log.Printf("Wersja %.7s: %s, wracam do poprzedniej", s.Now.Version, why)
	s.Bad[s.Now.Version] = time.Now().Unix()
	s.For, s.Note, s.Back = s.Now.Version, why, true
	s.Now, s.Prev, s.Trial, s.Tries = s.Prev, nil, false, 0
}

// pick wybiera wersję do uruchomienia; nil oznacza bazę.
func (s *upState) pick() *slot {
	if s.Base != proto.Version {
		*s = upState{Base: proto.Version, Bad: map[string]int64{}}
	}
	for s.Now != nil {
		if s.Trial && s.Tries >= maxTries {
			s.revert("nie uruchomiła się poprawnie")
			continue
		}
		if sum, err := fileSum(filepath.Join(updDir(), s.Now.File)); err != nil || sum != s.Now.Sum {
			s.revert("plik programu jest uszkodzony lub zmieniony")
			continue
		}
		if s.Trial {
			s.Tries++
		}
		return s.Now
	}
	return nil
}

func fileSum(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Run uruchamia agenta w najnowszej sprawdzonej wersji.
func Run() error {
	if os.Getenv(childEnv) != "" {
		watchParent()
		if err := runAgent(); !errors.Is(err, errRestart) {
			return err
		}
		return backToBase()
	}
	for {
		if updateMode() == "self" {
			s := loadUp()
			x := s.pick()
			if err := s.save(); err != nil {
				log.Println("aktualizacja:", err)
			} else if x != nil {
				if err := startChild(filepath.Join(updDir(), x.File)); err != nil {
					log.Printf("Wersja %.7s zakończyła się: %v", x.Version, err)
				}
				time.Sleep(3 * time.Second)
				continue
			}
		}
		if err := runAgent(); !errors.Is(err, errRestart) {
			return err
		}
	}
}

// updateMode: self = aktualizuje się sam, image = robi to Docker, off = nikt.
func updateMode() string {
	if proto.Env("PORTIER_ROOT", "") != "" || inContainer() {
		return "image"
	}
	if proto.Env("PORTIER_UPDATE", "") == "off" || !proto.IsVersion(proto.Version) || !safeDir() {
		return "off"
	}
	return "self"
}

type updater struct {
	mode    string
	st      upState
	trial   bool
	busy    bool
	tried   time.Time
	done    chan error
	timeout *time.Timer
}

func newUpdater() *updater {
	u := &updater{mode: updateMode(), done: make(chan error, 1)}
	if u.mode != "self" {
		return u
	}
	u.st = loadUp()
	if u.trial = u.st.Trial && os.Getenv(childEnv) != ""; u.trial {
		d, _ := time.ParseDuration(trialTime)
		u.timeout = time.AfterFunc(d, func() {
			log.Println("Nowa wersja nie dogadała się z serwerem na czas")
			os.Exit(1)
		})
	}
	return u
}

func (u *updater) fill(p *proto.Payload) {
	p.Update, p.UpdateFor, p.UpdateNote, p.UpdateBack = u.mode, u.st.For, u.st.Note, u.st.Back
}

// sent: serwer przyjął dane. offer to wersja, którą proponuje.
func (u *updater) sent(offer string) error {
	if u.mode != "self" {
		return nil
	}
	if u.trial {
		u.trial = false
		u.timeout.Stop()
		u.st = loadUp()
		u.st.Trial, u.st.Tries, u.st.For, u.st.Note, u.st.Back = false, 0, "", "", false
		if err := u.st.save(); err != nil {
			return err
		}
		u.sweep()
		log.Printf("Działa nowa wersja %.7s", proto.Version)
	}
	select {
	case err := <-u.done:
		u.busy = false
		if err == nil {
			return errRestart
		}
		log.Println("Aktualizacja:", err)
		u.st.Note, u.st.Back = err.Error(), false
	default:
	}
	if !u.busy && offer != proto.Version && proto.IsVersion(offer) && time.Since(u.tried) > time.Hour && time.Since(time.Unix(u.st.Bad[offer], 0)) > badFor {
		u.busy, u.tried, u.st.For, u.st.Note, u.st.Back = true, time.Now(), offer, "", false
	} else {
		return nil
	}
	return errStart
}

var errStart = errors.New("start")

// sweep usuwa pliki wersji, do których już nie wrócimy.
func (u *updater) sweep() {
	l, _ := filepath.Glob(filepath.Join(updDir(), "portier-*"))
	for _, f := range l {
		b := filepath.Base(f)
		if (u.st.Now == nil || b != u.st.Now.File) && (u.st.Prev == nil || b != u.st.Prev.File) {
			_ = os.Remove(f)
		}
	}
}

func get(ctx context.Context, c *http.Client, url string, max int64, w io.Writer) error {
	rq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	rq.Header.Set("User-Agent", "portier")
	rs, err := c.Do(rq)
	if err != nil {
		return err
	}
	defer rs.Body.Close()
	if rs.StatusCode != 200 {
		return errors.New(rs.Status)
	}
	n, err := io.Copy(w, io.LimitReader(rs.Body, max+1))
	if err == nil && n > max {
		err = errors.New("plik jest za duży")
	}
	return err
}

// install pobiera i sprawdza wersję v. Niczego nie uruchamia, dopóki suma pliku
// nie zgadza się z GitHubem.
func (a *Agent) install(v string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var b strings.Builder
	if err := get(ctx, &http.Client{Timeout: time.Minute}, releases+"wersja-"+v+"/sumy.json", 1<<20, &b); err != nil {
		return fmt.Errorf("nie mogę sprawdzić wersji na GitHubie (%w)", err)
	}
	var rel struct {
		Version string            `json:"version"`
		Built   int64             `json:"built"`
		Files   map[string]string `json:"files"`
	}
	name := "portier-" + runtime.GOOS + "-" + runtime.GOARCH + exeExt
	if json.Unmarshal([]byte(b.String()), &rel) != nil || rel.Version != v || len(rel.Files[name]) != 64 {
		return errors.New("GitHub nie ma sumy dla tej wersji i tego systemu")
	}
	if rel.Built <= proto.BuiltAt() {
		return errors.New("serwer proponuje starszą wersję niż ta, która działa")
	}
	x := &slot{Version: v, File: "portier-" + v + exeExt, Sum: rel.Files[name], Built: rel.Built}
	path := filepath.Join(updDir(), x.File)
	f, err := os.CreateTemp(updDir(), "pobieranie-*"+exeExt)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	err = errors.Join(get(ctx, &http.Client{Timeout: 10 * time.Minute}, a.url+"/dl/"+name, maxFile, io.MultiWriter(f, h)), f.Chmod(0o700), f.Sync(), f.Close())
	if err != nil {
		return fmt.Errorf("nie mogę pobrać nowej wersji z serwera (%w)", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != x.Sum {
		return errors.New("plik z serwera nie zgadza się z sumą na GitHubie, więc go odrzucam")
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	c, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	out, err := exec.CommandContext(c, path, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != v {
		return fmt.Errorf("nowa wersja nie uruchamia się na tej maszynie (%v)", err)
	}
	s := loadUp()
	s.Prev, s.Now, s.Trial, s.Tries, s.For, s.Note, s.Back = s.Now, x, true, 0, v, "", false
	return s.save()
}
