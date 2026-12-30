package server

import (
	"archive/zip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"
)

// Kopia to plik ZIP z bazą i książką adresową. „Ustawienia” są małe i mają
// wszystko, czego nie da się odtworzyć: konta, tokeny, urządzenia, oceny.
var settingsTables = []string{"kv", "users", "agent_tokens", "devices", "adguards", "certs", "ports", "port_agents", "block_log", "mutes", "linkout", "devcountry"}

const allSchemas = schema + netSchema + dnsSchema + devSchema + tokenSchema + adguardSchema + connSchema + certSchema + portSchema + csSchema + auditSchema + muteSchema + progSchema + linkSchema + ccSchema + p2pSchema

var reBackup = regexp.MustCompile(`^portier-\d{4}-\d{2}-\d{2}\.zip$`)

// Backup zapisuje kopię do dst. Baza może w tym czasie normalnie pracować.
func (s *Store) Backup(dst string, full bool) (err error) {
	tmp, err := os.MkdirTemp(filepath.Dir(dst), ".kopia")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, "portier.db")
	if full {
		if err := s.Flush(100 * 365 * 24 * time.Hour); err != nil {
			return err
		}
		if _, err := s.db.Exec(`VACUUM INTO ?`, snap); err != nil {
			return err
		}
	} else if err := s.copySettings(snap); err != nil {
		return err
	}
	part := filepath.Join(tmp, "k.zip")
	f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	z := zip.NewWriter(f)
	add := func(name, path string) error {
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		w, err := z.Create(name)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, in)
		return err
	}
	err = errors.Join(add("portier.db", snap), add("adresy.yaml", s.book.path), z.Close(), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(part, dst)
}

func (s *Store) copySettings(snap string) error {
	db, err := sql.Open("sqlite", "file:"+snap)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // ATTACH działa w obrębie jednego połączenia
	if _, err := db.Exec(allSchemas + authSchema); err != nil {
		return err
	}
	var src string
	var a, b any
	if err := s.db.QueryRow(`PRAGMA database_list`).Scan(&a, &b, &src); err != nil {
		return err
	}
	if _, err := db.Exec(`ATTACH ? AS zrodlo`, src); err != nil {
		return err
	}
	for _, t := range settingsTables {
		if _, err := db.Exec(`INSERT INTO main.` + t + ` SELECT * FROM zrodlo.` + t); err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
	}
	_, err = db.Exec(`DETACH zrodlo`)
	return err
}

func backupDir() string {
	return env("PORTIER_BACKUP_DIR", filepath.Join(env("PORTIER_DATA", "data"), "kopie"))
}

func backupKeep() (int, error) {
	n, err := strconv.Atoi(env("PORTIER_BACKUP", "14"))
	if err != nil || n < 0 {
		return 0, errors.New("PORTIER_BACKUP: podaj, ile kopii trzymać, albo 0")
	}
	return n, nil
}

// backupOnce robi dzisiejszą kopię ustawień i usuwa najstarsze ponad limit.
func (s *Store) backupOnce(dir string, keep int, now time.Time) error {
	dst := filepath.Join(dir, "portier-"+now.Format("2006-01-02")+".zip")
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := s.Backup(dst, false); err != nil {
		return err
	}
	l, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var own []string
	for _, e := range l { // tylko nasze pliki, nic innego w tym katalogu nie ruszamy
		if reBackup.MatchString(e.Name()) {
			own = append(own, e.Name())
		}
	}
	sort.Strings(own)
	for _, n := range own[:max(0, len(own)-keep)] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) dailyBackup(ctx context.Context, keep int) {
	failed := ""
	for {
		if err := s.backupOnce(backupDir(), keep, time.Now()); err != nil {
			log.Println("kopia:", err)
			if day := time.Now().Format("2006-01-02"); failed != day {
				failed = day
				s.raise(&Alert{Ts: time.Now().UnixMilli(), Key: ownAlert + "backup|" + day, Sev: 2, Title: "Kopia zapasowa się nie udała", Text: err.Error()})
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

// restore podmienia dane na te z kopii. Dotychczasowe odkłada obok, nie kasuje.
func Restore(file string) error {
	dir := env("PORTIER_DATA", "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	z, err := zip.OpenReader(file)
	if err != nil {
		return fmt.Errorf("nie mogę otworzyć kopii: %w", err)
	}
	defer z.Close()
	tmp, err := os.MkdirTemp(dir, ".przywracanie")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	names := []string{"portier.db", "adresy.yaml"}
	for _, n := range names { // tylko dwa znane pliki, ścieżek z archiwum nie używamy
		in, err := z.Open(n)
		if err != nil {
			return fmt.Errorf("to nie jest kopia Portiera (brak %s)", n)
		}
		out, err := os.OpenFile(filepath.Join(tmp, n), os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			_, err = io.Copy(out, in)
			err = errors.Join(err, out.Close())
		}
		in.Close()
		if err != nil {
			return err
		}
	}
	if _, err := OpenBook(filepath.Join(tmp, "adresy.yaml")); err != nil {
		return fmt.Errorf("uszkodzona książka adresowa: %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(tmp, "portier.db"))
	if err != nil {
		return err
	}
	var state string
	var users int
	err = errors.Join(db.QueryRow(`PRAGMA integrity_check`).Scan(&state), db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users))
	if err == nil && (state != "ok" || users == 0) {
		err = errors.New("baza w kopii jest uszkodzona lub pusta")
	}
	if err == nil {
		_, err = db.Exec(`DELETE FROM sessions`)
	}
	if err = errors.Join(err, db.Close()); err != nil {
		return err
	}
	old := filepath.Join(dir, "przed-przywroceniem-"+time.Now().Format("2006-01-02-150405"))
	if err := os.Mkdir(old, 0o700); err != nil {
		return err
	}
	for _, n := range []string{"portier.db", "portier.db-wal", "portier.db-shm", "adresy.yaml"} {
		if err := os.Rename(filepath.Join(dir, n), filepath.Join(old, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, n := range names {
		if err := os.Rename(filepath.Join(tmp, n), filepath.Join(dir, n)); err != nil {
			return err
		}
	}
	fmt.Printf("Przywrócono. Poprzednie dane są w %s\nUruchom teraz serwer i zaloguj się ponownie.\n", old)
	return nil
}
