package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"portier/internal/proto"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// General to ustawienia zmieniane w panelu; wartości początkowe daje .env.
type General struct {
	Days         int     `json:"days"`          // ile dni trzymać historię
	Fade         float64 `json:"fade"`          // po ilu dniach podejrzenia tracą połowę wagi
	UploadMB     int     `json:"upload_mb"`     // od ilu MB na godzinę dziwi wysyłanie
	OutMB        int     `json:"out_mb"`        // od ilu MB na dobę do jednego nieznanego adresu; 0 wyłącza
	Link         bool    `json:"link"`          // sprawdzaj łącze z internetem
	LinkHosts    string  `json:"link_hosts"`    // z kim się wtedy łączyć
	Silent       int     `json:"silent"`        // po ilu minutach ciszy agent alarmuje
	Home         string  `json:"home"`          // położenie na mapie: szerokość,długość
	AgentUpdates bool    `json:"agent_updates"` // agenci aktualizują się sami, po jednej maszynie
	Updates      bool    `json:"updates"`       // sprawdzaj nowe wersje na GitHubie
	Lang         string  `json:"lang"`          // język powiadomień i raportów: pl albo en
}

var general atomic.Pointer[General]

const generalKey = "cfg|general"

func defaults() General {
	g := General{Days: 30, Fade: 3, UploadMB: 200, OutMB: 500, Link: true, LinkHosts: linkHosts, Silent: 5, Home: env("PORTIER_HOME", ""), Updates: true, AgentUpdates: true, Lang: "pl"}
	if n, err := strconv.Atoi(env("PORTIER_DAYS", "30")); err == nil {
		g.Days = n
	}
	if n, err := strconv.ParseFloat(env("PORTIER_FADE", "3"), 64); err == nil {
		g.Fade = n
	}
	return g
}

func cfg() *General {
	if g := general.Load(); g != nil {
		return g
	}
	g := defaults()
	return &g
}

func (g *General) point() []float64 {
	a, b, ok := strings.Cut(g.Home, ",")
	x, e1 := strconv.ParseFloat(strings.TrimSpace(a), 64)
	y, e2 := strconv.ParseFloat(strings.TrimSpace(b), 64)
	if !ok || e1 != nil || e2 != nil || x < -85 || x > 85 || y < -180 || y > 180 {
		return nil
	}
	return []float64{x, y}
}

func (g *General) check() error {
	g.Home = strings.TrimSpace(g.Home)
	if g.Lang != "en" {
		g.Lang = "pl"
	}
	var err error
	if g.LinkHosts, err = cleanLinkHosts(orHost(g.LinkHosts, linkHosts)); err != nil {
		return err
	}
	switch {
	case g.Days < 1 || g.Days > 3650:
		return errors.New("historia: od 1 do 3650 dni")
	case !(g.Fade >= 0.1 && g.Fade <= 365):
		return errors.New("słabnięcie oceny: od 0,1 do 365 dni")
	case g.UploadMB < 1 || g.UploadMB > 10000000:
		return errors.New("próg wysyłania: co najmniej 1 MB")
	case g.OutMB < 0 || g.OutMB > 10000000:
		return errors.New("próg wysyłania do nieznanego adresu: 0 albo więcej MB")
	case g.Silent < 1 || g.Silent > 10080:
		return errors.New("milcząca maszyna: od 1 minuty do 7 dni")
	case g.Home != "" && g.point() == nil:
		return errors.New("położenie: podaj szerokość i długość, np. 52.23,21.01")
	}
	return nil
}

func (s *Store) loadGeneral() error {
	g := defaults()
	if v := s.getKV(generalKey); v != "" {
		if err := json.Unmarshal([]byte(v), &g); err != nil {
			return err
		}
	}
	if err := g.check(); err != nil {
		return err
	}
	general.Store(&g)
	return nil
}

func (s *Store) SaveGeneral(g General) error {
	if err := g.check(); err != nil {
		return err
	}
	b, err := json.Marshal(g)
	if err != nil {
		return err
	}
	if err := s.setKV(generalKey, string(b)); err != nil {
		return err
	}
	general.Store(&g)
	return nil
}

type tableInfo struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	Rows  int64  `json:"rows"`
}

type dbInfo struct {
	Path    string      `json:"path"`
	Bytes   int64       `json:"bytes"` // plik bazy razem z dziennikiem
	Free    int64       `json:"free"`  // miejsce odzyskiwalne przez porządkowanie
	Tables  []tableInfo `json:"tables"`
	Events  int64       `json:"events"`
	Oldest  int64       `json:"oldest"`
	PerDay  int64       `json:"per_day"`
	Checked int64       `json:"checked"`
}

var tableNames = map[string]string{"events": "Zdarzenia", "netflow": "Ruch sieciowy", "conns": "Połączenia", "dns": "Zapytania DNS", "ips": "Adresy", "alerts": "Alarmy", "devices": "Urządzenia",
	"users": "Konta", "sessions": "Sesje", "agent_tokens": "Tokeny maszyn", "adguards": "AdGuard", "certs": "Certyfikaty", "ports": "Otwarte porty", "port_agents": "Listy portów", "block_log": "Ślad blokad", "mutes": "Wyciszenia", "flowprog": "Programy w ruchu", "linkmin": "Pomiary łącza", "linkout": "Przerwy w łączu", "devcountry": "Kraje urządzeń", "p2phour": "Torrenty, sumy", "progpath": "Pliki programów", "own_addrs": "Chronione adresy", "kv": "Ustawienia", "audit": "Dziennik działań"}

var dbCache struct {
	sync.Mutex
	st *Store
	at time.Time
	v  *dbInfo
}

func fileSize(p string) int64 {
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.Size()
}

// dbStat liczy rozmiar tabel razem z indeksami. Przegląda całą bazę, więc
// wynik jest pamiętany przez 5 minut.
func (s *Store) dbStat(fresh bool) (*dbInfo, error) {
	dbCache.Lock()
	defer dbCache.Unlock()
	if !fresh && dbCache.st == s && time.Since(dbCache.at) < 5*time.Minute {
		return dbCache.v, nil
	}
	d := &dbInfo{Checked: time.Now().UnixMilli()}
	var a, b any
	if err := s.db.QueryRow(`PRAGMA database_list`).Scan(&a, &b, &d.Path); err != nil {
		return nil, err
	}
	d.Bytes = fileSize(d.Path) + fileSize(d.Path+"-wal")
	var free, page int64
	if err := errors.Join(s.db.QueryRow(`PRAGMA freelist_count`).Scan(&free), s.db.QueryRow(`PRAGMA page_size`).Scan(&page)); err != nil {
		return nil, err
	}
	d.Free = free * page
	rows, err := s.db.Query(`SELECT m.tbl_name,SUM(t.pgsize) FROM dbstat t JOIN sqlite_schema m ON m.name=t.name GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t tableInfo
		if err := rows.Scan(&t.Name, &t.Bytes); err != nil {
			return nil, err
		}
		if tableNames[t.Name] != "" {
			d.Tables = append(d.Tables, t)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range d.Tables {
		t := &d.Tables[i]
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + t.Name).Scan(&t.Rows); err != nil {
			return nil, err
		}
		if t.Name == "events" {
			d.Events = t.Rows
		}
		t.Name = tableNames[t.Name]
	}
	sort.Slice(d.Tables, func(a, b int) bool { return d.Tables[a].Bytes > d.Tables[b].Bytes })
	if err := s.db.QueryRow(`SELECT COALESCE(MIN(ts),0) FROM events`).Scan(&d.Oldest); err != nil {
		return nil, err
	}
	if days := ago(d.Oldest).Hours() / 24; d.Oldest > 0 && days >= 1 {
		d.PerDay = int64(float64(d.Bytes-d.Free) / days)
	}
	dbCache.st, dbCache.at, dbCache.v = s, time.Now(), d
	return d, nil
}

// Vacuum oddaje systemowi miejsce po skasowanych danych. Na ten czas agenci
// dostają odmowę i wyślą swoje dane jeszcze raz.
func (s *Store) Vacuum() error {
	if !s.busy.CompareAndSwap(false, true) {
		return errors.New("porządkowanie już trwa")
	}
	defer s.busy.Store(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`VACUUM`); err != nil {
		return fmt.Errorf("nie udało się uporządkować bazy: %w", err)
	}
	_, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

type backupFile struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	Ts    int64  `json:"ts"`
}

func (s *Server) system(fresh bool) (any, error) {
	d, err := s.st.dbStat(fresh)
	if err != nil {
		return nil, err
	}
	files := []backupFile{}
	l, _ := os.ReadDir(backupDir())
	for _, e := range l {
		if i, err := e.Info(); err == nil && reBackup.MatchString(e.Name()) {
			files = append(files, backupFile{e.Name(), i.Size(), i.ModTime().UnixMilli()})
		}
	}
	sort.Slice(files, func(a, b int) bool { return files[a].Name > files[b].Name })
	keep, _ := backupKeep()
	free, total := diskSpace(filepath.Dir(d.Path))
	geo := int64(0)
	if g := s.st.geo.city4; g != nil {
		geo = g.Metadata.BuildTime().UnixMilli()
	}
	return map[string]any{"db": d, "disk_free": free, "disk_total": total, "backups": files, "backup_dir": backupDir(), "backup_keep": keep,
		"version": proto.Version, "go": runtime.Version(), "started": s.st.started.UnixMilli(), "geo": geo, "demo": s.demo}, nil
}
