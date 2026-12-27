package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// Neigh to urządzenie widziane w sieci lokalnej.
type Neigh struct {
	MAC   string `json:"mac"`
	IP    string `json:"ip"`
	Name  string `json:"name,omitempty"`
	How   string `json:"how,omitempty"` // Wi-Fi, kabel
	Guest bool   `json:"guest,omitempty"`
}

type Device struct {
	MAC    string `json:"mac"`
	Name   string `json:"name"`   // nazwa z UniFi
	Custom string `json:"custom"` // nazwa nadana w panelu
	Vendor string `json:"vendor"`
	IP     string `json:"ip"`
	How    string `json:"how"`
	Guest  bool   `json:"guest"`
	Known  bool   `json:"known"`
	Random bool   `json:"random"` // telefon ukrywa prawdziwy adres sprzętowy
	First  int64  `json:"first"`
	Last   int64  `json:"last"`
}

const devSchema = `CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, name TEXT, custom TEXT DEFAULT '', ip TEXT, how TEXT, guest INTEGER, known INTEGER, first INTEGER, last INTEGER);`

// Przez pierwszą dobę zapamiętujemy domowników po cichu, inaczej każde
// dotychczasowe urządzenie wywołałoby alarm.
const learnFor = 24 * time.Hour

func cleanMAC(s string) string {
	m, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(m) != 6 || m[0]&1 != 0 || bytes.Equal(m, make([]byte, 6)) {
		return ""
	}
	return m.String()
}

// randomMAC: bit „nadany lokalnie”; tak robią telefony z prywatnym adresem Wi-Fi.
func randomMAC(mac string) bool {
	m, err := net.ParseMAC(mac)
	return err == nil && m[0]&2 != 0
}

var vendors = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	b, err := assets.ReadFile("assets/oui.txt.gz")
	if err != nil {
		return out
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return out
	}
	for sc := bufio.NewScanner(z); sc.Scan(); {
		if k, v, ok := strings.Cut(sc.Text(), "\t"); ok {
			out[k] = v
		}
	}
	return out
})

func vendor(mac string) string {
	if len(mac) < 8 || randomMAC(mac) {
		return ""
	}
	return vendors()[strings.ToUpper(strings.ReplaceAll(mac[:8], ":", ""))]
}

func (d *Device) title() string {
	for _, n := range []string{d.Custom, d.Name} {
		if n != "" {
			return n
		}
	}
	if d.Vendor != "" {
		return "Urządzenie " + d.Vendor
	}
	return "Nieznane urządzenie"
}

const devCols = `mac,name,custom,ip,how,guest,known,first,last`

func scanDevice(r interface{ Scan(...any) error }) (*Device, error) {
	d := &Device{}
	err := r.Scan(&d.MAC, &d.Name, &d.Custom, &d.IP, &d.How, &d.Guest, &d.Known, &d.First, &d.Last)
	d.Vendor, d.Random = vendor(d.MAC), randomMAC(d.MAC)
	return d, err
}

// SeeDevices zapisuje, kto jest w sieci, i zgłasza urządzenia widziane pierwszy raz.
func (s *Store) SeeDevices(list []Neigh, source string, now time.Time) error {
	s.devMu.Lock()
	defer s.devMu.Unlock()
	var fresh []*Device
	names := map[string]string{}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var since int64
	for _, n := range list {
		mac, ip := cleanMAC(n.MAC), cleanIP(n.IP)
		if mac == "" {
			continue
		}
		if since == 0 {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO kv VALUES('devices_since',?)`, fmt.Sprint(now.UnixMilli())); err != nil {
				return err
			}
			if err := tx.QueryRow(`SELECT CAST(v AS INTEGER) FROM kv WHERE k='devices_since'`).Scan(&since); err != nil {
				return err
			}
		}
		n.Name = clip(strings.TrimSpace(n.Name), 80)
		if strings.EqualFold(n.Name, mac) { // UniFi wpisuje MAC, gdy nie zna nazwy
			n.Name = ""
		}
		d, err := scanDevice(tx.QueryRow(`SELECT `+devCols+` FROM devices WHERE mac=?`, mac))
		if errors.Is(err, sql.ErrNoRows) {
			d = &Device{MAC: mac, Name: n.Name, IP: ip, How: n.How, Guest: n.Guest, Vendor: vendor(mac), Random: randomMAC(mac),
				Known: now.UnixMilli()-since < learnFor.Milliseconds()}
			if _, err := tx.Exec(`INSERT INTO devices(`+devCols+`) VALUES(?,?,'',?,?,?,?,?,?)`, mac, d.Name, ip, d.How, d.Guest, d.Known, now.UnixMilli(), now.UnixMilli()); err != nil {
				return err
			}
			if !d.Known {
				fresh = append(fresh, d)
			}
		} else if err != nil {
			return err
		} else if _, err := tx.Exec(`UPDATE devices SET last=?, ip=CASE WHEN ?!='' THEN ? ELSE ip END, name=CASE WHEN ?!='' THEN ? ELSE name END, how=CASE WHEN ?!='' THEN ? ELSE how END, guest=guest OR ? WHERE mac=?`,
			now.UnixMilli(), ip, ip, n.Name, n.Name, n.How, n.How, n.Guest, mac); err != nil {
			return err
		}
		if ip != "" && d.Custom != "" {
			names[ip] = d.Custom
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for ip, n := range names {
		s.book.SetAuto(ip, n)
	}
	s.raise(newDeviceAlerts(fresh, source, now)...)
	return nil
}

func newDeviceAlerts(fresh []*Device, source string, now time.Time) []*Alert {
	if len(fresh) == 0 {
		return nil
	}
	if len(fresh) > 5 { // np. nowa podsieć; jeden zbiorczy zamiast lawiny
		return []*Alert{{Ts: now.UnixMilli(), Key: fmt.Sprintf("%sdevices|%d", ownAlert, now.UnixMilli()), Sev: 2, Title: "Wiele nowych urządzeń w sieci",
			Text: fmt.Sprintf("%s naraz, zauważone przez %s. Lista jest w widoku Urządzenia.", titleCase(plural(len(fresh), "nowe urządzenie", "nowe urządzenia", "nowych urządzeń")), source)}}
	}
	var out []*Alert
	for _, d := range fresh {
		t := d.title()
		if d.Vendor != "" && !strings.Contains(t, d.Vendor) {
			t += ", producent " + d.Vendor
		}
		for _, x := range []string{d.IP, d.How} {
			if x != "" {
				t += ", " + x
			}
		}
		if d.Guest {
			t += ", sieć dla gości"
		}
		t += ". Zauważone przez " + source + "."
		if d.Random {
			t += " Ukrywa prawdziwy adres sprzętowy, jak większość telefonów, więc może to być znany telefon po zmianie ustawień Wi-Fi."
		}
		out = append(out, &Alert{Ts: now.UnixMilli(), Key: ownAlert + "device|" + d.MAC, IP: d.IP, Sev: 2, Title: "Nowe urządzenie w sieci",
			Text: t + " Jeśli je znasz, potwierdź je w widoku Urządzenia. Jeśli nie, zablokuj je w routerze i zmień hasło do Wi-Fi."})
	}
	return out
}

func (s *Store) Devices() ([]*Device, error) {
	rows, err := s.db.Query(`SELECT ` + devCols + ` FROM devices ORDER BY known, last DESC, mac`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SaveDevice potwierdza urządzenie i opcjonalnie nadaje mu nazwę.
func (s *Store) SaveDevice(mac, name string) error {
	mac, name = cleanMAC(mac), clip(strings.TrimSpace(name), 80)
	s.devMu.Lock()
	defer s.devMu.Unlock()
	d, err := scanDevice(s.db.QueryRow(`SELECT `+devCols+` FROM devices WHERE mac=?`, mac))
	if err != nil {
		return errors.New("nie ma takiego urządzenia")
	}
	if _, err := s.db.Exec(`UPDATE devices SET known=1,custom=? WHERE mac=?`, name, mac); err != nil {
		return err
	}
	if name != "" {
		s.book.SetAuto(d.IP, name)
	}
	_, err = s.db.Exec(`UPDATE alerts SET ack=1 WHERE key=?`, ownAlert+"device|"+mac)
	return err
}

// ForgetDevice usuwa urządzenie; gdy wróci, znów będzie nowe.
func (s *Store) ForgetDevice(mac string) error {
	mac = cleanMAC(mac)
	s.devMu.Lock()
	defer s.devMu.Unlock()
	if _, err := s.db.Exec(`DELETE FROM alerts WHERE key=?`, ownAlert+"device|"+mac); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM devices WHERE mac=?`, mac)
	return err
}

// learningUntil: do kiedy trwa ciche zapamiętywanie (0 = już nie trwa).
func (s *Store) learningUntil(now time.Time) int64 {
	var since int64
	if s.db.QueryRow(`SELECT CAST(v AS INTEGER) FROM kv WHERE k='devices_since'`).Scan(&since) != nil {
		return 0
	}
	if end := since + learnFor.Milliseconds(); end > now.UnixMilli() {
		return end
	}
	return 0
}

// loadDeviceNames po restarcie przywraca nazwy nadane w panelu.
func (s *Store) loadDeviceNames() error {
	l, err := s.Devices()
	if err != nil {
		return err
	}
	for _, d := range l {
		if d.Custom != "" {
			s.book.SetAuto(d.IP, d.Custom)
		}
	}
	return nil
}

func (s *Store) seeOrLog(list []Neigh, source string, now time.Time) {
	if len(list) == 0 {
		return
	}
	if err := s.SeeDevices(list, source, now); err != nil {
		log.Println("urządzenia:", err)
	}
}

// parseARP czyta tablicę sąsiadów Linuksa, bez wirtualnych sieci kontenerów.
func parseARP(b string) (out []Neigh) {
	for i, l := range strings.Split(b, "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 || f[2] == "0x0" {
			continue
		}
		skip := false
		for _, p := range []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "lxc", "podman"} {
			skip = skip || strings.HasPrefix(f[5], p)
		}
		if mac := cleanMAC(f[3]); !skip && mac != "" {
			out = append(out, Neigh{MAC: mac, IP: f[0]})
		}
	}
	return out
}
