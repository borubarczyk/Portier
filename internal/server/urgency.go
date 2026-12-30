package server

import (
	"net/netip"
	"sort"
	"strings"
)

// Pilność mówi, co sprawdzić najpierw. Jest osobno od ważności, bo ważność
// decyduje też o głośności powiadomienia i nagłówku panelu.
const (
	urgLater = 1 // może poczekać
	urgSoon  = 2 // ważne
	urgNow   = 3 // pilne
)

var alertTodo = []struct {
	prefix string
	urg    int
	todo   string
}{
	{"guess|", urgNow, "Jeśli to nie Ty, zmień hasło tego konta i zakończ sesję."},
	{"marked|", urgNow, "Jeśli to nie Ty, zmień hasło tego konta i zakończ sesję."},
	{"leak|", urgNow, "Otwórz ten adres i sprawdź, czy naprawdę wydaje plik."},
	{"inside|", urgNow, "Sprawdź to urządzenie i na ten czas odłącz je od sieci."},
	{ownAlert + "dockerctl|", urgSoon, "Sprawdź, czy to Twój program, np. Portainer albo Watchtower. Jeśli nie, zamknij ten port i sprawdź listę kontenerów."},
	{ownAlert + "scan|", urgNow, "Sprawdź, co działa na tym urządzeniu. Jeśli nic takiego nie uruchamiasz, odłącz je od sieci."},
	{ownAlert + "exposed|", urgNow, "Usuń przekierowanie portu w routerze i łącz się przez VPN."},
	{"newlogin|", urgSoon, "Jeśli to Ty, oznacz adres jako zaufany. Jeśli nie, zmień hasło."},
	{"hour|", urgSoon, "Sprawdź, czy to właściciel konta. Jeśli nie, zmień hasło."},
	{"outbad|", urgSoon, "Sprawdź, czy znasz ten program i czy ma powód się tam łączyć."},
	{"threat|", urgSoon, "Zobacz szczegóły w UniFi i sprawdź wskazane urządzenie."},
	{outflowKey, urgSoon, "Sprawdź, co to za ruch. Znany cel oznacz jako zaufany."},
	{ownAlert + "upload|", urgSoon, "Zobacz w Ruchu sieciowym, dokąd idą dane."},
	{ownAlert + "port|", urgSoon, "Jeśli port jest potrzebny, oznacz „Tak ma być”. Jeśli nie, zamknij go."},
	{ownAlert + "ports|", urgSoon, "Przejrzyj nowe porty w widoku Otwarte porty."},
	{ownAlert + "silent|", urgSoon, "Sprawdź, czy maszyna działa i czy agent jest uruchomiony."},
	{ownAlert + "backup|", urgSoon, "Sprawdź miejsce na dysku i prawa do folderu kopii."},
	{ownAlert + "devices|", urgSoon, "Przejrzyj nowe urządzenia w widoku Urządzenia."},
	{ownAlert + "cert|", urgSoon, "Odnów certyfikat, np. w Nginx Proxy Manager."},
	{ownAlert + "link|", urgSoon, "Sprawdź router i światełko łącza. Jeśli świeci na czerwono, zadzwoń do dostawcy."},
	{ownAlert + "linkok|", urgLater, "Nic nie trzeba robić. Gdy przerwy się powtarzają, pokaż ich listę dostawcy."},
	{ownAlert + "gone|", urgSoon, "Sprawdź zasilanie i kabel albo zasięg Wi-Fi tego urządzenia."},
	{ownAlert + "newcc|", urgSoon, "Sprawdź, czy to urządzenie było aktualizowane. Jeśli nie, odłącz je od internetu."},
	{ownAlert + "device|", urgLater, "Jeśli je znasz, potwierdź je w widoku Urządzenia."},
	{ownAlert + "agentupd|", urgLater, "Sprawdź tę maszynę, a potem wznów aktualizację."},
	{ownAlert + "weekly|", urgLater, "Portier spróbuje sam jeszcze raz. Zajrzyj, jeśli to się powtarza."},
}

// dress dopisuje do alarmu pilność, miejsce i co zrobić.
func (s *Store) dress(a *Alert) {
	a.Urg = max(urgLater, min(a.Sev, urgNow))
	for _, x := range alertTodo {
		if strings.HasPrefix(a.Key, x.prefix) {
			a.Todo = x.todo
			if a.Sev < urgNow { // krytyczny jest zawsze pilny
				a.Urg = x.urg
			}
			break
		}
	}
	p := strings.Split(strings.TrimPrefix(a.Key, ownAlert), "|")
	at := func(i int) string {
		if i < len(p) {
			return p[i]
		}
		return ""
	}
	device := func(ip string) string {
		if n, _, _ := s.book.Find(ip); n != "" && !strings.HasPrefix(n, "Sieć lokalna") {
			return n
		}
		return ip
	}
	switch p[0] {
	case "dockerctl", "exposed", "port", "ports", "agentupd", "silent", "outbad":
		a.Where = at(1)
	case "gone":
		if d, err := scanDevice(s.db.QueryRow(`SELECT `+devCols+` FROM devices WHERE mac=?`, at(1))); err == nil {
			a.Where = d.title()
		}
	case "outflow", "upload", "scan", "newcc":
		a.Where = device(at(1))
	case "inside":
		a.Where = device(a.IP)
	case "cert":
		a.Where = strings.TrimSuffix(at(1), ":443")
		if h := a.Where; h != "" {
			if _, err := netip.ParseAddr(h); err != nil && strings.HasPrefix(h, "[") {
				a.Where = strings.Trim(h, "[]")
			}
		}
		if a.Sev < urgNow && at(3) == "21" { // jest jeszcze czas na zwykłe odnowienie
			a.Urg = urgLater
		}
	case "leak":
		a.Where = at(1)
	case "guess", "marked", "newlogin", "hour", "threat":
		// kluczem jest adres gościa, więc maszynę zna tylko zdarzenie
		_ = s.db.QueryRow(`SELECT agent FROM events WHERE ip=? AND ts=? ORDER BY id DESC LIMIT 1`, a.IP, a.Ts).Scan(&a.Where)
	}
}

func byUrgency(l []Alert) {
	sort.SliceStable(l, func(a, b int) bool {
		if l[a].Urg != l[b].Urg {
			return l[a].Urg > l[b].Urg
		}
		return l[a].Ts > l[b].Ts
	})
}

// splitKey: części klucza alarmu, po których można znaleźć maszynę lub urządzenie.
func splitKey(key string) []string {
	return strings.Split(strings.TrimPrefix(key, ownAlert), "|")
}
