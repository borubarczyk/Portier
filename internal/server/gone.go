package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"
)

// Pilnowane urządzenia: alarm, gdy NAS, kamera albo drukarka znika z sieci.

const (
	goneAfter = 10 * time.Minute
	goneFresh = 3 * time.Minute // ktoś inny był widziany niedawno, więc lista urządzeń jest aktualna
)

// Typowe porty NAS-ów, kamer, drukarek i komputerów. Odmowa też znaczy, że urządzenie działa.
var knockPorts = []string{"80", "443", "445", "22", "554", "9100", "8080", "53"}

func knock(ctx context.Context, ip string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ch := make(chan bool, len(knockPorts))
	for _, p := range knockPorts {
		go func() {
			_, ok := reach(ctx, net.JoinHostPort(ip, p), 2*time.Second)
			ch <- ok
		}()
	}
	for range knockPorts {
		if <-ch {
			return true
		}
	}
	return false
}

// goneDevices sprawdza pilnowane urządzenia. alive jest osobno, żeby dało się to przetestować.
func (s *Store) goneDevices(now time.Time, alive func(ip string) bool) error {
	l, err := s.Devices()
	if err != nil {
		return err
	}
	ms, newest := now.UnixMilli(), int64(0)
	for _, d := range l {
		newest = max(newest, d.Last)
	}
	for _, d := range l {
		if !d.Watch {
			continue
		}
		pre := ownAlert + "gone|" + d.MAC + "|"
		if ms-d.Last < goneAfter.Milliseconds() {
			if _, err := s.db.Exec(`UPDATE alerts SET ack=1,ack_ts=? WHERE ack=0 AND key LIKE ? ESCAPE '\'`, ms, likePrefix(pre)); err != nil {
				return err
			}
			continue
		}
		if a, err := netip.ParseAddr(d.IP); err == nil && a.IsPrivate() && alive(d.IP) {
			if _, err := s.db.Exec(`UPDATE devices SET last=? WHERE mac=?`, ms, d.MAC); err != nil {
				return err
			}
			continue
		}
		if ms-newest > goneFresh.Milliseconds() {
			continue // nikogo nie widać, więc to raczej UniFi albo agent milczy
		}
		s.raise(&Alert{Ts: ms, Key: fmt.Sprintf("%s%d", pre, d.Last), IP: d.IP, Sev: 2, Title: "Urządzenie zniknęło z sieci",
			Text: fmt.Sprintf("%s (%s) ostatnio widziano %s. Nie odpowiada też na próbę połączenia.", d.title(), orHost(d.IP, d.MAC), time.UnixMilli(d.Last).Format("02.01 o 15:04"))})
	}
	return nil
}

func (s *Store) goneOrLog(ctx context.Context, now time.Time) {
	if err := s.goneDevices(now, func(ip string) bool { return knock(ctx, ip) }); err != nil {
		log.Println("pilnowane urządzenia:", err)
	}
}

func (s *Store) WatchDevice(mac string, on bool) error {
	mac = cleanMAC(mac)
	s.devMu.Lock()
	defer s.devMu.Unlock()
	if _, err := s.db.Exec(`UPDATE devices SET watch=? WHERE mac=?`, on, mac); err != nil {
		return err
	}
	if on {
		return nil
	}
	_, err := s.db.Exec(`UPDATE alerts SET ack=1,ack_ts=? WHERE ack=0 AND key LIKE ? ESCAPE '\'`, time.Now().UnixMilli(), likePrefix(ownAlert+"gone|"+mac+"|"))
	return err
}
