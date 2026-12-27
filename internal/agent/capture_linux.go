package agent

import (
	"fmt"
	"log"
	"net"
	"os"
	"portier/internal/proto"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// defaultIface: karta, przez którą idzie trasa do internetu.
func defaultIface() string {
	b, _ := os.ReadFile("/proc/net/route")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 7 && f[1] == "00000000" && f[7] == "00000000" {
			return f[0]
		}
	}
	return ""
}

// run słucha na wybranej karcie. Podana w PORTIER_NET działa w trybie
// nasłuchu wszystkiego, co przyda się na porcie lustrzanym przełącznika.
func (m *Meter) run() {
	want := proto.Env("PORTIER_NET", "")
	if want == "off" {
		return
	}
	last := ""
	for {
		name := want
		if name == "" {
			name = defaultIface()
		}
		err := fmt.Errorf("nie znaleziono karty sieciowej, ustaw PORTIER_NET")
		if name != "" {
			err = m.listen(name, want != "")
		}
		m.mu.Lock()
		m.err = "pomiar ruchu: " + err.Error()
		m.mu.Unlock()
		if err.Error() != last {
			last = err.Error()
			log.Println("Pomiar ruchu:", err)
		}
		time.Sleep(15 * time.Second)
	}
}

func (m *Meter) listen(name string, all bool) error {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	const proto = unix.ETH_P_ALL<<8&0xff00 | unix.ETH_P_ALL>>8
	// SOCK_DGRAM: jądro zdejmuje nagłówek Ethernet, zostaje sam pakiet IP
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return fmt.Errorf("brak uprawnień do podglądu pakietów: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: ifc.Index}); err != nil {
		return err
	}
	if all {
		if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &unix.PacketMreq{Ifindex: int32(ifc.Index), Type: unix.PACKET_MR_PROMISC}); err != nil {
			return err
		}
	}
	// większy bufor na nagłe skoki ruchu; odmowa nie jest błędem
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	m.mu.Lock()
	m.iface, m.err, m.since = name, "", time.Now()
	m.mu.Unlock()
	log.Println("Pomiar ruchu na karcie", name)
	buf := make([]byte, 2048)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		m.packet(buf[:n])
	}
}
