package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"portier/internal/proto"
	"strings"
)

func listening(dir, pr string) (out []sock, err error) {
	read := false
	for _, f := range []string{pr, pr + "6"} {
		l, e := readTCP(dir + "/net/" + f)
		if e != nil {
			err = e
			continue
		}
		read = true
		for _, k := range l {
			if (pr == "tcp" && k.state == "0A") || (pr == "udp" && k.state == "07" && k.rport == 0) {
				out = append(out, k)
			}
		}
	}
	if read {
		err = nil
	}
	return out, err
}

// ports: na czym słucha sama maszyna. Port wewnątrz kontenera nie jest widoczny
// z sieci, więc liczy się dopiero ten, który Docker wystawia na hoście. Listę
// wystawionych bierzemy z plików Dockera, bo bez docker-proxy żaden program na
// nich nie słucha: ruch przekazują reguły zapory.
func (s *system) ports() ([]proto.Listen, error) {
	host := "/proc/1"
	hostNS, err := os.Readlink(host + "/ns/net")
	if err != nil {
		host = "/proc/self"
		if hostNS, err = os.Readlink(host + "/ns/net"); err != nil {
			return nil, errors.New("brak dostępu do /proc")
		}
	}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	s.scanProcs(dirs)
	inside := map[string]string{} // kontener → proces w jego sieci
	for _, d := range dirs {
		if ns, err := os.Readlink(d + "/ns/net"); err == nil && ns != hostNS {
			if c := s.container(d); c != "" {
				inside[c] = d
			}
		}
	}
	var raw []rawPort
	mapped := map[string]bool{}
	for _, p := range s.a.published {
		l := proto.Listen{Proto: p.proto, Port: p.port, Container: p.container, Inner: p.inner}
		if d := inside[p.container]; d != "" {
			socks, _ := listening(d, p.proto)
			for _, k := range socks {
				if i, ok := s.procs[k.inode]; ok && k.lport == p.inner {
					l.Proc = i.name
					if i.container != "" { // sieć może być wspólna, a port należeć do sąsiada
						l.Container = i.container
					}
				}
			}
		}
		ip, err := netip.ParseAddr(p.addr)
		if err != nil {
			ip = netip.IPv4Unspecified()
		}
		raw = append(raw, rawPort{l, ip, true})
		mapped[fmt.Sprint(p.proto, p.port)] = true
	}
	for _, pr := range []string{"tcp", "udp"} {
		socks, err := listening(host, pr)
		if err != nil && pr == "tcp" {
			return nil, err
		}
		for _, k := range socks {
			i := s.procs[k.inode]
			if mapped[fmt.Sprint(pr, k.lport)] && (i.name == "docker-proxy" || i.name == "dockerd" || i.name == "") {
				continue
			}
			// gniazda jądra (np. WireGuard) nie mają numeru
			raw = append(raw, rawPort{proto.Listen{Proto: pr, Port: k.lport, Proc: i.name, Container: i.container}, k.lip, k.inode == "0"})
		}
	}
	low := 32768
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		fmt.Sscan(strings.TrimSpace(string(b)), &low)
	}
	return mergePorts(raw, low), nil
}
