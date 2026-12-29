package agent

import (
	"encoding/binary"
	"net/netip"
	"portier/internal/proto"

	"golang.org/x/sys/windows"
)

// parseTable czyta tabelę systemu. Układ wiersza jest stały dla każdego rodzaju.
func parseTable(b []byte, size, addr, alen, port, pid, state int, pr string, names map[uint32]string) (out []rawPort) {
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n && 4+(i+1)*size <= len(b); i++ {
		r := b[4+i*size:]
		if state >= 0 && binary.LittleEndian.Uint32(r[state:]) != 2 { // 2 = LISTEN
			continue
		}
		ip, _ := netip.AddrFromSlice(r[addr : addr+alen])
		l := proto.Listen{Proto: pr, Port: int(binary.BigEndian.Uint16(r[port:])), Proc: names[binary.LittleEndian.Uint32(r[pid:])]}
		out = append(out, rawPort{Listen: l, ip: ip})
	}
	return out
}

func (s *system) ports() ([]proto.Listen, error) {
	names := processNames()
	t, err := tcpTable(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	raw := parseTable(t, 24, 4, 4, 8, 20, 0, "tcp", names)
	if t, err := tcpTable(windows.AF_INET6); err == nil {
		raw = append(raw, parseTable(t, 56, 0, 16, 20, 52, 48, "tcp", names)...)
	}
	// 1 = UDP_TABLE_OWNER_PID
	if t, err := ipTable(procUDP, windows.AF_INET, 1); err == nil {
		raw = append(raw, parseTable(t, 12, 0, 4, 4, 8, -1, "udp", names)...)
	}
	if t, err := ipTable(procUDP, windows.AF_INET6, 1); err == nil {
		raw = append(raw, parseTable(t, 28, 0, 16, 20, 24, -1, "udp", names)...)
	}
	return mergePorts(raw, 49152), nil
}

func (s *system) socks() (out []proto.Sock) {
	names := processNames()
	for _, x := range []struct{ family, size, addr, alen, port, pid int }{{windows.AF_INET, 12, 0, 4, 4, 8}, {windows.AF_INET6, 28, 0, 16, 20, 24}} {
		t, err := ipTable(procUDP, uint32(x.family), 1)
		if err != nil {
			continue
		}
		for _, r := range parseTable(t, x.size, x.addr, x.alen, x.port, x.pid, -1, "udp", names) {
			if r.Proc != "" && !r.ip.IsLoopback() {
				out = append(out, proto.Sock{Port: r.Port, Proc: r.Proc})
			}
		}
	}
	return uniqueSocks(out)
}

// paths: pliki uruchomionych programów. O części usług system nie mówi nic nawet administratorowi.
func (s *system) paths() map[string]string {
	out := map[string]string{}
	for pid, name := range processNames() {
		if out[name] != "" || pid == 0 || len(out) >= 500 {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			continue
		}
		buf := make([]uint16, 1024)
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
			out[name] = windows.UTF16ToString(buf[:n])
		}
		_ = windows.CloseHandle(h)
	}
	return out
}
