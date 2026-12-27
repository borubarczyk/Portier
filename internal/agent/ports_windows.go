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
