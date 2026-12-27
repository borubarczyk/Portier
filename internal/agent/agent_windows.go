package agent

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"portier/internal/proto"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const osName = "windows"

func defaultState() string {
	return filepath.Join(os.Getenv("ProgramData"), "Portier", "state.json")
}

func (a *Agent) discoverSystem() {
	a.glob("file", "", `C:\nginx\logs\*access*.log`)
	for _, home := range []string{`C:\Users\*`, `C:\Windows\System32\config\systemprofile`} { // agent działa jako SYSTEM, a program zwykle na koncie człowieka
		a.qbittorrent("Panel qBittorrent", home, `\AppData\Local\qBittorrent\logs`)
	}
}

type system struct {
	a    *Agent
	last time.Time
}

func newSystem(a *Agent) *system { return &system{a: a} }

var winLogs = []struct{ channel, name, filter string }{
	{"Security", "Windows: nieudane logowania", "EventID=4625"},
	{"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "Windows: sesje RDP", "(EventID=21 or EventID=24 or EventID=25)"},
	{"OpenSSH/Operational", "Windows: SSH", "EventID=4"},
	{"Application", "Windows: logowania VNC", "Provider[@Name='tvnserver' or @Name='UltraVNC' or @Name='VNC Server']"}, // TightVNC, UltraVNC, RealVNC
}

var (
	reWinEvent = regexp.MustCompile(`(?s)<Event .*?</Event>`)
	reRecord   = regexp.MustCompile(`<EventRecordID>(\d+)</EventRecordID>`)
)

// logs pyta Dziennik zdarzeń o wpisy nowsze niż ostatnio wysłane.
func (s *system) logs() ([]proto.Batch, func(), bool) {
	none := func() {}
	if time.Since(s.last) < 2*time.Second {
		return nil, none, false
	}
	s.last = time.Now()
	var out []proto.Batch
	commits := map[string]string{}
	more := false
	for _, l := range winLogs {
		q := "*[System[" + l.filter + " and TimeCreated[timediff(@SystemTime) <= 604800000]]]"
		if c := s.a.cursors[l.channel]; c != "" {
			q = "*[System[" + l.filter + " and EventRecordID>" + c + "]]"
		}
		cmd := exec.Command("wevtutil", "qe", l.channel, "/q:"+q, "/f:XML", "/c:500", "/uni:true")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		b, err := cmd.Output()
		if err != nil { // np. brak OpenSSH na tym serwerze
			continue
		}
		ev := reWinEvent.FindAllString(fromUTF16(b), -1)
		if len(ev) == 0 {
			continue
		}
		batch := proto.Batch{Source: "winevent", Name: l.name}
		for _, e := range ev {
			batch.Lines = append(batch.Lines, proto.Line{S: e})
		}
		if m := reRecord.FindStringSubmatch(ev[len(ev)-1]); m != nil {
			commits[l.channel] = m[1]
		}
		more = more || len(ev) == 500
		out = append(out, batch)
	}
	if more {
		s.last = time.Time{}
	}
	return out, func() {
		for k, v := range commits {
			s.a.cursors[k] = v
		}
	}, more
}

// fromUTF16 chroni polskie znaki w nazwach kont.
func fromUTF16(b []byte) string {
	if len(b) < 2 || (b[1] != 0 && !(b[0] == 0xFF && b[1] == 0xFE)) {
		return string(b)
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return string(utf16.Decode(u))
}

var (
	iphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")
	procTCP  = iphlpapi.NewProc("GetExtendedTcpTable")
	procUDP  = iphlpapi.NewProc("GetExtendedUdpTable")
)

// 5 = TCP_TABLE_OWNER_PID_ALL
func tcpTable(family uint32) ([]byte, error) { return ipTable(procTCP, family, 5) }

func ipTable(proc *windows.LazyProc, family, class uint32) ([]byte, error) {
	size := uint32(1 << 16)
	for i := 0; i < 5; i++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
		if r == 0 {
			return buf, nil
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, fmt.Errorf("%s: %d", proc.Name, r)
		}
		size += 4096
	}
	return nil, fmt.Errorf("%s: tabela rośnie zbyt szybko", proc.Name)
}

func (s *system) conns() ([]proto.Conn, error) {
	type row struct {
		state, pid   uint32
		rip          netip.Addr
		lport, rport int
	}
	var rows []row
	port := func(b []byte) int { return int(binary.BigEndian.Uint16(b)) }
	t4, err := tcpTable(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	n := int(binary.LittleEndian.Uint32(t4))
	for i := 0; i < n && 4+(i+1)*24 <= len(t4); i++ {
		r := t4[4+i*24:]
		a, _ := netip.AddrFromSlice(r[12:16])
		rows = append(rows, row{binary.LittleEndian.Uint32(r), binary.LittleEndian.Uint32(r[20:]), a, port(r[8:]), port(r[16:])})
	}
	if t6, err := tcpTable(windows.AF_INET6); err == nil {
		n := int(binary.LittleEndian.Uint32(t6))
		for i := 0; i < n && 4+(i+1)*56 <= len(t6); i++ {
			r := t6[4+i*56:]
			a, _ := netip.AddrFromSlice(r[24:40])
			rows = append(rows, row{binary.LittleEndian.Uint32(r[48:]), binary.LittleEndian.Uint32(r[52:]), a.Unmap(), port(r[20:]), port(r[44:])})
		}
	}
	names := processNames()
	listen := map[int]bool{}
	for _, r := range rows {
		if r.state == 2 {
			listen[r.lport] = true
		}
	}
	var out []proto.Conn
	for _, r := range rows {
		if r.state != 5 || r.rip.IsLoopback() || r.rip.IsUnspecified() {
			continue
		}
		name := names[r.pid]
		if name == "" {
			name = "PID " + strconv.Itoa(int(r.pid))
		}
		if strings.HasPrefix(strings.ToLower(name), "portier") {
			continue
		}
		c := proto.Conn{Dir: "out", Proc: name, IP: r.rip.String(), Port: r.rport, Open: 1}
		if listen[r.lport] {
			c.Dir, c.Port = "in", r.lport
		}
		out = append(out, c)
	}
	return out, nil
}

func processNames() map[uint32]string {
	out := map[uint32]string{}
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(h)
	e := windows.ProcessEntry32{}
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		out[e.ProcessID] = strings.TrimSuffix(windows.UTF16ToString(e.ExeFile[:]), ".exe")
	}
	return out
}

// Na Windows urządzeń szuka UniFi albo agent na Linuksie.
func neighbours() []proto.Neigh { return nil }
