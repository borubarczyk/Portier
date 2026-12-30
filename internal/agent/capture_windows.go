package agent

import (
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"portier/internal/proto"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows nie pozwala podglądać pakietów bez sterownika, ale jądro samo
// zapisuje, ile danych wysłał i odebrał każdy proces (ETW, dostawca
// Microsoft-Windows-Kernel-Network). Czytamy tylko te liczby: treści tam nie ma.

const etwSession = "PortierAgentNet"

var kernelNetwork = windows.GUID{Data1: 0x7dd42a49, Data2: 0x5329, Data3: 0x4832, Data4: [8]byte{0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}}

var (
	advapi           = windows.NewLazySystemDLL("advapi32.dll")
	procStartTrace   = advapi.NewProc("StartTraceW")
	procControlTrace = advapi.NewProc("ControlTraceW")
	procEnableTrace  = advapi.NewProc("EnableTraceEx2")
	procOpenTrace    = advapi.NewProc("OpenTraceW")
	procProcessTrace = advapi.NewProc("ProcessTrace")
	procCloseTrace   = advapi.NewProc("CloseTrace")
)

// EVENT_TRACE_PROPERTIES z miejscem na nazwę sesji
type traceProps struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
	BufferKB          uint32
	MinBuffers        uint32
	MaxBuffers        uint32
	MaxFile           uint32
	LogFileMode       uint32
	FlushTimer        uint32
	EnableFlags       uint32
	AgeLimit          int32
	NumberOfBuffers   uint32
	FreeBuffers       uint32
	EventsLost        uint32
	BuffersWritten    uint32
	LogBuffersLost    uint32
	RealTimeLost      uint32
	LoggerThread      uintptr
	LogFileNameOffset uint32
	LoggerNameOffset  uint32
	Name              [128]uint16
}

// EVENT_TRACE_LOGFILEW; pola, których nie używamy, są tylko odstępem
type traceLogfile struct {
	LogFileName *uint16
	LoggerName  *uint16
	CurrentTime int64
	BuffersRead uint32
	Mode        uint32
	_           [88 + 280]byte
	BufferCB    uintptr
	BufferSize  uint32
	Filled      uint32
	EventsLost  uint32
	_           uint32
	RecordCB    uintptr
	IsKernel    uint32
	_           uint32
	Context     uintptr
}

// EVENT_RECORD
type traceEvent struct {
	Size, HeaderType, Flags, Property uint16
	ThreadID, ProcessID               uint32
	TimeStamp                         int64
	Provider                          windows.GUID
	ID                                uint16
	Version, Channel, Level, Opcode   uint8
	Task                              uint16
	Keyword                           uint64
	ProcessorTime                     uint64
	Activity                          windows.GUID
	BufferContext                     uint32
	ExtendedCount                     uint16
	DataLen                           uint16
	Extended                          unsafe.Pointer
	Data                              unsafe.Pointer
	UserContext                       unsafe.Pointer
}

func newProps() *traceProps {
	p := &traceProps{ClientContext: 1, Flags: 0x20000, BufferKB: 64, MinBuffers: 8, MaxBuffers: 64, LogFileMode: 0x100, FlushTimer: 1}
	p.BufferSize = uint32(unsafe.Sizeof(*p))
	p.LoggerNameOffset = uint32(unsafe.Offsetof(p.Name))
	return p
}

func (m *Meter) run() {
	if proto.Env("PORTIER_NET", "") == "off" {
		return
	}
	last := ""
	for {
		err := m.trace()
		m.mu.Lock()
		m.iface = "" // bez pomiaru panel ma nie pokazywać tej maszyny jako punktu pomiaru
		m.mu.Unlock()
		if err.Error() != last {
			last = err.Error()
			log.Println("Pomiar ruchu:", err)
		}
		time.Sleep(30 * time.Second)
	}
}

// etwMeter: ProcessTrace nie przekazuje kontekstu przez Go, a miernik jest jeden.
var etwMeter *Meter

var etwCallback = windows.NewCallback(func(e *traceEvent) uintptr {
	if m := etwMeter; m != nil && e.Data != nil && e.DataLen >= 20 && e.Provider == kernelNetwork {
		m.kernelEvent(e.ID, unsafe.Slice((*byte)(e.Data), int(e.DataLen)))
	}
	return 0
})

func (m *Meter) trace() error {
	name, err := windows.UTF16PtrFromString(etwSession)
	if err != nil {
		return err
	}
	stop := func() {
		p := newProps()
		_, _, _ = procControlTrace.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(p)), 1)
	}
	stop() // sesja przeżywa nagłe zamknięcie agenta
	var session uint64
	p := newProps()
	if r, _, _ := procStartTrace.Call(uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(p))); r != 0 {
		if windows.Errno(r) == windows.ERROR_ACCESS_DENIED {
			return fmt.Errorf("brak uprawnień, agent musi działać jako administrator lub SYSTEM")
		}
		return fmt.Errorf("sesja ETW: %w", windows.Errno(r))
	}
	defer stop()
	// 0x10 to IPv4, 0x20 to IPv6
	if r, _, _ := procEnableTrace.Call(uintptr(session), uintptr(unsafe.Pointer(&kernelNetwork)), 1, 5, 0x30, 0, 0, 0); r != 0 {
		return fmt.Errorf("dostawca ETW: %w", windows.Errno(r))
	}
	f := &traceLogfile{LoggerName: name, Mode: 0x100 | 0x10000000, RecordCB: etwCallback}
	h, _, err := procOpenTrace.Call(uintptr(unsafe.Pointer(f)))
	if uint64(h) == 1<<64-1 {
		return fmt.Errorf("odczyt ETW: %w", err)
	}
	defer func() { _, _, _ = procCloseTrace.Call(h) }()
	etwMeter = m
	m.mu.Lock()
	m.iface, m.err, m.since = "Windows", "", time.Now()
	m.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	handle := uint64(h)
	r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&handle)), 1, 0, 0) // wraca dopiero po zamknięciu sesji
	return fmt.Errorf("sesja ETW zakończona (%d)", r)
}

// kernelEvent: numer zdarzenia mówi, czy to TCP czy UDP i w którą stronę.
func (m *Meter) kernelEvent(id uint16, b []byte) {
	var send, v6, open, accept bool
	var pr uint8 = 6
	switch id {
	case 10:
		send = true
	case 11:
	case 12:
		open = true
	case 15:
		accept = true
	case 28:
		open, v6 = true, true
	case 31:
		accept, v6 = true, true
	case 26:
		send, v6 = true, true
	case 27:
		v6 = true
	case 42:
		send, pr = true, 17
	case 43:
		pr = 17
	case 58:
		send, v6, pr = true, true, 17
	case 59:
		v6, pr = true, 17
	default:
		return
	}
	n := 4
	if v6 {
		n = 16
	}
	if len(b) < 8+2*n+4 {
		return
	}
	pid, size := binary.LittleEndian.Uint32(b), int64(binary.LittleEndian.Uint32(b[4:]))
	a, _ := netip.AddrFromSlice(b[8 : 8+n])
	c, _ := netip.AddrFromSlice(b[8+n : 8+2*n])
	ap, cp := binary.BigEndian.Uint16(b[8+2*n:]), binary.BigEndian.Uint16(b[10+2*n:])
	a, c = a.Unmap(), c.Unmap()
	if !open && !accept && (size <= 0 || size > 1<<30) || a.IsLoopback() || c.IsLoopback() || a.IsMulticast() || c.IsMulticast() || a.IsUnspecified() || c.IsUnspecified() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// opis zdarzenia nazywa je „cel” i „źródło”, ale przy odbiorze bywa różnie, więc decyduje, który adres jest nasz
	remote, rp, local, lp := a, ap, c, cp
	if m.own[a] {
		if m.own[c] {
			return // rozmowa maszyny z samą sobą
		}
		remote, rp, local, lp = c, cp, a, ap
	}
	if open || accept { // nawiązanie połączenia: tylko kierunek, bez danych
		l, r := netip.AddrPortFrom(local, lp), netip.AddrPortFrom(remote, rp)
		if !m.own[local] {
			return
		}
		if open {
			m.learn(l, r)
		} else {
			m.learn(r, l)
		}
		if d := m.dirs[keyOf(l, r)]; d != nil {
			d.talk = true
		}
		return
	}
	if send {
		m.count(local, remote, lp, rp, pr, size, pid)
	} else {
		m.count(remote, local, rp, lp, pr, size, pid)
	}
}

func pidNames() map[uint32]string { return processNames() }
