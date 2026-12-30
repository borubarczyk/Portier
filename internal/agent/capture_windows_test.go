package agent

import (
	"encoding/binary"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestTraceLayout(t *testing.T) {
	if unsafe.Sizeof(traceLogfile{}) != 448 || unsafe.Offsetof(traceLogfile{}.RecordCB) != 424 || unsafe.Offsetof(traceProps{}.Name) != 120 || unsafe.Offsetof(traceEvent{}.Data) != 96 {
		t.Fatal(unsafe.Sizeof(traceLogfile{}), unsafe.Offsetof(traceLogfile{}.RecordCB), unsafe.Offsetof(traceProps{}.Name), unsafe.Offsetof(traceEvent{}.Data))
	}
}

// Prawdziwe pobieranie: licznik jądra ma się zgadzać z tym, co przyszło, i wskazać ten program.
func TestKernelMeter(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") == "" {
		t.Skip("potrzebne prawa administratora i internet")
	}
	m := NewMeter()
	m.setOwn(localIPs())
	go m.run()
	for i := 0; ; i++ {
		m.mu.Lock()
		ok := m.iface != ""
		m.mu.Unlock()
		if ok {
			break
		}
		if i > 100 {
			t.Fatal("sesja ETW nie wystartowała")
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(2 * time.Second)
	m.sample(time.Now())
	tr := &http.Transport{DisableCompression: true}
	r, err := (&http.Client{Transport: tr, Timeout: time.Minute}).Get("https://proxy.golang.org/golang.org/x/text/@v/v0.14.0.zip")
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, r.Body)
	r.Body.Close()
	tr.CloseIdleConnections()
	if err != nil || r.StatusCode != 200 || n < 1<<20 {
		t.Fatal(err, r.Status, n)
	}
	time.Sleep(3 * time.Second)
	s := m.sample(time.Now())
	exe, _ := os.Executable()
	want := strings.TrimSuffix(filepath.Base(exe), ".exe")
	var down int64
	for _, f := range s.Flows {
		if f.Port == 443 && strings.EqualFold(f.Proc, want) {
			down += f.Down
			if f.Local == 0 || f.Served {
				t.Errorf("%+v", f)
			}
		}
	}
	t.Logf("pobrano %d, licznik jądra %d, przepływów %d, razem %d/%d", n, down, len(s.Flows), s.Down, s.Up)
	if down < n*95/100 || down > n*115/100 {
		for _, f := range s.Flows {
			t.Logf("%+v", f)
		}
		t.Fatal("licznik nie zgadza się z pobranymi danymi")
	}
}

// Zdarzenia jądra bez flag TCP: kierunek mówi „połączono” (12) i „przyjęto” (15).
func TestKernelDirection(t *testing.T) {
	m := NewMeter()
	m.iface = "Windows"
	m.setOwn([]string{"192.168.1.50"})
	ev := func(remote byte, rp, lp uint16, size uint32) []byte {
		b := binary.LittleEndian.AppendUint32(nil, 4)
		b = binary.LittleEndian.AppendUint32(b, size)
		b = append(b, 192, 168, 1, remote, 192, 168, 1, 50)
		return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, rp), lp)
	}
	m.kernelEvent(12, ev(8, 10051, 1137, 0)) // my zaczynamy, z niskiego portu
	m.kernelEvent(10, ev(8, 10051, 1137, 300))
	m.kernelEvent(15, ev(9, 1200, 8443, 0)) // ktoś zaczyna u nas
	m.kernelEvent(11, ev(9, 1200, 8443, 200))
	for _, f := range m.sample(time.Now()).Flows {
		if !f.Sure || f.Out == "192.168.1.8" && (f.Port != 10051 || f.Up != 300) || f.Out == "192.168.1.50" && (f.In != "192.168.1.9" || f.Port != 8443 || f.Up != 200) {
			t.Fatalf("%+v", f)
		}
	}
}
