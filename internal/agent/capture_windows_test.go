package agent

import (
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
