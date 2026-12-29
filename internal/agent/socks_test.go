package agent

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Agent musi rozpoznać program po samym porcie UDP, bo system nie mówi, z kim on rozmawia.
func TestSocks(t *testing.T) {
	c, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := c.LocalAddr().(*net.UDPAddr).Port
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := testSystem()
	name := ""
	for _, k := range s.socks() {
		if k.Port == port {
			name = k.Proc
		}
	}
	// Linux skraca nazwę procesu do 15 znaków
	if name == "" || !strings.HasPrefix(filepath.Base(exe), name) {
		t.Fatalf("port %d: program %q, ma być %q", port, name, filepath.Base(exe))
	}
	found := false
	for k, p := range s.paths() {
		found = found || strings.HasSuffix(k, name) && strings.EqualFold(filepath.Base(p), filepath.Base(exe))
	}
	if !found {
		t.Fatal("brak ścieżki programu")
	}
}
