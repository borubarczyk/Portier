package agent

import (
	"os"
	"path/filepath"
	"portier/internal/proto"
	"strings"
	"testing"
)

func TestQBittorrentLog(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "jan", "qBittorrent", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "qbittorrent.log")
	write := func(s string) {
		t.Helper()
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	a := &Agent{backfill: 1 << 20, tails: map[string]*tail{}, state: map[string]int64{}, off: map[string]bool{}}
	read := func() (out []string) {
		p := &proto.Payload{}
		a.collect(p)
		for _, b := range p.Batches {
			for _, l := range b.Lines {
				out = append(out, l.S)
			}
		}
		for _, x := range a.tails {
			x.off = x.next
		}
		return out
	}
	const head = "(N) 2026-12-27T08:17:00 - "
	write(head + "Added new torrent. Torrent: \"tajne\"\n" + head + "WebAPI login success. IP: 203.0.113.9\n")
	a.qbittorrent("qBittorrent", filepath.Join(home, "*"), "/qBittorrent/logs")
	if l := read(); len(l) != 1 || !strings.Contains(l[0], "203.0.113.9") {
		t.Fatalf("%q", l)
	}
	// program przenosi pełny log do kopii i zaczyna nowy
	if err := os.Rename(log, log+".bak"); err != nil {
		t.Fatal(err)
	}
	write(head + "WebAPI login success. IP: 203.0.113.10\n")
	read()
	if l := read(); len(l) != 1 || !strings.Contains(l[0], "203.0.113.10") {
		t.Fatalf("po rotacji %q", l)
	}
	// dowiązanie do cudzego pliku nie przejdzie
	evil := filepath.Join(home, "zly", "qBittorrent", "logs")
	if err := os.MkdirAll(evil, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(log+".bak", filepath.Join(evil, "qbittorrent.log")); err != nil {
		t.Skip(err)
	}
	a.qbittorrent("qBittorrent", filepath.Join(home, "zly"), "/qBittorrent/logs")
	if len(a.tails) != 1 {
		t.Fatal("otwarto dowiązanie")
	}
}
