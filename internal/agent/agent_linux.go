package agent

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"portier/internal/proto"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const osName = "linux"

func defaultState() string { return "/var/lib/portier-agent/state.json" }

func (a *Agent) authFile() string {
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if st, err := os.Stat(a.root + p); err == nil && time.Since(st.ModTime()) < 7*24*time.Hour {
			return a.root + p
		}
	}
	return ""
}

func (a *Agent) discoverSystem() {
	if p := a.authFile(); p != "" {
		a.add(source{kind: "auth", name: "Logowania systemowe", path: p, want: reAuthLine})
	}
	for _, p := range []string{"/var/log/nginx/*access*.log", "/var/log/apache2/*access*.log", "/var/log/httpd/*access*log", "/var/log/caddy/*.log", "/var/log/traefik/*access*.log"} {
		a.glob("file", "", a.root+p)
	}
	for _, home := range []string{"/home/*", "/root", "/var/lib/qbittorrent*"} {
		a.qbittorrent("Panel qBittorrent", a.root+home, "/.local/share/qBittorrent/logs", "/.local/share/data/qBittorrent/logs", "/qBittorrent/data/logs", "/.var/app/org.qbittorrent.qBittorrent/data/qBittorrent/logs")
	}
}

// W auth.log są też CRON i systemd-logind, które nic nie mówią o logowaniach.
var reAuthLine = regexp.MustCompile(`\s(?:\S*/)?(?:sshd[\w-]*|sudo)(?:\[\d+\])?:`)

type system struct {
	a     *Agent
	lines chan journalLine
	procs map[string]procInfo // inode → proces
	files map[string]string   // program → plik, zbierane od ostatniego odczytu
}

type journalLine struct {
	cursor string
	line   proto.Line
}

type procInfo struct{ name, container, path string }

func newSystem(a *Agent) *system {
	s := &system{a: a, lines: make(chan journalLine, 5000), procs: map[string]procInfo{}, files: map[string]string{}}
	go s.journal()
	return s
}

// journal czyta logowania z systemd tam, gdzie nie ma już pliku auth.log.
func (s *system) journal() {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return
	}
	cur := s.a.cursors["journal"]
	for {
		if s.a.authFile() != "" {
			time.Sleep(time.Minute)
			continue
		}
		args := []string{"-f", "-o", "json", "--no-pager"}
		if s.a.root != "" {
			dir := s.a.root + "/var/log/journal"
			if _, err := os.Stat(dir); err != nil {
				dir = s.a.root + "/run/log/journal"
			}
			args = append(args, "-D", dir)
		}
		if cur != "" {
			args = append(args, "--after-cursor", cur)
		} else {
			args = append(args, "--since", "-7d", "-n", "20000")
		}
		for _, t := range []string{"sshd", "sshd-session", "sshd-auth", "sudo"} {
			args = append(args, "-t", t)
		}
		c := exec.Command("journalctl", args...)
		out, err := c.StdoutPipe()
		if err != nil || c.Start() != nil {
			return
		}
		sc := bufio.NewScanner(out)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var j struct {
				Cursor string `json:"__CURSOR"`
				TS     string `json:"__REALTIME_TIMESTAMP"`
				ID     string `json:"SYSLOG_IDENTIFIER"`
				PID    string `json:"_PID"`
				Host   string `json:"_HOSTNAME"`
				Msg    any    `json:"MESSAGE"`
			}
			if json.Unmarshal(sc.Bytes(), &j) != nil {
				continue
			}
			msg := ""
			switch m := j.Msg.(type) {
			case string:
				msg = m
			case []any: // journald oddaje tak treść z nietypowymi bajtami
				b := make([]byte, 0, len(m))
				for _, x := range m {
					if f, ok := x.(float64); ok {
						b = append(b, byte(f))
					}
				}
				msg = string(b)
			}
			us, _ := strconv.ParseInt(j.TS, 10, 64)
			t := us / 1000
			msg = strings.ReplaceAll(msg, "\n", " ")
			s.lines <- journalLine{j.Cursor, proto.Line{T: t, S: fmt.Sprintf("%s %s %s[%s]: %s", time.UnixMilli(t).UTC().Format(time.RFC3339), proto.OrHost(j.Host, "host"), j.ID, j.PID, msg)}}
			cur = j.Cursor
		}
		c.Wait()
		time.Sleep(10 * time.Second)
	}
}

var pendingJournal []journalLine

func (s *system) logs() ([]proto.Batch, func(), bool) {
	for len(pendingJournal) < 2000 {
		select {
		case l := <-s.lines:
			pendingJournal = append(pendingJournal, l)
			continue
		default:
		}
		break
	}
	if len(pendingJournal) == 0 {
		return nil, func() {}, false
	}
	b := proto.Batch{Source: "auth", Name: "Logowania systemowe"}
	for _, l := range pendingJournal {
		b.Lines = append(b.Lines, l.line)
	}
	n := len(pendingJournal)
	last := pendingJournal[n-1].cursor
	return []proto.Batch{b}, func() {
		s.a.cursors["journal"] = last
		pendingJournal = nil
	}, n >= 2000
}

type sock struct {
	lip, rip     netip.Addr
	lport, rport int
	state, inode string
}

// conns zbiera otwarte połączenia ze wszystkich przestrzeni sieciowych,
// czyli także z wnętrza kontenerów.
func (s *system) conns() ([]proto.Conn, error) {
	dirs, err := filepath.Glob("/proc/[0-9]*")
	if err != nil {
		return nil, err
	}
	seenNS := map[string]bool{}
	var all []proto.Conn
	type rec struct {
		sock
		in bool
	}
	var list []rec
	missing := false
	for _, d := range dirs {
		ns, err := os.Readlink(d + "/ns/net")
		if err != nil || seenNS[ns] {
			continue
		}
		var socks []sock
		read := false
		for _, f := range []string{"/net/tcp", "/net/tcp6"} {
			if x, err := readTCP(d + f); err == nil {
				socks, read = append(socks, x...), true
			}
		}
		if !read {
			continue
		}
		seenNS[ns] = true
		listen := map[int]bool{}
		for _, k := range socks {
			if k.state == "0A" {
				listen[k.lport] = true
			}
		}
		for _, k := range socks {
			if k.state != "01" || k.rip.IsLoopback() || k.rip == k.lip {
				continue
			}
			list = append(list, rec{k, listen[k.lport]})
			if _, ok := s.procs[k.inode]; !ok {
				missing = true
			}
		}
	}
	if len(seenNS) == 0 {
		return nil, fmt.Errorf("brak dostępu do /proc")
	}
	if missing {
		s.scanProcs(dirs)
	}
	next := map[string]procInfo{}
	for _, r := range list {
		p := s.procs[r.inode]
		next[r.inode] = p // także nieznane, żeby nie szukać ich co 3 sekundy
		c := proto.Conn{Dir: "out", Proc: p.name, Container: p.container, IP: r.rip.String(), Port: r.rport, Open: 1}
		if r.in {
			c.Dir, c.Port = "in", r.lport
		}
		if p.name == "docker-proxy" || strings.HasPrefix(p.name, "portier") {
			continue
		}
		all = append(all, c)
	}
	s.procs = next
	return all, nil
}

// socks: porty UDP zajęte przez programy, także w kontenerach. Docker zwykle
// zostawia ten sam port na zewnątrz, więc da się po nim poznać program.
func (s *system) socks() []proto.Sock {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	seenNS := map[string]bool{}
	var list []sock
	missing := false
	for _, d := range dirs {
		ns, err := os.Readlink(d + "/ns/net")
		if err != nil || seenNS[ns] {
			continue
		}
		for _, f := range []string{"/net/udp", "/net/udp6"} {
			l, err := readTCP(d + f)
			if err != nil {
				continue
			}
			seenNS[ns] = true
			for _, k := range l {
				if k.lip.IsLoopback() || k.inode == "0" {
					continue
				}
				list = append(list, k)
				if _, ok := s.procs[k.inode]; !ok {
					missing = true
				}
			}
		}
	}
	if missing {
		s.scanProcs(dirs)
	}
	var out []proto.Sock
	for _, k := range list {
		if p := s.procs[k.inode]; p.name != "" && p.name != "docker-proxy" {
			out = append(out, proto.Sock{Port: k.lport, Proc: p.name, Container: p.container})
		}
	}
	return uniqueSocks(out)
}

func (s *system) paths() map[string]string {
	out := s.files
	s.files = map[string]string{}
	return out
}

var reCID = regexp.MustCompile(`[0-9a-f]{64}`)

func (s *system) container(dir string) string {
	cg, _ := os.ReadFile(dir + "/cgroup")
	id := reCID.FindString(string(cg))
	if id == "" {
		return ""
	}
	if n := s.a.containers[id]; n != "" {
		return n
	}
	return "kontener " + id[:12]
}

func (s *system) scanProcs(dirs []string) {
	for _, d := range dirs {
		fds, err := os.ReadDir(d + "/fd")
		if err != nil {
			continue
		}
		var info *procInfo
		for _, f := range fds {
			l, err := os.Readlink(d + "/fd/" + f.Name())
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			if info == nil {
				info = &procInfo{}
				b, _ := os.ReadFile(d + "/comm")
				info.name, info.container = strings.TrimSpace(string(b)), s.container(d)
				if x, err := os.Readlink(d + "/exe"); err == nil && len(s.files) < 500 {
					info.path = strings.TrimSuffix(x, " (deleted)")
					s.files[pathKey(info.container, info.name)] = info.path
				}
			}
			s.procs[l[8:len(l)-1]] = *info
		}
	}
}

func readTCP(path string) ([]sock, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []sock
	for i, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if i == 0 || len(f) < 10 {
			continue
		}
		lip, lp, ok1 := hexAddr(f[1])
		rip, rp, ok2 := hexAddr(f[2])
		if ok1 && ok2 {
			out = append(out, sock{lip, rip, lp, rp, f[3], f[9]})
		}
	}
	return out, nil
}

func hexAddr(s string) (netip.Addr, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	b, err := hex.DecodeString(h)
	port, err2 := strconv.ParseInt(p, 16, 32)
	if err != nil || err2 != nil || len(b)%4 != 0 {
		return netip.Addr{}, 0, false
	}
	for i := 0; i+3 < len(b); i += 4 { // słowa 32-bitowe little-endian
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, ok := netip.AddrFromSlice(b)
	return a.Unmap(), int(port), ok
}

func neighbours() []proto.Neigh {
	b, _ := os.ReadFile("/proc/net/arp")
	return proto.ParseARP(string(b))
}
