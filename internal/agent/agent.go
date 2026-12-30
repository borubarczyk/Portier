package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"portier/internal/proto"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Agent czyta logi na swojej maszynie i wysyła je do serwera. Niczego nie zmienia.
type Agent struct {
	name, url, token string
	root             string // np. /host, gdy agent działa w kontenerze
	stateFile        string
	backfill         int64
	tails            map[string]*tail
	state            map[string]int64
	cursors          map[string]string
	skip             *regexp.Regexp
	http             *http.Client
	containers       map[string]string // id → nazwa
	boxes            map[string]string // adres w sieci Dockera → kontener
	dockerNets       []netip.Prefix
	read             map[string]bool // źródła, na których czytanie trzeba zgody w panelu
	nexterm          []nextermDB
	nextermAt        time.Time
	nextermErr       string
	quiet            map[string]int // źródło → linie bez adresu IP
	published        []published
	off              map[string]bool // źródła wyłączone w panelu
	offer            string          // wersja, którą proponuje serwer
}

type source struct {
	kind, name, image, path string
	want                    *regexp.Regexp // wysyłaj tylko takie linie
	rank                    int            // jak pewne jest, że to ten program pisze plik
}

type tail struct {
	src  source
	f    *os.File
	off  int64
	next int64
}

// runAgent czyta logi i połączenia tej maszyny i wysyła je do serwera.
func runAgent() error {
	host, _ := os.Hostname()
	a := &Agent{name: proto.Env("PORTIER_NAME", host), url: strings.TrimRight(proto.Env("PORTIER_URL", ""), "/"), token: proto.Env("PORTIER_TOKEN", ""),
		root: strings.TrimRight(proto.Env("PORTIER_ROOT", ""), "/"), stateFile: proto.Env("PORTIER_STATE", defaultState()),
		tails: map[string]*tail{}, state: map[string]int64{}, cursors: map[string]string{}, containers: map[string]string{}, quiet: map[string]int{}, read: map[string]bool{}, off: map[string]bool{},
		http: &http.Client{Timeout: 30 * time.Second}}
	if a.url == "" || a.token == "" {
		return errors.New("ustaw PORTIER_URL i PORTIER_TOKEN")
	}
	mb, err := strconv.Atoi(proto.Env("PORTIER_BACKFILL_MB", "20"))
	if err != nil {
		return fmt.Errorf("PORTIER_BACKFILL_MB: %w", err)
	}
	a.backfill = int64(mb) << 20
	if x := proto.Env("PORTIER_SKIP", ""); x != "" {
		if a.skip, err = regexp.Compile("(?i)" + x); err != nil {
			return fmt.Errorf("PORTIER_SKIP: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(a.stateFile), 0o700); err != nil {
		return err
	}
	a.load()
	log.Printf("Agent %s wysyła do %s", a.name, a.url)
	sys := newSystem(a)
	meter := NewMeter()
	go meter.run()
	up := newUpdater()
	var lastScan, lastConn, lastNeigh, lastSock time.Time
	bad := 0
	for {
		scan := time.Since(lastScan) > time.Minute
		if scan {
			a.discover()
			lastScan = time.Now()
		}
		_, tz := time.Now().Zone()
		p := &proto.Payload{Agent: a.name, OS: osName, TZ: tz, IPs: localIPs(), Version: proto.Version}
		up.fill(p)
		more := a.collect(p)
		commitSessions := a.sessions(p, time.Now())
		sysBatches, commitSys, sysMore := sys.logs()
		p.Batches = append(p.Batches, sysBatches...)
		if time.Since(lastConn) >= 3*time.Second {
			if c, err := sys.conns(); err == nil {
				p.Conns, p.HasConn = c, true
			} else if bad == 0 {
				log.Println("połączenia:", err)
			}
			if time.Since(lastSock) > 15*time.Second {
				p.Socks, lastSock = sys.socks(), time.Now()
			}
			meter.setOwn(p.IPs)
			p.Net = meter.sample(time.Now())
			if time.Since(lastNeigh) > 30*time.Second {
				p.Neigh, lastNeigh = neighbours(), time.Now()
			}
			lastConn = time.Now()
		}
		if scan {
			for n, k := range a.quiet {
				p.Quiet = append(p.Quiet, proto.Quiet{Name: n, N: k})
			}
			for _, t := range a.tails { // także kontenery, które nic nie piszą
				if _, ok := a.quiet[t.src.name]; !ok && t.src.kind == "container" {
					p.Quiet = append(p.Quiet, proto.Quiet{Name: t.src.name})
				}
			}
			for _, x := range a.nexterm {
				p.Offers = append(p.Offers, x.name)
			}
			p.Boxes = a.boxes
		}
		if scan { // zaraz po odczytaniu kontenerów, żeby znać ich porty
			if l, err := sys.ports(); err == nil {
				p.Ports, p.HasPorts, p.Paths = l, true, sys.paths()
				meter.setListen(l)
			} else {
				p.PortsErr = err.Error()
			}
		}
		if len(p.Batches) > 0 || p.HasConn || p.Net != nil || scan {
			if err := a.send(p); err != nil {
				if bad++; bad == 1 || bad%60 == 0 {
					log.Println("Nie mogę wysłać, ponawiam:", err)
				}
				time.Sleep(time.Duration(min(bad, 30)) * time.Second)
				continue // pozycje w plikach bez zmian, nic nie zginie
			}
			if bad > 0 {
				log.Println("Połączenie z serwerem wróciło")
			}
			bad = 0
			if scan {
				clear(a.quiet)
			}
			if len(p.Batches) > 0 {
				commitSys()
				commitSessions()
				for _, t := range a.tails {
					t.off = t.next
				}
				a.save()
			}
			a.dropSkipped()
			switch err := up.sent(a.offer); err {
			case nil:
			case errStart:
				go func(v string) { up.done <- a.install(v) }(a.offer)
			case errRestart:
				return err
			default:
				log.Println("Aktualizacja:", err)
			}
		}
		if !more && !sysMore {
			time.Sleep(time.Second)
		}
	}
}

func (a *Agent) send(p *proto.Payload) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	rq, err := http.NewRequest("POST", a.url+"/api/ingest", bytes.NewReader(b))
	if err != nil {
		return err
	}
	rq.Header.Set("Authorization", "Bearer "+a.token)
	rq.Header.Set("Content-Type", "application/json")
	rs, err := a.http.Do(rq)
	if err != nil {
		return err
	}
	defer rs.Body.Close()
	io.Copy(io.Discard, rs.Body)
	if rs.StatusCode == 401 {
		return errors.New("zły token")
	}
	if rs.StatusCode != 204 {
		return errors.New(rs.Status)
	}
	a.offer = rs.Header.Get("X-Portier-Update")
	if h := rs.Header.Get("X-Portier-Read"); h != "" {
		a.read = map[string]bool{}
		for _, n := range proto.ParseSkipHeader(h) {
			a.read[n] = true
		}
	}
	if h := rs.Header.Get("X-Portier-Skip"); h != "" {
		a.applySkip(proto.ParseSkipHeader(h))
	}
	return nil
}

// applySkip przestaje czytać źródła wyłączone w panelu. Pozycja w pliku
// zostaje, więc po włączeniu czytanie ruszy od tego miejsca.
func (a *Agent) applySkip(names []string) {
	off := map[string]bool{}
	for _, n := range names {
		off[n] = true
	}
	a.off = off
}

func (a *Agent) dropSkipped() {
	for k, t := range a.tails {
		if a.off[t.src.name] {
			log.Printf("Pomijam: %s", t.src.name)
			t.f.Close()
			delete(a.tails, k)
		}
	}
}

type savedState struct {
	Files   map[string]int64  `json:"files"`
	Cursors map[string]string `json:"cursors"`
}

func (a *Agent) load() {
	b, err := os.ReadFile(a.stateFile)
	if err != nil {
		return
	}
	var s savedState
	if json.Unmarshal(b, &s) == nil {
		for k, v := range s.Files {
			a.state[k] = v
		}
		for k, v := range s.Cursors {
			a.cursors[k] = v
		}
	}
}

func (a *Agent) save() {
	for k, t := range a.tails {
		a.state[k] = t.off
	}
	b, _ := json.Marshal(savedState{a.state, a.cursors})
	tmp := a.stateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		err = os.Rename(tmp, a.stateFile)
		if err != nil {
			log.Println("stan:", err)
		}
	} else {
		log.Println("stan:", err)
	}
}

func (a *Agent) add(s source) {
	if t, ok := a.tails[s.path]; ok {
		if s.rank > t.src.rank && !a.off[s.name] { // znalazł się właściwy autor pliku
			t.src.name, t.src.image, t.src.rank = s.name, s.image, s.rank
		}
		return
	}
	if a.skip != nil && (a.skip.MatchString(s.name) || a.skip.MatchString(s.path)) {
		return
	}
	if a.off[s.name] {
		return
	}
	f, err := s.open()
	if err != nil {
		return
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return
	}
	for _, t := range a.tails { // ten sam plik widoczny dwiema ścieżkami
		if o, err := t.f.Stat(); err == nil && os.SameFile(o, st) {
			f.Close()
			if s.rank > t.src.rank && !a.off[s.name] {
				t.src.name, t.src.image, t.src.rank = s.name, s.image, s.rank
			}
			return
		}
	}
	off, known := a.state[s.path]
	if !known {
		off = max(0, st.Size()-a.backfill)
	}
	a.tails[s.path] = &tail{src: s, f: f, off: off, next: off}
	log.Printf("Źródło: %s (%s)", s.name, s.path)
}

// discover sam znajduje logi: systemowe, kontenerów i serwerów WWW.
func (a *Agent) discover() {
	for k, t := range a.tails {
		if _, err := os.Stat(k); err != nil { // plik zniknął, np. usunięty kontener
			t.f.Close()
			delete(a.tails, k)
			delete(a.state, k)
		}
	}
	for _, p := range strings.Split(proto.Env("PORTIER_FILES", ""), ",") {
		if p = strings.TrimSpace(p); p != "" {
			a.glob("file", "", a.root+p)
		}
	}
	a.discoverSystem()
	a.discoverDocker()
}

func (a *Agent) glob(kind, name, pat string) {
	m, _ := filepath.Glob(pat)
	sort.Strings(m)
	for _, p := range m {
		n := name
		if n == "" {
			n = strings.TrimPrefix(p, a.root)
		}
		a.add(source{kind: kind, name: n, path: p})
	}
}

var reWebServer = regexp.MustCompile(`(?i)nginx|\bnpm\b|traefik|caddy|httpd|apache|haproxy|swag|envoy`)

// writerRank: plik pisze raczej serwer WWW niż program, który go tylko czyta.
func writerRank(name string, rw bool) int {
	n := 1
	if rw {
		n++
	}
	if reWebServer.MatchString(name) {
		n += 2
	}
	return n
}

func (a *Agent) discoverDocker() {
	dir := a.root + proto.Env("PORTIER_DOCKER", "/var/lib/docker")
	cfgs, _ := filepath.Glob(dir + "/containers/*/config.v2.json")
	a.published, a.boxes, a.dockerNets, a.nexterm = nil, map[string]string{}, nil, nil
	var files []source
	for _, c := range cfgs {
		b, err := os.ReadFile(c)
		if err != nil {
			continue
		}
		var d struct {
			ID     string
			Name   string
			State  struct{ Running bool }
			Config struct{ Image string }
			Mounts map[string]struct {
				Source string
				RW     bool
			} `json:"MountPoints"`
			Net struct {
				Ports    dockerPorts
				Networks map[string]struct {
					IPAddress   string
					IPPrefixLen int
				}
			} `json:"NetworkSettings"`
		}
		if json.Unmarshal(b, &d) != nil {
			continue
		}
		name := strings.TrimPrefix(d.Name, "/")
		a.containers[d.ID] = name
		if d.State.Running {
			a.published = append(a.published, d.Net.Ports.list(name)...)
			for _, n := range d.Net.Networks {
				ip, err := netip.ParseAddr(n.IPAddress)
				if err != nil || !dockerAny.Contains(ip) { // macvlan daje adres ze zwykłej sieci
					continue
				}
				a.boxes[ip.String()] = name
				if p, err := ip.Prefix(n.IPPrefixLen); err == nil && n.IPPrefixLen >= 12 && !slices.Contains(a.dockerNets, p) {
					a.dockerNets = append(a.dockerNets, p)
				}
			}
		}
		if !d.State.Running || strings.Contains(name, "portier") {
			continue
		}
		a.add(source{kind: "container", name: "Kontener " + name, image: d.Config.Image, path: filepath.Dir(c) + "/" + d.ID + "-json.log"})
		for _, m := range d.Mounts {
			if m.Source == "" || m.Source == "/" || strings.HasPrefix(m.Source, "/var/run") || strings.HasPrefix(m.Source, "/proc") {
				continue
			}
			for _, sub := range []string{"/*access*.log", "/logs/*access*.log", "/log/*access*.log", "/nginx/*access*.log", "/log/nginx/*access*.log", "/nextcloud.log", "/data/nextcloud.log"} {
				ms, _ := filepath.Glob(a.root + m.Source + sub)
				for _, p := range ms {
					files = append(files, source{kind: "file", name: "Logi " + name, image: d.Config.Image, path: p, rank: writerRank(name+" "+d.Config.Image, m.RW)})
				}
			}
			a.arr(name, d.Config.Image, a.root+m.Source)
			a.findNexterm(name, d.Config.Image, a.root+m.Source)
			a.qbittorrent("Panel "+name, a.root+m.Source, "/qBittorrent/logs", "/qBittorrent/data/logs", "/data/qBittorrent/logs")
		}
	}
	// te same logi montuje kilka kontenerów, np. proxy i program do statystyk
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].rank != files[j].rank {
			return files[i].rank > files[j].rank
		}
		return files[i].name < files[j].name
	})
	for _, f := range files {
		a.add(f)
	}
}

// collect czyta nowe linie. Pozycję przesuwamy dopiero po potwierdzeniu serwera.
func (a *Agent) collect(p *proto.Payload) (more bool) {
	total := 0
	for k, t := range a.tails {
		t.next = t.off
		if total > 4<<20 {
			more = true
			continue
		}
		st, err := t.f.Stat()
		if err != nil {
			continue
		}
		if st.Size() < t.off { // plik skrócony w miejscu
			t.off, t.next = 0, 0
		}
		if st.Size() == t.off {
			if now, err := os.Stat(k); err == nil && !os.SameFile(now, st) { // rotacja
				if f, err := t.src.open(); err == nil {
					t.f.Close()
					t.f, t.off, t.next = f, 0, 0
				}
			}
			continue
		}
		buf := make([]byte, min(1<<20, st.Size()-t.off))
		n, err := t.f.ReadAt(buf, t.off)
		if n == 0 && err != nil {
			continue
		}
		buf = buf[:n]
		end := bytes.LastIndexByte(buf, '\n') + 1
		if end == 0 {
			if n == 1<<20 { // absurdalnie długa linia
				t.next = t.off + int64(n)
				more = true
			}
			continue
		}
		t.next = t.off + int64(end)
		if t.next < st.Size() && n == 1<<20 {
			more = true
		}
		total += end
		quiet := 0
		b := proto.Batch{Source: t.src.kind, Name: t.src.name, Image: t.src.image}
		for _, s := range strings.Split(string(buf[:end-1]), "\n") {
			ln := proto.Line{S: s}
			if t.src.kind == "container" {
				var d struct {
					Log  string    `json:"log"`
					Time time.Time `json:"time"`
				}
				if json.Unmarshal([]byte(s), &d) == nil && d.Log != "" {
					ln = proto.Line{T: d.Time.UnixMilli(), S: d.Log}
				}
				if !Worth(ln.S, a.dockerNets) { // bez adresu nie ma o czym mówić
					quiet++
					continue
				}
			}
			if t.src.want != nil && !t.src.want.MatchString(ln.S) {
				continue
			}
			b.Lines = append(b.Lines, ln)
		}
		if quiet > 0 && len(b.Lines) == 0 { // przy ponowieniu wysyłki te same linie czytamy tylko raz
			a.quiet[t.src.name] += quiet
		}
		if len(b.Lines) > 0 {
			p.Batches = append(p.Batches, b)
		} else {
			t.off = t.next
		}
	}
	return more
}

func localIPs() []string {
	var out []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || strings.HasPrefix(i.Name, "docker") || strings.HasPrefix(i.Name, "br-") || strings.HasPrefix(i.Name, "veth") {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				out = append(out, n.IP.String())
			}
		}
	}
	return out
}
