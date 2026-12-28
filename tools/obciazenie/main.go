// Test obciążenia: udaje router dużej sieci (IPFIX) i agentów, a potem mierzy,
// ile Portier zdążył zapisać, ile zużył procesora i pamięci oraz jak szybko
// odpowiada panel. Uruchamia własny serwer na pustych danych.
//
//	go build -o /tmp/portier ./cmd/portier
//	go run ./tools/obciazenie -portier /tmp/portier -flows 2000 -urzadzenia 500
package main

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

var (
	bin    = flag.String("portier", "", "plik programu portier")
	flows  = flag.Int("flows", 500, "rozmów na sekundę zgłaszanych przez router")
	mbps   = flag.Float64("mbps", 1000, "ruch w Mb/s")
	devs   = flag.Int("urzadzenia", 200, "urządzeń w sieci")
	peers  = flag.Int("adresy", 20000, "różnych adresów w internecie")
	agents = flag.Int("agenci", 0, "agentów z własnym pomiarem")
	secs   = flag.Int("sekundy", 45, "czas wysyłania")
	hist   = flag.Int("historia", 0, "ile dni historii wpisać przed testem")
	perH   = flag.Int("wierszy", 20000, "wierszy historii na godzinę")
	port   = flag.Int("port", 18200, "pierwszy z trzech portów")
	keep   = flag.String("dane", "", "folder danych (domyślnie tymczasowy)")
)

func be(n int, v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b[8-n:]
}

func packet(tpl bool, recs [][]byte) []byte {
	var sets []byte
	set := func(id uint64, body []byte) {
		sets = append(append(append(sets, be(2, id)...), be(2, uint64(len(body)+4))...), body...)
	}
	if tpl {
		t := append(be(2, 256), be(2, 8)...)
		for _, f := range [][2]uint64{{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {1, 8}, {152, 8}, {153, 8}} {
			t = append(append(t, be(2, f[0])...), be(2, f[1])...)
		}
		set(2, t)
	}
	if len(recs) > 0 {
		set(256, bytes.Join(recs, nil))
	}
	return append(append(append(be(2, 10), be(2, uint64(16+len(sets)))...), make([]byte, 12)...), sets...)
}

func device(i int) []byte { return []byte{10, 20, byte(i / 250), byte(i%250 + 2)} }
func peer(i int) []byte   { return []byte{45, byte(i >> 16), byte(i >> 8), byte(i)} }

// część adresów jest dużo popularniejsza, jak w prawdziwej sieci
func pickPeer() int {
	x := rand.Float64()
	return int(x * x * x * float64(*peers))
}

func ip(b []byte) string { return net.IP(b).String() }

func stat(pid int) (cpu float64, rss int) {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	u, _ := strconv.ParseFloat(f[11], 64)
	s, _ := strconv.ParseFloat(f[12], 64)
	r, _ := strconv.Atoi(f[21])
	return (u + s) / 100, r * 4096 / 1e6
}

func seed(path string) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=synchronous(OFF)")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	tx, _ := db.Begin()
	st, err := tx.Prepare(`INSERT OR IGNORE INTO netflow VALUES(?,?,?,?,443,0,'',?,?)`)
	if err != nil {
		log.Fatal(err)
	}
	now := time.Now().Truncate(time.Hour)
	for h := 1; h <= *hist*24; h++ {
		ts := now.Add(-time.Duration(h) * time.Hour).UnixMilli()
		for range *perH {
			if _, err := st.Exec(ts, "127.0.0.1 (NetFlow)", ip(device(rand.IntN(*devs))), ip(peer(pickPeer())), 200000+rand.IntN(5e6), 20000+rand.IntN(5e5)); err != nil {
				log.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		log.Fatal(err)
	}
}

func main() {
	flag.Parse()
	dir := *keep
	if dir == "" {
		d, err := os.MkdirTemp("", "obciazenie")
		if err != nil {
			log.Fatal(err)
		}
		dir = d
	}
	base := fmt.Sprintf("http://127.0.0.1:%d/api/", *port)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 60 * time.Second}
	var srv *exec.Cmd
	start := func() {
		srv = exec.Command(*bin, "server")
		out, _ := os.OpenFile(filepath.Join(dir, "log.txt"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		srv.Stdout, srv.Stderr = out, out
		srv.Env = append(os.Environ(), "PORTIER_DATA="+dir, "PORTIER_PASSWORD=obciazenie-test-1", "PORTIER_TOKEN=test-test-test-test-test", fmt.Sprintf("PORTIER_LISTEN=127.0.0.1:%d", *port), fmt.Sprintf("PORTIER_SYSLOG=127.0.0.1:%d", *port+1), fmt.Sprintf("PORTIER_NETFLOW=127.0.0.1:%d", *port+2), "PORTIER_BACKUP_DIR="+dir+"/kopie", "PORTIER_MFA=optional")
		if err := srv.Start(); err != nil {
			log.Fatal(err)
		}
		for i := 0; ; i++ {
			if r, err := c.Get(base + "options"); err == nil {
				r.Body.Close()
				return
			}
			if i > 1200 {
				log.Fatal("serwer nie wstał, zobacz ", dir, "/log.txt")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	stop := func() { _ = srv.Process.Signal(os.Interrupt); _ = srv.Wait() }
	start()
	if *hist > 0 {
		stop()
		t := time.Now()
		seed(filepath.Join(dir, "portier.db"))
		fmt.Printf("historia: %d dni po %d wierszy na godzinę, wpisana w %.0f s\n", *hist, *perH, time.Since(t).Seconds())
		t = time.Now()
		start()
		fmt.Printf("start serwera z tą historią: %.1f s\n", time.Since(t).Seconds())
	}
	defer stop()
	r, err := c.Post(base+"login", "application/json", strings.NewReader(`{"user":"admin","password":"obciazenie-test-1"}`))
	if err != nil || r.StatusCode != 200 {
		log.Fatal("logowanie: ", err, r)
	}
	r.Body.Close()

	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", *port+2))
	if err != nil {
		log.Fatal(err)
	}
	var sent, sentBytes, agentBad atomic.Int64
	pairs := sync.Map{}
	end := time.Now().Add(time.Duration(*secs) * time.Second)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // router
		defer wg.Done()
		_, _ = conn.Write(packet(true, nil))
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		mean, due, last := *mbps*1e6/8/float64(max(*flows, 1)), 0.0, time.Now()
		for now := range tick.C {
			if now.After(end) {
				return
			}
			due += now.Sub(last).Seconds() * float64(*flows)
			last = now
			for due >= 1 {
				n := min(int(due), 28)
				var recs [][]byte
				for range n {
					d, p, size, ms := device(rand.IntN(*devs)), peer(pickPeer()), uint64(rand.ExpFloat64()*mean)+60, uint64(rand.IntN(15000))
					eph := be(2, uint64(20000+rand.IntN(40000)))
					src, dst, sp, dp := p, d, be(2, 443), eph // pobieranie; co piąta rozmowa to wysyłanie
					if rand.IntN(5) == 0 {
						src, dst, sp, dp = d, p, eph, be(2, 443)
					}
					recs = append(recs, bytes.Join([][]byte{src, dst, sp, dp, {6}, be(8, size), be(8, 1000000), be(8, 1000000+ms)}, nil))
					sentBytes.Add(int64(size))
					pairs.Store(string(d)+string(p), true)
				}
				_, _ = conn.Write(packet(false, recs))
				sent.Add(int64(n))
				due -= float64(n)
			}
		}
	}()
	for a := range *agents {
		wg.Add(1)
		go func() {
			defer wg.Done()
			own := fmt.Sprintf("10.30.%d.%d", a/250, a%250+2)
			hc := &http.Client{Timeout: 30 * time.Second}
			time.Sleep(time.Duration(rand.IntN(3000)) * time.Millisecond)
			for time.Now().Before(end) {
				var fl, co []map[string]any
				for range 100 {
					p := ip(peer(pickPeer()))
					fl = append(fl, map[string]any{"in": own, "out": p, "port": 443, "proto": "TCP", "down": rand.IntN(500000), "up": rand.IntN(50000)})
					co = append(co, map[string]any{"dir": "out", "proc": "program", "ip": p, "port": 443, "open": 1})
				}
				b, _ := json.Marshal(map[string]any{"agent": fmt.Sprintf("maszyna-%03d", a), "os": "linux", "ips": []string{own}, "has_conn": true, "conns": co, "net": map[string]any{"iface": "eth0", "secs": 3, "down": 25000000, "up": 2500000, "flows": fl}})
				q, _ := http.NewRequest("POST", base+"ingest", bytes.NewReader(b))
				q.Header.Set("Authorization", "Bearer test-test-test-test-test")
				if r, err := hc.Do(q); err != nil {
					agentBad.Add(1)
				} else {
					if r.StatusCode >= 300 && agentBad.Add(1) == 1 {
						x, _ := io.ReadAll(r.Body)
						fmt.Println("agent:", r.Status, string(x))
					}
					r.Body.Close()
				}
				time.Sleep(3 * time.Second)
			}
		}()
	}

	name := "127.0.0.1+(NetFlow)"
	views := []string{"net?h=24&agent=" + name, "paths?live=1&by=ip&h=24&agent=" + name, "paths?live=0&by=ip&h=24&agent=" + name, "paths?live=0&by=country&h=720&agent=" + name, "state?h=24", "conns?h=24"}
	took := map[string][]float64{}
	cpu0, _ := stat(srv.Process.Pid)
	t0 := time.Now()
	top, peak := 0.0, 0
	for time.Now().Before(end) {
		c1, _ := stat(srv.Process.Pid)
		t1 := time.Now()
		for _, v := range views {
			t := time.Now()
			r, err := c.Get(base + v)
			if err != nil {
				fmt.Println(v, err)
				took[v] = append(took[v], 60)
				continue
			}
			_, _ = io.Copy(io.Discard, r.Body)
			r.Body.Close()
			if r.StatusCode != 200 {
				fmt.Println(v, r.Status)
			}
			took[v] = append(took[v], time.Since(t).Seconds())
		}
		time.Sleep(2 * time.Second)
		c2, m := stat(srv.Process.Pid)
		top, peak = max(top, (c2-c1)/time.Since(t1).Seconds()*100), max(peak, m)
	}
	wg.Wait()
	cpu1, _ := stat(srv.Process.Pid)
	avg := (cpu1 - cpu0) / time.Since(t0).Seconds() * 100
	time.Sleep(18 * time.Second) // rozmowy trwają do 15 s, tyle trwa rozkładanie w czasie
	var src struct {
		Sources []struct {
			Name   string `json:"name"`
			Events int64  `json:"events"`
		} `json:"sources"`
	}
	if r, err := c.Get(base + "sources"); err == nil {
		_ = json.NewDecoder(r.Body).Decode(&src)
		r.Body.Close()
	}
	got := int64(0)
	for _, x := range src.Sources {
		if x.Name == "Ruch z routera" {
			got = x.Events
		}
	}
	stop()
	db, _ := sql.Open("sqlite", filepath.Join(dir, "portier.db"))
	var rows, saved int64
	if err := db.QueryRow(`SELECT COUNT(*),COALESCE(SUM(down+up),0) FROM netflow WHERE agent LIKE '%(NetFlow)' AND hour>=?`, t0.Truncate(time.Hour).UnixMilli()).Scan(&rows, &saved); err != nil {
		fmt.Println(err)
	}
	db.Close()
	start() // żeby odłożone stop() miało co zatrzymać
	size := int64(0)
	for _, f := range []string{"portier.db", "portier.db-wal"} {
		if i, err := os.Stat(filepath.Join(dir, f)); err == nil {
			size += i.Size()
		}
	}
	uniq := 0
	pairs.Range(func(any, any) bool { uniq++; return true })
	fmt.Printf("\n%d rozmów/s, %.0f Mb/s, %d urządzeń, %d agentów, %d s\n", *flows, *mbps, *devs, *agents, *secs)
	fmt.Printf("  rozmowy: wysłane %d, odebrane %d (%.1f%%)\n", sent.Load(), got, float64(got)*100/float64(max(sent.Load(), 1)))
	fmt.Printf("  dane: wysłane %.2f GB, w bazie %.2f GB (%.1f%%), par adresów %d, wierszy %d\n", float64(sentBytes.Load())/1e9, float64(saved)/1e9, float64(saved)*100/float64(max(sentBytes.Load(), 1)), uniq, rows)
	fmt.Printf("  procesor: średnio %.0f%% jednego rdzenia, szczyt %.0f%%; pamięć do %d MB; baza %.0f MB; odmowy agentom %d\n", avg, top, peak, float64(size)/1e6, agentBad.Load())
	for _, v := range views {
		l := took[v]
		sort.Float64s(l)
		if len(l) > 0 {
			k, _, _ := strings.Cut(v, "&agent")
			fmt.Printf("  %-36s mediana %5.0f ms, najwolniej %5.0f ms (%d prób)\n", k, l[len(l)/2]*1000, l[len(l)-1]*1000, len(l))
		}
	}
	if *keep == "" {
		fmt.Println("  dane testu:", dir)
	}
}
