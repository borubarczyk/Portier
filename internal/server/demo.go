package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"portier/internal/proto"
	"slices"
	"time"
)

type demoIP struct {
	ip, role string
	g        Geo
}

// Adresy z puli dokumentacyjnej, żeby nie wskazywać palcem prawdziwych ludzi.
var demoIPs = []demoIP{
	{"203.0.113.10", "me", Geo{"PL", "", "Kraków", 50.06, 19.94, "Operator komórkowy (demo)"}},
	{"203.0.113.24", "friend", Geo{"PL", "", "Gdańsk", 54.35, 18.65, "Światłowód (demo)"}},
	{"203.0.113.77", "visitor", Geo{"DE", "", "Berlin", 52.52, 13.4, "Internet domowy (demo)"}},
	{"198.51.100.4", "ssh", Geo{"NL", "", "Amsterdam", 52.37, 4.9, "Tani hosting (demo)"}},
	{"198.51.100.19", "ssh", Geo{"SG", "", "Singapur", 1.35, 103.82, "Chmura VPS (demo)"}},
	{"198.51.100.33", "scan", Geo{"US", "", "Ashburn", 39.04, -77.49, "Centrum danych (demo)"}},
	{"198.51.100.58", "scan", Geo{"BR", "", "São Paulo", -23.55, -46.63, "Dostawca lokalny (demo)"}},
	{"198.51.100.91", "rdp", Geo{"IN", "", "Mumbaj", 19.08, 72.88, "Telekom (demo)"}},
	{"192.0.2.15", "bot", Geo{"US", "", "Council Bluffs", 41.26, -95.86, "Wyszukiwarka (demo)"}},
	{"192.0.2.44", "scan", Geo{"VN", "", "Hanoi", 21.03, 105.85, "Telekom (demo)"}},
	{"192.0.2.80", "new", Geo{"ES", "", "Malaga", 36.72, -4.42, "Hotel (demo)"}},
	{"192.168.1.20", "lan", Geo{}}, {"192.168.1.31", "lan", Geo{}},
}

func demoGeo() map[string]Geo {
	m := map[string]Geo{}
	for _, d := range demoIPs {
		m[d.ip] = d.g
	}
	return m
}

func demoLines(d demoIP, t time.Time, n int) (Batch, string) {
	pick := func(x ...string) string { return x[rand.IntN(len(x))] }
	npm := func(st int, meth, host, path, ua string) (Batch, string) {
		return Batch{Source: "file", Name: "Logi npm", Lines: []Line{{S: fmt.Sprintf(`[%s] - %d %d - %s https %s "%s" [Client %s] [Length 512] [Gzip -] [Sent-to 192.168.1.5] "%s" "-"`, t.Format("02/Jan/2006:15:04:05 -0700"), st, st, meth, host, path, d.ip, ua)}}}, "serwer-www"
	}
	ssh := func(msg string) (Batch, string) {
		return Batch{Source: "auth", Name: "Logowania systemowe", Lines: []Line{{S: fmt.Sprintf("%s serwer sshd[%d]: %s", t.Format(time.RFC3339), 1000+n, msg)}}}, "serwer-dom"
	}
	browser := "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
	switch d.role {
	case "me", "friend", "lan":
		if d.role != "friend" && n%23 == 0 {
			return ssh(fmt.Sprintf("Accepted publickey for admin from %s port 50122 ssh2: ED25519 SHA256:demo", d.ip))
		}
		if n%17 == 0 {
			return npm(502, "GET", "outline.example.com", "/api/documents.list", browser)
		}
		return npm([]int{200, 200, 200, 304, 302}[rand.IntN(5)], "GET", pick("immich", "nextcloud", "plex", "overseerr")+".example.com", pick("/", "/api/assets", "/photos", "/status"), browser)
	case "visitor":
		return npm(200, "GET", "blog.example.com", pick("/", "/o-mnie", "/wpis/12"), browser)
	case "bot":
		return npm(200, "GET", "blog.example.com", "/robots.txt", "Mozilla/5.0 (compatible; Googlebot/2.1)")
	case "ssh":
		u := pick("root", "admin", "ubuntu", "test", "oracle", "postgres")
		if u == "root" {
			return ssh(fmt.Sprintf("Failed password for root from %s port 41022 ssh2", d.ip))
		}
		return ssh(fmt.Sprintf("Failed password for invalid user %s from %s port 41022 ssh2", u, d.ip))
	case "rdp":
		return Batch{Source: "winevent", Name: "Windows: nieudane logowania", Lines: []Line{{S: fmt.Sprintf(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID><TimeCreated SystemTime='%s'/><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>%s</Data><Data Name='SubStatus'>0xc0000064</Data><Data Name='LogonType'>10</Data><Data Name='IpAddress'>%s</Data></EventData></Event>`, t.UTC().Format(time.RFC3339Nano), pick("Administrator", "admin", "biuro"), d.ip)}}}, "serwer-win"
	case "new":
		return ssh(fmt.Sprintf("Accepted password for admin from %s port 50122 ssh2", d.ip))
	}
	return npm([]int{404, 404, 403, 400}[rand.IntN(4)], "GET", pick("blog", "immich")+".example.com", pick("/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/backup.zip", "/boaform/admin"), "Mozilla/5.0 zgrab/0.x")
}

func runDemo(ctx context.Context, st *Store, book *Book) {
	for _, a := range []Address{{IP: "203.0.113.10", Name: "Mój telefon", Group: "Ja", Trusted: true}, {IP: "203.0.113.24", Name: "Ania", Group: "Rodzina", Trusted: true}, {IP: "192.168.1.0/24", Name: "Domowa sieć", Group: "Dom", Trusted: true}} {
		if err := book.Put(a); err != nil {
			log.Println(err)
		}
	}
	book.SetAuto("192.168.1.20", "Laptop w salonie")
	now := time.Now()
	n := 0
	emit := func(d demoIP, t time.Time) {
		n++
		b, ag := demoLines(d, t, n)
		os := "linux"
		if ag == "serwer-win" {
			os = "windows"
		}
		if err := st.Ingest(&Payload{Agent: ag, OS: os, Batches: []Batch{b}}); err != nil {
			log.Println(err)
		}
	}
	for _, d := range demoIPs {
		if d.role == "new" {
			emit(d, now.Add(-40*time.Minute))
			continue
		}
		for v := 0; v < 3+rand.IntN(4); v++ {
			t := now.Add(-time.Duration(rand.IntN(1400)) * time.Minute)
			for i := 0; i < 4+rand.IntN(25); i++ {
				t = t.Add(time.Duration(5+rand.IntN(100)) * time.Second)
				if t.Before(now) {
					emit(d, t)
				}
			}
		}
	}
	ag := &AdGuard{base: "demo", last: now}
	var dns []agEntry
	for i := 0; i < 900; i++ {
		x := agEntry{Time: now.Add(-time.Duration(rand.IntN(1400)) * time.Minute).Format(time.RFC3339Nano), Client: []string{"192.168.1.20", "192.168.1.31"}[rand.IntN(2)]}
		x.Question.Name = []string{"video.example.com", "cdn.example.net", "updates.example.org", "poczta.example.com", "reklamy.example.net", "sledzenie.example.org"}[rand.IntN(6)]
		if x.Question.Name[0] == 'r' || x.Question.Name[0] == 's' {
			x.Reason = "FilteredBlackList"
		}
		dns = append(dns, x)
	}
	if err := ag.store(st, dns); err != nil {
		log.Println(err)
	}
	st.seeOrLog([]Neigh{{MAC: "00:1b:63:aa:10:01", IP: "192.168.1.20", Name: "Laptop w salonie", How: "Wi-Fi"}, {MAC: "00:11:32:aa:10:02", IP: "192.168.1.31", Name: "NAS", How: "kabel"}}, "UniFi", now.Add(-48*time.Hour))
	st.seeOrLog([]Neigh{{MAC: "00:1b:63:aa:10:01", IP: "192.168.1.20"}, {MAC: "00:11:32:aa:10:02", IP: "192.168.1.31"}, {MAC: "00:16:6c:aa:10:03", IP: "192.168.1.57", How: "Wi-Fi"}}, "UniFi", now)
	st.demoConns(now)
	st.demoPorts(now)
	st.demoLink(now)
	if err := st.Ingest(&Payload{Agent: "serwer-dom", OS: "linux", Offers: []string{"Sesje nexterm"}, Quiet: []proto.Quiet{{Name: "Kontener keycloak", N: 5563}, {Name: "Kontener outline"}}}); err != nil {
		log.Println(err)
	}
	st.topo.Store(&unifiMap{At: now.Add(300 * 24 * time.Hour).UnixMilli(), Nodes: []unifiNode{
		{ID: "gw", MAC: "00:00:5e:00:53:01", Name: "Brama", Model: "UCG Max", IP: "192.168.1.1", State: "ONLINE", Dev: true},
		{ID: "sw", MAC: "00:00:5e:00:53:02", Name: "Przełącznik piwnica", Model: "USW Pro 24", IP: "192.168.1.2", State: "ONLINE", Up: "gw", Dev: true},
		{ID: "ap", MAC: "00:00:5e:00:53:03", Name: "Wi-Fi salon", Model: "U7 Pro", IP: "192.168.1.3", State: "ONLINE", Up: "sw", Dev: true},
		{ID: "ap2", MAC: "00:00:5e:00:53:04", Name: "Wi-Fi ogród", Model: "U6 Mesh", IP: "192.168.1.4", State: "OFFLINE", Up: "sw", Dev: true},
		{ID: "a", MAC: "00:1b:63:aa:10:01", IP: "192.168.1.20", Up: "ap"}, {ID: "b", MAC: "00:11:32:aa:10:02", IP: "192.168.1.31", Up: "sw"}, {ID: "c", MAC: "00:16:6c:aa:10:03", IP: "192.168.1.57", Up: "ap"}}})
	st.seeOrLog([]Neigh{{MAC: "00:00:5e:00:53:60", IP: "192.168.1.60", Name: "Kamera wejście", How: "kabel"}}, "UniFi", now.Add(-26*time.Minute))
	if err := errors.Join(st.WatchDevice("00:00:5e:00:53:60", true), st.WatchDevice("00:11:32:aa:10:02", true), st.goneDevices(now, func(string) bool { return false })); err != nil {
		log.Println(err)
	}
	conns := []Conn{{Dir: "in", Proc: "sshd", Container: "", IP: "192.168.1.20", Port: 22, Open: 1}, {Dir: "out", Proc: "Plex Media Serv", Container: "plex", IP: "192.0.2.15", Port: 443, Open: 3}, {Dir: "in", Proc: "nginx", Container: "npm", IP: "203.0.113.10", Port: 443, Open: 4}, {Dir: "in", Proc: "AdGuardHome", Container: "adguardhome", IP: "192.168.1.20", Port: 3000, Open: 1}, {Dir: "out", Proc: "qbittorrent-nox", Container: "qbittorrent", IP: "203.0.113.77", Port: 51413, Open: 2}}
	vnc := []Conn{{Dir: "in", Proc: "winvnc", Container: "", IP: "198.51.100.91", Port: 5900, Open: 1}}
	conns = append(conns, Conn{Dir: "in", Proc: "qbittorrent-nox", Container: "qbittorrent", IP: "192.168.1.20", Port: 8080, Open: 1})
	demoPanels(st, now)
	for i := 0; ; i++ {
		if i%5 == 0 {
			peers := slices.Clone(conns)
			for range 6 {
				peers = append(peers, Conn{Dir: "in", Proc: "qbittorrent-nox", Container: "qbittorrent", IP: fmt.Sprintf("203.0.113.%d", 100+rand.IntN(120)), Port: 51413, Open: 1})
			}
			if err := errors.Join(st.Ingest(&Payload{Agent: "serwer-dom", OS: "linux", IPs: []string{"192.168.1.31"}, HasConn: true, Conns: peers}), st.Ingest(&Payload{Agent: "serwer-win", OS: "windows", HasConn: true, Conns: vnc})); err != nil {
				log.Println(err)
			}
			st.demoPortsTick(time.Now())
			if i == 0 {
				st.demoOutflow(now)
			}
			if i > 10 {
				vnc = nil
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(400+rand.IntN(1600)) * time.Millisecond):
		}
		if d := demoIPs[rand.IntN(len(demoIPs))]; d.role != "new" {
			emit(d, time.Now())
		}
	}
}

// demoPanels: logowania do panelu qBittorrenta i do VNC.
func demoPanels(st *Store, now time.Time) {
	at := now.UTC().Format("2006-01-02T15:04:05")
	vnc := func(txt string) Line {
		return Line{S: fmt.Sprintf(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='tvnserver'/><EventID>257</EventID><TimeCreated SystemTime='%sZ'/><Channel>Application</Channel></System><EventData><Data>%s</Data></EventData></Event>`, at, txt)}
	}
	if err := errors.Join(
		st.Ingest(&Payload{Agent: "serwer-dom", OS: "linux", Batches: []Batch{{Source: "file", Name: "Panel qbittorrent", Lines: []Line{
			{S: "(W) " + at + " - WebAPI login failure. Reason: invalid credentials, attempt count: 1, IP: 192.168.1.20, username: admin"}, {S: "(N) " + at + " - WebAPI login success. IP: 192.168.1.20"}}}}}),
		st.Ingest(&Payload{Agent: "serwer-win", OS: "windows", Batches: []Batch{{Source: "winevent", Name: "Windows: logowania VNC", Lines: []Line{
			vnc("Authentication failed from 198.51.100.91"), vnc("Authentication failed from 198.51.100.91")}}}})); err != nil {
		log.Println(err)
	}
}

// demoConns dopisuje zakończone połączenia, żeby historia nie była pusta.
func (st *Store) demoConns(now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	add := func(agent string, c Conn, ago, dur time.Duration, down, up int64) {
		f := now.Add(-ago).UnixMilli()
		l := f + dur.Milliseconds()
		st.connQ = append(st.connQ, &ConnRow{Conn: c, Agent: agent, Class: connClass(&c), First: f, Last: l, Ended: l, N: 1, Peak: 1, Down: down, Up: up})
	}
	add("serwer-dom", Conn{Dir: "in", Proc: "sshd", Container: "", IP: "192.0.2.80", Port: 22, Open: 0}, 41*time.Minute, 12*time.Minute, 84e3, 1.2e6)
	add("serwer-win", Conn{Dir: "in", Proc: "svchost", Container: "", IP: "198.51.100.91", Port: 3389, Open: 0}, 3*time.Hour, 8*time.Second, -1, -1)
	for i := range 5 {
		add("serwer-dom", Conn{Dir: "in", Proc: "sshd", Container: "", IP: "198.51.100.4", Port: 22, Open: 0}, time.Duration(50+i*170)*time.Minute, time.Duration(4+i*9)*time.Second, int64(2100+i*300), int64(3900+i*200))
		add("serwer-www", Conn{Dir: "in", Proc: "nginx", Container: "npm", IP: "203.0.113.24", Port: 443, Open: 0}, time.Duration(70+i*200)*time.Minute, time.Duration(2+i*6)*time.Minute, int64(240e3*(i+1)), int64(18e6*(i+1)))
	}
	add("serwer-dom", Conn{Dir: "out", Proc: "rclone", IP: "198.51.100.140", Port: 443}, 50*time.Minute, 35*time.Minute, 9e6, 1.4e9)
	st.saveConnsOrLog(true)
}

// demoOutflow: duża wysyłka do obcego adresu, sprawdzona prawdziwym kodem alarmu.
func (st *Store) demoOutflow(now time.Time) {
	_, err := st.db.Exec(`INSERT OR IGNORE INTO netflow SELECT ?-h*3600000,'serwer-dom','192.168.1.31','198.51.100.140',443,0,'',9000000/3,1400000000/(h+1) FROM (SELECT 0 h UNION SELECT 1 UNION SELECT 2)`, now.Add(-30*time.Minute).Truncate(time.Hour).UnixMilli())
	if err == nil {
		err = st.outflow(now)
	}
	var probe []NetFlow
	for i := range 34 {
		probe = append(probe, NetFlow{In: "192.168.1.57", Out: "192.168.1.31", Port: 20 + i*37, Proto: "TCP", Down: 40, Up: 60})
	}
	st.net.scan.see(probe, now)
	if err := st.savePaths("serwer-dom", map[string]string{"rclone": "/usr/bin/rclone", "sshd": "/usr/sbin/sshd"}); err != nil {
		log.Println(err)
	}
	st.scans(now)
	if err != nil {
		log.Println("demo, wysyłanie:", err)
	}
}

var demoListen = map[string][]Listen{
	"serwer-dom": {
		{Proto: "tcp", Port: 22, Addrs: []string{"0.0.0.0", "::"}, Proc: "sshd"},
		{Proto: "tcp", Port: 443, Addrs: []string{"0.0.0.0", "::"}, Proc: "nginx", Container: "npm", Inner: 443},
		{Proto: "tcp", Port: 5432, Addrs: []string{"0.0.0.0", "::"}, Proc: "postgres", Container: "immich-db", Inner: 5432},
		{Proto: "tcp", Port: 6379, Addrs: []string{"127.0.0.1"}, Proc: "redis-server"},
		{Proto: "tcp", Port: 8080, Addrs: []string{"0.0.0.0", "::"}, Proc: "qbittorrent-nox", Container: "qbittorrent", Inner: 8080},
		{Proto: "tcp", Port: 51413, Addrs: []string{"0.0.0.0", "::"}, Proc: "qbittorrent-nox", Container: "qbittorrent", Inner: 51413},
		{Proto: "tcp", Port: 32400, Addrs: []string{"0.0.0.0"}, Proc: "Plex Media Serv", Container: "plex"},
		{Proto: "udp", Port: 53, Addrs: []string{"192.168.1.31"}, Proc: "AdGuardHome"},
	},
	"serwer-win": {
		{Proto: "tcp", Port: 135, Addrs: []string{"0.0.0.0", "::"}, Proc: "svchost"},
		{Proto: "tcp", Port: 445, Addrs: []string{"0.0.0.0", "::"}, Proc: "System"},
		{Proto: "tcp", Port: 3389, Addrs: []string{"0.0.0.0", "::"}, Proc: "svchost"},
		{Proto: "tcp", Port: 49664, Addrs: []string{"0.0.0.0", "::"}, Proc: "lsass"},
		{Proto: "tcp", Port: 5900, Addrs: []string{"0.0.0.0"}, Proc: "winvnc"},
	},
}

// demoPorts: listy sprzed kilku dni i dzisiejsza, na której doszła baza danych.
func (st *Store) demoPorts(now time.Time) {
	for a, l := range demoListen {
		old := slices.DeleteFunc(slices.Clone(l), func(x Listen) bool { return x.Port == 5432 })
		if a == "serwer-dom" {
			old = append(old, Listen{Proto: "tcp", Port: 21, Addrs: []string{"0.0.0.0"}, Proc: "vsftpd"})
		}
		for _, ago := range []time.Duration{9 * 24 * time.Hour, 30 * time.Hour} {
			st.portsOrLog(&Payload{Agent: a, HasPorts: true, Ports: old}, now.Add(-ago))
		}
		st.portsOrLog(&Payload{Agent: a, HasPorts: true, Ports: l}, now.Add(-20*time.Minute))
	}
	if err := st.expectPort(portID{"serwer-win", "tcp", 445}, true, "admin", now.Add(-48*time.Hour)); err != nil {
		log.Println(err)
	}
}

func (st *Store) demoPortsTick(now time.Time) {
	for a, l := range demoListen {
		st.portsOrLog(&Payload{Agent: a, HasPorts: true, Ports: l}, now)
	}
}
