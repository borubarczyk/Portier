package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func winFail(typ, ip string) string {
	return `<Event xmlns='x'><System><EventID>4625</EventID><TimeCreated SystemTime='` + time.Now().UTC().Format(time.RFC3339) + `'/><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>administrator</Data><Data Name='TargetDomainName'>ad</Data><Data Name='SubStatus'>0xc000006a</Data><Data Name='LogonType'>` + typ + `</Data><Data Name='WorkstationName'>PC-1</Data><Data Name='ProcessName'>C:\Windows\System32\svchost.exe</Data><Data Name='IpAddress'>` + ip + `</Data></EventData></Event>`
}

func TestWindowsLocalFail(t *testing.T) {
	for _, c := range []struct{ typ, ip, service, wantIP string }{{"5", "-", "windows-local", ""}, {"2", "127.0.0.1", "windows-local", ""}, {"3", "203.0.113.9", "windows", "203.0.113.9"}, {"10", "-", "rdp", ""}} {
		e, f := parse1(NewParser(), "winevent", winFail(c.typ, c.ip))
		if e == nil || f != "Windows: logowania" || e.Service != c.service || e.IP != c.wantIP || e.Outcome != "fail" || e.User != `ad\administrator` {
			t.Fatalf("%v: %+v", c, e)
		}
		if c.service == "windows-local" && (!strings.Contains(e.Text, "svchost.exe") || !strings.Contains(e.Text, "PC-1") || !strings.Contains(e.Text, `ad\administrator`)) {
			t.Fatal(e.Text)
		}
	}
	st := testStore(t)
	if err := st.Ingest(&Payload{Agent: "win", OS: "windows", Batches: []Batch{{Source: "winevent", Name: "Windows: nieudane logowania", Lines: []Line{{S: winFail("5", "-")}}}}}); err != nil {
		t.Fatal(err)
	}
	if l, err := st.Events("kind='login' AND outcome='fail' AND agent='win'", 5); err != nil || len(l) != 1 {
		t.Fatal(err, l)
	}
}

func TestNeverSkipSecurity(t *testing.T) {
	st := testStore(t)
	quiet := func(name string, lines ...string) Batch {
		b := Batch{Source: "container", Name: name}
		for _, l := range lines {
			b.Lines = append(b.Lines, Line{S: l})
		}
		return b
	}
	in := func() {
		t.Helper()
		if err := st.Ingest(&Payload{Agent: "srv", Batches: []Batch{quiet("Windows: nieudane logowania", "x 1.2.3.4"), quiet("Logowania systemowe", "x 1.2.3.4"), quiet("Syslog z 192.168.1.1", "x 1.2.3.4"),
			quiet("Kontener crowdsec", "x 1.2.3.4"), quiet("Kontener adguard", "x 1.2.3.4"), quiet("Kontener grafana", "x 1.2.3.4"), quiet("Kontener aplikacja", "x 1.2.3.4"), quiet("Kontener cadvisor", "x 1.2.3.4")}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		got := ""
		l, _ := st.sourceViews()
		for _, v := range l {
			if v.Skip {
				got += v.Name + ";"
			}
		}
		if got != want {
			t.Fatalf("%q, ma być %q", got, want)
		}
	}
	in()
	check("Kontener aplikacja;Kontener cadvisor;")
	// po restarcie liczniki są puste, ale baza pamięta zdarzenia
	if _, err := st.db.Exec(`INSERT INTO events(ts,agent,source,kind,ip) VALUES(1,'srv','Kontener aplikacja','login','203.0.113.9')`); err != nil {
		t.Fatal(err)
	}
	if err := st.loadHad(); err != nil {
		t.Fatal(err)
	}
	check("Kontener cadvisor;")
}

func TestUserKeyValue(t *testing.T) {
	for line, want := range map[string]string{
		"2026/12/27 18:25:27.564461 [info] webapi: successful login user=home ip=192.168.1.50":                          "home",
		"login failed for user ola from 203.0.113.9":                                                                    "ola",
		`level=error msg="Invalid username or password" uname= remote_addr=203.0.113.9 error="login failed" user="jan"`: "jan",
		"Login failed: account: ewa ip: 203.0.113.9":                                                                    "ewa",
	} {
		e, _ := parse1(NewParser(), "container", line)
		if e == nil || e.User != want {
			t.Errorf("%s\n%+v", line, e)
		}
	}
	st := testStore(t)
	if _, err := st.db.Exec(`INSERT INTO events(ts,kind,ip,user,outcome,text,tag) VALUES(1,'login','192.168.1.50','user=home','ok','Zalogowanie przez Adguard na konto user=home','auto'),(2,'login','192.168.1.51','a=b','ok','x','auto'); DELETE FROM kv WHERE k='` + usersFixed + `'`); err != nil {
		t.Fatal(err)
	}
	if err := st.fixUsers(); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := st.db.QueryRow(`SELECT group_concat(user||'|'||text,';') FROM (SELECT user,text FROM events ORDER BY ts)`).Scan(&got); err != nil || got != "home|Zalogowanie przez Adguard na konto home;a=b|x" {
		t.Fatal(err, got)
	}
}

func TestBehindRemoteProxy(t *testing.T) {
	st := testStore(t)
	now := time.Now().Format("02/Jan/2006:15:04:05 -0700")
	send := func(agent, ip, name, image, line string) int {
		t.Helper()
		var before, after int
		_ = st.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&before)
		if err := st.Ingest(&Payload{Agent: agent, OS: "linux", IPs: []string{ip}, Batches: []Batch{{Source: "file", Name: name, Image: image, Lines: []Line{{S: line}}}}}); err != nil {
			t.Fatal(err)
		}
		_ = st.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&after)
		return after - before
	}
	npm := func(client, to string) string {
		return fmt.Sprintf(`[%s] - 200 200 - GET https projekty.example.com "/" [Client %s] [Length 12] [Gzip -] [Sent-to %s] "M" "-"`, now, client, to)
	}
	direct := func(client string) string {
		return fmt.Sprintf(`%s - - [%s] "GET / HTTP/1.1" 200 5 "-" "M"`, client, now)
	}
	send("www", "192.168.1.52", "Logi npm", "jc21/nginx-proxy-manager", npm("192.168.1.20", "192.168.1.55"))
	send("inna", "192.168.1.60", "Logi x", "nginx", direct("192.168.1.20"))
	for _, c := range []struct {
		name, agent, ip, client string
		want                    int
	}{
		{"powtórka zza proxy", "app", "192.168.1.55", "192.168.1.52", 0},
		{"wejście wprost", "app", "192.168.1.55", "192.168.1.20", 1},
		{"od maszyny, która nie jest proxy", "app", "192.168.1.55", "192.168.1.60", 1},
		{"proxy tam nie przekazuje", "inna", "192.168.1.60", "192.168.1.52", 1},
	} {
		if got := send(c.agent, c.ip, "Logi gateway", "nginx:alpine", direct(c.client)); got != c.want {
			t.Fatal(c.name, got)
		}
	}
	// samo proxy odwiedza własną stronę przez siebie: to prawdziwe żądanie
	if send("www", "192.168.1.52", "Logi npm", "jc21/nginx-proxy-manager", npm("192.168.1.52", "192.168.1.55")) != 1 {
		t.Fatal("żądanie z maszyny proxy")
	}
	// nazwa zamiast adresu i pamięć po restarcie
	send("www", "192.168.1.52", "Logi npm", "", npm("192.168.1.20", "serwer-3.dom.example.com"))
	if err := st.loadHad(); err != nil {
		t.Fatal(err)
	}
	if send("serwer-3", "192.168.1.63", "Logi web", "httpd", direct("192.168.1.52")) != 0 {
		t.Fatal("nazwa celu")
	}
	// proxy, którego log nie mówi, dokąd przekazuje
	send("brama", "192.168.1.70", "Kontener traefik", "traefik:3", direct("192.168.1.20"))
	if send("app", "192.168.1.55", "Logi gateway", "nginx", direct("192.168.1.70")) != 0 {
		t.Fatal("traefik")
	}
}

// Prawdziwe wiersze z UniFi 11.2.51, ze zmienionymi adresami.
func TestUnifiRealLines(t *testing.T) {
	const head = `Dec 30 08:05:07 Dom CEF:0|Ubiquiti|UniFi Network|11.2.51|`
	fw := head + `203|Blocked by Firewall|4|UNIFIcategory=Security UNIFIhost=Dom 😊 proto=TCP spt=55767 dpt=3389 act=blocked app=Other UNIFIrisk=low UNIFIpolicyName=Block outside 3389 UNIFIpolicyType=Firewall UNIFIdirection=incoming deviceInboundInterface=Internet 1 deviceOutboundInterface=Domain src=203.0.113.164 dst=192.168.1.50 UNIFIsrcZone=External UNIFIsrcRegion=PA UNIFIdstZone=Internal UNIFIfirewallPolicy=Block outside 3389 UNIFItotalBytes=52 UNIFItotalPackets=1 UNIFIflowCount=1 UNIFIflowId=null UNIFIutcTime=2026-12-30T07:04:52.499Z msg=203.0.113.164 was blocked from accessing 192.168.1.50 by the Block outside 3389 Firewall Policy.`
	threat := head + `201|Threat Detected and Blocked|7|UNIFIcategory=Security UNIFIhost=Dom 😊 proto=UDP spt=48121 dpt=5913 act=blocked app=Other UNIFIrisk=medium UNIFIpolicyName=CINS Army Reputation List UNIFIpolicyType=IDS/IPS UNIFIdirection=incoming deviceOutboundInterface=Domain src=203.0.113.73 dst=192.168.1.144 UNIFIsrcRegion=US UNIFIdstZone=Internal msg=A network intrusion attempt from 203.0.113.73 to 192.168.1.144 has been detected and blocked.`
	st := testStore(t)
	syslogIn(t, st, fw, threat)
	l, err := st.Events("1=1 AND kind='net'", 5)
	if err != nil || len(l) != 2 {
		t.Fatal(err, l)
	}
	for _, e := range l {
		want := "203.0.113.164 fail fw_block 192.168.1.50 3389 TCP Block outside 3389"
		text := "Zapora zatrzymała połączenie do RDP (3389), reguła Block outside 3389"
		if e.Tag == "threat" {
			want = "203.0.113.73 fail threat 192.168.1.144 5913 UDP CINS Army Reputation List"
			text = "Zapora zatrzymała zagrożenie: CINS Army Reputation List, próba dojścia do portu 5913"
		}
		if got := fmt.Sprintf("%s %s %s %s %d %s %s", e.IP, e.Outcome, e.Tag, e.Target, e.Status, e.Method, e.UA); got != want || e.Text != text {
			t.Errorf("%q\n%q\n%q", got, want, e.Text)
		}
	}
	if x := titles(t, st); x != "" {
		t.Fatal("zatrzymane na wejściu tylko liczymy", x)
	}
	out := strings.NewReplacer("src=203.0.113.73 dst=192.168.1.144", "src=192.168.1.144 dst=203.0.113.73", "incoming", "outgoing").Replace(threat)
	syslogIn(t, st, out)
	if x := titles(t, st); x != "Zapora zatrzymała zagrożenie z Twojej sieci;" {
		t.Fatal(x)
	}
	syslogIn(t, st, strings.Replace(strings.Replace(threat, "Detected and Blocked", "Detected", 1), "act=blocked", "act=allowed", 1))
	if x := titles(t, st); !strings.Contains(x, "UniFi wykryło zagrożenie;") {
		t.Fatal(x)
	}
}
