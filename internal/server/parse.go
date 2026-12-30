package server

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Parser zamienia surowe linie w zdarzenia. Pamięta krótko procesy sshd, żeby
// jednej próby logowania nie policzyć dwa razy.
type Parser struct {
	sshSeen  map[string]int64
	web      map[string]bool  // „maszyna|źródło”: czytaj żądania WWW także z tej aplikacji
	bouncers map[string]int64 // bouncery CrowdSec widziane w logach
}

func NewParser() *Parser { return &Parser{sshSeen: map[string]int64{}} }

var (
	reNPM = regexp.MustCompile(`^\[([^\]]+)\] (?:\S+ (\S+) )?(\S+) - (\S+) (\S+) (\S+) "(.*?)" \[Client ([^\]]+)\] \[Length ([^\]]*)\] \[Gzip [^\]]*\] (?:\[Sent-to ([^\]]*)\] )?"(.*?)" "(.*)"`)
	// format "combined", opcjonalnie poprzedzony nazwą hosta
	// przed adresem bywa nazwa strony, także bez kropki: „zabbix:8080 192.168.1.2 - - […”
	reCombined = regexp.MustCompile(`^(?:(\[[0-9a-fA-F:]+\]|[\w.-]+?)(?::\d+)? )?([0-9a-fA-F.:]+) \S+ (.+?) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?`)
	// HAProxy: adres:port [czas] wejście wyjście/serwer czasy kod bajty … "METODA ścieżka"
	reHAProxy    = regexp.MustCompile(`^([0-9a-fA-F.:]+):\d+ \[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d)[.\d]*\] (\S+) (\S+)/(\S+) [-\d/+]+ (\d{3}) .*"(\S+) (\S+)[^"]*"$`)
	reCrowdSec   = regexp.MustCompile(`\) (\S+) by ip (\S+) .*: (\S+) ban on Ip`)
	reSyslog     = regexp.MustCompile(`^(?:<\d+>)?(?:1 )?(\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([\w./@()-]+?)(?:\[(\d+)\])?(?::| \S+ \S+ (?:-|\[.*?\])) ?(.*)$`)
	reSyslogHead = regexp.MustCompile(`^(?:<\d+>)?[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (?:\S+ )?haproxy(?:\[\d+\])?: `)
	rePri        = regexp.MustCompile(`^<\d+>`)
	rePHPFPM     = regexp.MustCompile(`^\S+ -\s+\S*\s*\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4} "[A-Z]+ \S+" \d{3}\s*$`)
	reCrowdBox   = regexp.MustCompile(`(?i)crowdsec`)
	reANSI       = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")

	reAccepted   = regexp.MustCompile(`^Accepted (\S+) for (.*) from (\S+) port \d+(?: ssh2)?(?:: (.*))?$`)
	reFailed     = regexp.MustCompile(`^(?:error: )?(?:Failed (\S+)|maximum authentication attempts exceeded) for (invalid user )?(.*) from (\S+) port \d+(?: ssh2.*)?$`)
	reInvalid    = regexp.MustCompile(`^Invalid user (.*) from (\S+)(?: port \d+)?$`)
	reClosedAuth = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (authenticating|invalid) user (.*) (\S+) port \d+ \[preauth\]$`)
	reDisc       = regexp.MustCompile(`^Disconnected from user (.*) (\S+) port \d+$`)
	reSudo       = regexp.MustCompile(`^\s*(\S+) : (.*?)TTY=.*?USER=(\S+) ;.*?COMMAND=(.*)$`)
	reKV         = regexp.MustCompile(`([A-Za-z_][\w.]*)=("(?:[^"\\]|\\.)*"|\S*)`)
	reCEFKey     = regexp.MustCompile(`(?:^| )([A-Za-z][\w.]*)=`)
	reIPAny      = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}`)
	reIPKey      = regexp.MustCompile(`(?i)(?:x-forwarded-for|remote[_ ]?(?:addr|ip|host)|client[_ ]?(?:ip|addr|host)?|src(?:[_ ]?ip)?|source|from|rhost|ip[_ ]?address|\bip|addr(?:ess)?)["']?\s*[:=]?\s*["'\[(]*((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})`)
	reUserEq     = regexp.MustCompile(`(?i)\b(?:user ?name|preferred_username|uname|suser|duser|user|login|account|email)["']?(?:=|\s*:\s*|\s=\s)["']?([^\s"',;\]()=]+)`)
	reUserKey    = regexp.MustCompile(`(?i)\b(?:user ?name|preferred_username|suser|duser|user|login|account|email)["']?\s+["']?([^\s"',;\]()=]+)(?:[\s"',;\]()]|$)`)
	reFailColon  = regexp.MustCompile(`(?i)login failed: '?([^\s'"(]+)'?`)
	reAuthCtx    = regexp.MustCompile(`(?i)log[- _]?in|logon|logged[- ]in|authent|\bauth\b|password|credential|sign[- _]?in|access denied|unauthori[sz]ed|zalogowa`)
	reFailWord   = regexp.MustCompile(`(?i)fail|invalid|denied|incorrect|bad password|unauthori[sz]ed|reject|wrong|login_error|nieudan|not allowed|locked`)
	reOKWord     = regexp.MustCompile(`(?i)success|accepted|logged[- ]in|authenticated|granted|type="?LOGIN"?(?:[,\s]|$)|zalogowan`)
	reLoginPath  = regexp.MustCompile(`(?i)(?:^|/)(?:wp-login\.php|log-?in|sign-?in|logon|auth(?:enticate)?|session|sessions|token|tokens|login-actions/authenticate|users/authenticatebyname)(?:\.\w+)?/?$`)
	reProxyImage = regexp.MustCompile(`(?i)nginx|traefik|caddy|httpd|apache|haproxy|swag|envoy`)
	reWinNoise   = regexp.MustCompile(`^(?:|-|LOCAL|::1|127\..*)$`)
)

func cleanIP(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "\"'")
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone("").String()
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]\"'"))
	if err != nil || a.IsUnspecified() {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

func usableIP(s string) string {
	ip := cleanIP(s)
	if ip == "" || netip.MustParseAddr(ip).IsLoopback() {
		return ""
	}
	return ip
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// Parse zwraca zdarzenie i nazwę rozpoznanego formatu. Brak zdarzenia przy
// niepustej nazwie oznacza: format znany, ale linia nie dotyczy dostępu.
func (p *Parser) Parse(agent string, b *Batch, ln Line, tz int, now time.Time) (*Event, string) {
	s := strings.TrimRight(strings.ToValidUTF8(ln.S, "?"), "\r\n")
	ts := ln.T
	if ts == 0 {
		ts = now.UnixMilli()
	}
	mk := func(e *Event, f string) (*Event, string) {
		if e == nil {
			return nil, f
		}
		e.Agent, e.Source = agent, b.Name
		if e.Ts == 0 {
			e.Ts = ts
		}
		// zegar innej maszyny może się spieszyć
		if e.Ts > now.UnixMilli()+60000 {
			e.Ts = now.UnixMilli()
		}
		e.Raw, e.Path, e.UA = clip(s, 1500), clip(e.Path, 500), clip(e.UA, 300)
		e.User, e.Target = clip(e.User, 100), clip(e.Target, 200)
		enrich(e)
		return e, f
	}
	if b.Source == "winevent" {
		e, f := p.parseWindows(agent, s)
		return mk(e, f)
	}
	if b.Source == "nexterm" {
		return mk(parseNexterm(s), "Nexterm")
	}
	s = reANSI.ReplaceAllString(s, "")
	if reArrAuth.MatchString(s) {
		return mk(parseArr(s, strings.ToLower(strings.TrimPrefix(b.Name, appSource)), tz), "Sonarr i pokrewne")
	}
	if rePHPFPM.MatchString(s) {
		return nil, webDup // to samo żądanie zapisał już serwer WWW, który je przekazał
	}
	if e, f := parseQBittorrent(s, tz); f != "" {
		return mk(e, f)
	}
	if e, f := parseVNC(s, tz); f != "" {
		return mk(e, f)
	}
	if e, ok := parseAccess(s); ok {
		if b.Source == "container" && p.skipContainerWeb(agent, b, e) {
			return nil, webDup
		}
		return mk(e, "Dostęp WWW")
	}

	if i := reSyslogHead.FindStringIndex(s); true {
		x := s
		if i != nil {
			x = s[i[1]:]
		}
		if m := reHAProxy.FindStringSubmatch(x); m != nil {
			ip := cleanIP(m[1])
			if ip == "" || (b.Source == "container" && isDockerIP(ip)) {
				return nil, "HAProxy (ruch między kontenerami pominięty)"
			}
			e := &Event{Kind: "web", IP: ip, Target: strings.TrimSuffix(m[3], "~"), Method: m[7], Path: m[8]}
			if e.Target == "dockerfrontend" {
				e.Target = dockerAPI
			}
			e.Status, _ = strconv.Atoi(m[6])
			if t, err := time.ParseInLocation("02/Jan/2006:15:04:05", m[2], time.FixedZone("", tz)); err == nil {
				e.Ts = t.UnixMilli()
			}
			return mk(e, "HAProxy")
		}
	}
	if m := reCrowdSec.FindStringSubmatch(s); m != nil {
		if ip := usableIP(m[2]); ip != "" {
			return mk(&Event{Kind: "net", Service: "crowdsec", IP: ip, Outcome: "fail", Tag: "crowdsec", Text: "CrowdSec zablokował adres na " + m[3] + " za " + m[1]}, "CrowdSec")
		}
	}
	if b.Source == "container" && strings.Contains(s, "/v1/") && (p.noteBouncer(s, ts) || strings.Contains(s, "bouncer") || reCrowdBox.MatchString(b.Name+" "+b.Image) && reHTTPLine.MatchString(s)) {
		return nil, "CrowdSec (odpytywanie przez bouncery)"
	}
	body, ident, pid := s, "", ""
	if m := reSyslog.FindStringSubmatch(s); m != nil {
		body, ident, pid = m[5], m[3], m[4]
		if ln.T == 0 {
			if t := syslogTime(m[1], tz, now); t > 0 {
				ts = t
			}
		}
	}
	base := ident[strings.LastIndex(ident, "/")+1:]
	if strings.HasPrefix(base, "sshd") {
		return mk(p.parseSSH(agent, pid, body, now), "SSH")
	}
	if base == "sudo" {
		if m := reSudo.FindStringSubmatch(body); m != nil {
			e := &Event{Kind: "sudo", Service: "sudo", User: m[1], Target: m[3], Path: m[4], Outcome: "ok"}
			if strings.Contains(m[2], "incorrect password") || strings.Contains(m[2], "NOT in sudoers") {
				e.Outcome = "fail"
			}
			return mk(e, "sudo")
		}
		return nil, "sudo"
	}
	if i := strings.Index(s, "CEF:0|"); i >= 0 {
		e, f := parseCEF(s[i:])
		return mk(e, f)
	}
	if strings.Contains(s, "SRC=") && strings.Contains(s, "DST=") {
		return mk(parseFirewall(s), "Zapora sieciowa")
	}
	if i := strings.IndexByte(body, '{'); i >= 0 && strings.HasSuffix(strings.TrimSpace(body), "}") {
		var obj map[string]any
		if json.Unmarshal([]byte(body[i:]), &obj) == nil {
			flat := map[string]string{}
			flatten(flat, "", obj, 0)
			if e := jsonAccess(flat); e != nil {
				if b.Source == "container" && p.skipContainerWeb(agent, b, e) {
					return nil, webDup
				}
				return mk(e, "Dostęp WWW (JSON)")
			}
			body = body[:i] + kvString(flat)
		}
	}
	if e := logfmtAccess(body); e != nil {
		if b.Source == "container" && p.skipContainerWeb(agent, b, e) {
			return nil, webDup
		}
		return mk(e, "Dostęp WWW (logfmt)")
	}
	if e := parseGeneric(body, serviceName(b, base)); e != nil {
		return mk(e, "Rozpoznane automatycznie")
	}
	return nil, ""
}

// Aplikacje za proxy powtarzają w swoich logach ten sam ruch. Z kontenerów
// bierzemy więc żądania tylko wtedy, gdy kontener sam jest serwerem WWW.
// Wyjątkiem jest źródło, dla którego ktoś włączył czytanie w panelu, bo otwiera
// aplikację z pominięciem proxy.
func (p *Parser) skipContainerWeb(agent string, b *Batch, e *Event) bool {
	if isDockerIP(e.IP) {
		return true
	}
	return !reProxyImage.MatchString(b.Image) && !p.web[agent+"|"+b.Name]
}

const webDup = "HTTP (pominięte, widać je w proxy)"

func serviceName(b *Batch, ident string) string {
	if b.Source == "syslog" && ident != "" {
		return ident
	}
	n := strings.TrimPrefix(b.Name, "Kontener ")
	return n
}

func syslogTime(s string, tz int, now time.Time) int64 {
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700"} {
		if t, err := time.Parse(f, s); err == nil {
			return t.UnixMilli()
		}
	}
	loc := time.FixedZone("", tz)
	if t, err := time.ParseInLocation("2006-01-02T15:04:05.999999999", s, loc); err == nil {
		return t.UnixMilli()
	}
	if t, err := time.ParseInLocation("Jan _2 15:04:05", s, loc); err == nil {
		t = t.AddDate(now.In(loc).Year(), 0, 0)
		if t.After(now.Add(48 * time.Hour)) { // log z końca zeszłego roku
			t = t.AddDate(-1, 0, 0)
		}
		return t.UnixMilli()
	}
	return 0
}

func parseAccess(s string) (*Event, bool) {
	const tl = "02/Jan/2006:15:04:05 -0700"
	if m := reNPM.FindStringSubmatch(s); m != nil {
		ip := cleanIP(m[8])
		t, err := time.Parse(tl, m[1])
		if ip == "" || err != nil {
			return nil, false
		}
		st, _ := strconv.Atoi(m[3])
		return &Event{Ts: t.UnixMilli(), Kind: "web", IP: ip, Method: m[4], Target: m[6], Path: m[7], Status: st, UA: m[11], Via: m[10]}, true
	}
	if m := reCombined.FindStringSubmatch(s); m != nil {
		ip := cleanIP(m[2])
		t, err := time.Parse(tl, m[4])
		if ip == "" || err != nil {
			return nil, false
		}
		st, _ := strconv.Atoi(m[6])
		e := &Event{Ts: t.UnixMilli(), Kind: "web", IP: ip, Target: m[1], Status: st, UA: m[9]}
		if m[3] != "-" {
			e.User = m[3]
		}
		if f := strings.Split(m[5], " "); len(f) >= 2 {
			e.Method, e.Path = f[0], f[1]
		} else {
			e.Path = m[5]
		}
		return e, true
	}
	return nil, false
}

func flatten(out map[string]string, pre string, v any, depth int) {
	switch x := v.(type) {
	case map[string]any:
		if depth > 3 {
			return
		}
		for k, y := range x {
			if pre != "" {
				k = pre + "." + k
			}
			flatten(out, k, y, depth+1)
		}
	case []any:
		if len(x) > 0 {
			flatten(out, pre, x[0], depth+1)
		}
	case string:
		out[strings.ToLower(pre)] = x
	case float64:
		out[strings.ToLower(pre)] = strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		out[strings.ToLower(pre)] = strconv.FormatBool(x)
	}
}

func pick(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := m[k]; v != "" && v != "-" {
			return v
		}
	}
	return ""
}

func jsonAccess(m map[string]string) *Event {
	ip := cleanIP(pick(m, "request.client_ip", "request.remote_ip", "clienthost", "remote_addr", "client_ip", "clientip", "remote_ip", "ip", "client"))
	path := pick(m, "request.uri", "requestpath", "request_uri", "uri", "path", "url")
	st, _ := strconv.Atoi(pick(m, "status", "downstreamstatus", "status_code", "response_status"))
	if ip == "" || path == "" || st < 100 || st > 599 {
		return nil
	}
	e := &Event{Kind: "web", IP: ip, Path: path, Status: st,
		Method: pick(m, "request.method", "requestmethod", "request_method", "method"),
		Target: pick(m, "request.host", "requesthost", "http_host", "server_name", "host", "vhost"),
		User:   pick(m, "user_id", "clientusername", "remote_user"),
		UA:     pick(m, "request.headers.user-agent", "request_user-agent", "http_user_agent", "user_agent")}
	switch t := pick(m, "ts", "startutc", "time_iso8601", "time", "timestamp"); {
	case t == "":
	default:
		if f, err := strconv.ParseFloat(t, 64); err == nil && f > 1e9 && f < 1e10 {
			e.Ts = int64(f * 1000)
		} else if x, err := time.Parse(time.RFC3339Nano, t); err == nil {
			e.Ts = x.UnixMilli()
		}
	}
	return e
}

// logfmtAccess czyta żądania zapisane jako klucz=wartość, np. z Grafany.
func logfmtAccess(s string) *Event {
	if !strings.Contains(s, "status=") || !strings.Contains(s, "method=") || !strings.Contains(s, "path=") {
		return nil
	}
	m := map[string]string{}
	for _, x := range reKV.FindAllStringSubmatch(s, -1) {
		m[strings.ToLower(x[1])] = strings.Trim(x[2], `"`)
	}
	return jsonAccess(m)
}

func kvString(m map[string]string) string {
	var b strings.Builder
	for k, v := range m {
		fmt.Fprintf(&b, "%s=%q ", k[strings.LastIndex(k, ".")+1:], v)
	}
	return b.String()
}

func (p *Parser) parseSSH(agent, pid, msg string, now time.Time) *Event {
	key := agent + "/" + pid
	seen := func(mark bool) bool {
		_, ok := p.sshSeen[key]
		if mark && pid != "" {
			if len(p.sshSeen) > 5000 {
				for k, t := range p.sshSeen {
					if now.Unix()-t > 600 {
						delete(p.sshSeen, k)
					}
				}
			}
			p.sshSeen[key] = now.Unix()
		}
		return ok && pid != ""
	}
	fail := func(user, ip, how, tag string) *Event {
		ip = cleanIP(ip)
		if ip == "" {
			return nil
		}
		return &Event{Kind: "login", Service: "ssh", Outcome: "fail", User: user, IP: ip, Method: how, Tag: tag}
	}
	if m := reAccepted.FindStringSubmatch(msg); m != nil {
		delete(p.sshSeen, key)
		ip := cleanIP(m[3])
		if ip == "" {
			return nil
		}
		return &Event{Kind: "login", Service: "ssh", Outcome: "ok", Method: m[1], User: m[2], IP: ip, UA: m[4]}
	}
	if m := reInvalid.FindStringSubmatch(msg); m != nil {
		seen(true)
		p.sshSeen[key+"/i"] = now.Unix()
		return fail(m[1], m[2], "", "no_user")
	}
	if m := reFailed.FindStringSubmatch(msg); m != nil {
		if m[1] == "" { // "maximum attempts" tylko podsumowuje wcześniejsze próby
			return nil
		}
		if _, first := p.sshSeen[key+"/i"]; m[2] != "" && first && pid != "" {
			delete(p.sshSeen, key+"/i")
			return nil
		}
		seen(true)
		tag := ""
		if m[2] != "" {
			tag = "no_user"
		}
		return fail(m[3], m[4], m[1], tag)
	}
	if m := reClosedAuth.FindStringSubmatch(msg); m != nil {
		if seen(true) {
			return nil
		}
		return fail(m[2], m[3], "", "")
	}
	if m := reDisc.FindStringSubmatch(msg); m != nil {
		if ip := cleanIP(m[2]); ip != "" {
			return &Event{Kind: "logout", Service: "ssh", User: m[1], IP: ip}
		}
	}
	return nil
}

var (
	reCEFBlock  = regexp.MustCompile(`(?i)\b(?:block(?:ed)?|den(?:y|ied)|drop(?:ped)?|reject(?:ed)?)\b`)
	reCEFThreat = regexp.MustCompile(`\b(?:threat|intrusion|ips|ids)\b`)
	reCEFVPN    = regexp.MustCompile(`(?i)\bvpn\b.*\b(?:connect|disconnect|login|auth)`)
	reCEFWho    = regexp.MustCompile(`(?i)^(?:vpn (?:client|user) )?(\S.{0,60}?) (?:has |was )?(?:dis)?connected\b`)
)

func parseCEF(s string) (*Event, string) {
	var parts []string
	var cur strings.Builder
	i := 0
	for ; i < len(s) && len(parts) < 7; i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		case s[i] == '|':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(s[i])
		}
	}
	if len(parts) < 7 {
		return nil, ""
	}
	ext := s[i:]
	kv := map[string]string{}
	idx := reCEFKey.FindAllStringSubmatchIndex(ext, -1)
	for n, m := range idx {
		end := len(ext)
		if n+1 < len(idx) {
			end = idx[n+1][0]
		}
		kv[strings.ToLower(ext[m[2]:m[3]])] = strings.TrimSpace(ext[m[1]:end])
	}
	name, product := parts[5], parts[2]
	format := "CEF: " + product
	src, dst := usableIP(kv["src"]), usableIP(kv["dst"])
	ip := orHost(src, usableIP(pick(kv, "unificlientip", "sourcetranslatedaddress", "dst")))
	e := &Event{IP: ip, Kind: "net", Service: strings.ToLower(strings.Fields(product + " cef")[0]),
		User: pick(kv, "unifiadmin", "suser", "duser"), Text: pick(kv, "msg"), Target: product}
	if e.Text == "" {
		e.Text = name
	}
	l := strings.ToLower(name + " " + kv["unifisubcategory"] + " " + kv["unificategory"])
	blocked := reCEFBlock.MatchString(pick(kv, "act", "unifiaction")) || reCEFBlock.MatchString(name)
	threat := reCEFThreat.MatchString(l)
	if src != "" && (blocked || threat) { // zapora: kto, dokąd i na jaki port
		e.Target, e.Method = orHost(dst, product), strings.ToUpper(pick(kv, "proto"))
		e.Status, _ = strconv.Atoi(pick(kv, "dpt"))
		if blocked {
			e.Outcome = "fail"
		}
		e.UA = pick(kv, "unifipolicyname", "unififirewallpolicy") // nazwa reguły albo listy
	}
	switch {
	case threat:
		e.Tag = "threat"
	case blocked && src != "":
		e.Tag, e.Service = "fw_block", "zapora"
	case reCEFVPN.MatchString(name):
		e.Service = "vpn"
		if e.User == "" {
			e.User = pick(kv, "unifivpnuser", "unifivpnusername", "unifiusername", "unifiuser", "unificlientalias", "unificlientname", "unificlienthostname", "shost")
		}
		if m := reCEFWho.FindStringSubmatch(e.Text); e.User == "" && m != nil {
			e.User = m[1]
		}
		if x := usableIP(e.User); x != "" {
			e.User = ""
		}
		e.IP = orHost(src, usableIP(pick(kv, "unifiremoteip", "unificlientremoteip", "unificlientpublicip", "unificlientwanip", "unificlientip")))
		switch e.Kind = "login"; {
		case strings.Contains(strings.ToLower(name), "disconnect"):
			e.Kind = "logout"
		case reFailWord.MatchString(name):
			e.Outcome = "fail"
		default:
			e.Outcome = "ok"
		}
	case kv["unifiadmin"] != "" && (strings.Contains(l, "access") || strings.Contains(l, "login") || strings.Contains(l, "logged")),
		reAuthCtx.MatchString(name):
		e.Kind, e.Outcome = "login", "ok"
		if reFailWord.MatchString(name + " " + e.Text) {
			e.Outcome = "fail"
		}
	}
	if e.IP == "" && e.Tag == "" && e.Kind == "net" {
		return nil, format
	}
	return e, format
}

func parseFirewall(s string) *Event {
	kv := map[string]string{}
	for _, m := range reKV.FindAllStringSubmatch(s, -1) {
		if _, dup := kv[m[1]]; !dup {
			kv[m[1]] = m[2]
		}
	}
	src, dst := usableIP(kv["SRC"]), usableIP(kv["DST"])
	if src == "" {
		return nil
	}
	e := &Event{Kind: "net", Service: "zapora", IP: src, Target: dst, Method: kv["PROTO"]}
	// interesuje nas strona z internetu
	if isPrivate(src) && dst != "" && !isPrivate(dst) {
		e.IP, e.Target = dst, src
	}
	e.Status, _ = strconv.Atoi(kv["DPT"])
	head, _, _ := strings.Cut(s, "SRC=")
	u := strings.ToUpper(head)
	if strings.Contains(u, "DROP") || strings.Contains(u, "BLOCK") || strings.Contains(u, "REJECT") || strings.Contains(u, "DENY") || strings.Contains(u, "-D-") || strings.Contains(u, "-D]") || strings.Contains(u, "-R-") {
		e.Outcome, e.Tag = "fail", "fw_block"
	}
	return e
}

// parseGeneric radzi sobie z nieznanymi aplikacjami: szuka adresu, konta
// i słów mówiących o udanym lub nieudanym logowaniu.
func parseGeneric(s, service string) *Event {
	if !reAuthCtx.MatchString(s) {
		return nil
	}
	fail, ok := reFailWord.MatchString(s), reOKWord.MatchString(s)
	if !fail && !ok {
		return nil
	}
	ip := ""
	for _, m := range reIPKey.FindAllStringSubmatch(s, -1) {
		if ip = usableIP(m[1]); ip != "" {
			break
		}
	}
	if ip == "" {
		for _, c := range reIPAny.FindAllString(s, -1) {
			if ip = usableIP(c); ip != "" {
				break
			}
		}
	}
	if ip == "" {
		return nil
	}
	e := &Event{Kind: "login", Service: service, IP: ip, Outcome: "ok", Tag: "auto"}
	if fail {
		e.Outcome = "fail"
	}
	if m := reFailColon.FindStringSubmatch(s); m != nil && !strings.ContainsAny(m[1], ":=") {
		e.User = m[1]
		return e
	}
	// „login user=ola”: zapis klucz=wartość jest pewniejszy niż dwa słowa obok siebie
	for _, m := range append(reUserEq.FindAllStringSubmatch(s, -1), reUserKey.FindAllStringSubmatch(s, -1)...) {
		switch u := strings.TrimRight(m[1], ".:"); strings.ToLower(u) {
		case "", "-", "--", "null", "none", "from", "failed", "failure", "success", "successful", "successfully", "not", "is", "or", "and", "for", "attempt", "has", "was", "with", "error", "name", "id", "denied", "true", "false", "in", "logged", "authentication", "password", "to", "by":
		default:
			if usableIP(u) == "" {
				e.User = u
				return e
			}
		}
	}
	return e
}

type winEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Channel string `xml:"Channel"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
	TS struct {
		User    string `xml:"User"`
		Address string `xml:"Address"`
	} `xml:"UserData>EventXML"`
}

var winReason = map[string]string{
	"0xc0000064": "no_user", "0xc000006a": "bad_password", "0xc0000234": "locked",
	"0xc0000072": "disabled", "0xc0000071": "expired",
}

// Rodzaj logowania z pola LogonType.
var winLogon = map[string]string{"2": "konsola", "3": "sieć", "4": "zadanie", "5": "usługa", "7": "odblokowanie", "8": "sieć", "9": "inne konto", "10": "pulpit zdalny", "11": "konsola"}

func (p *Parser) parseWindows(agent, s string) (*Event, string) {
	var w winEvent
	if xml.Unmarshal([]byte(s), &w) != nil {
		return nil, ""
	}
	d := map[string]string{}
	for _, x := range w.Data {
		d[x.Name] = x.Value
	}
	e := &Event{Kind: "login"}
	if t, err := time.Parse(time.RFC3339Nano, w.System.TimeCreated.SystemTime); err == nil {
		e.Ts = t.UnixMilli()
	}
	switch id := w.System.EventID; {
	case w.System.Channel == "Application":
		var txt []string
		for _, x := range w.Data {
			txt = append(txt, strings.TrimSpace(x.Value))
		}
		x, f := parseVNC(strings.Join(txt, " "), 0)
		if x != nil {
			x.Ts = e.Ts
		}
		return x, orHost(f, "Windows: VNC")
	case strings.HasPrefix(w.System.Channel, "OpenSSH"):
		x := p.parseSSH(agent, "", strings.TrimSpace(d["payload"]), time.Now())
		if x != nil {
			x.Ts = e.Ts
		}
		return x, "Windows: SSH"
	case strings.Contains(w.System.Channel, "TerminalServices"):
		if reWinNoise.MatchString(w.TS.Address) {
			return nil, "Windows: RDP"
		}
		e.Service, e.User, e.IP = "rdp", w.TS.User, cleanIP(w.TS.Address)
		switch id {
		case 21:
			e.Outcome = "ok"
		case 25:
			e.Outcome, e.Method = "ok", "reconnect"
		case 24:
			e.Kind = "logout"
		default:
			return nil, "Windows: RDP"
		}
		if e.IP == "" {
			return nil, "Windows: RDP"
		}
		return e, "Windows: RDP"
	case id == 4625:
		e.IP = usableIP(d["IpAddress"])
		e.Outcome, e.User = "fail", d["TargetUserName"]
		if dom := d["TargetDomainName"]; dom != "" && dom != "-" && e.User != "" {
			e.User = dom + `\` + e.User
		}
		e.Service = "windows"
		if d["LogonType"] == "10" {
			e.Service = "rdp"
		}
		val := func(k string) string {
			if x := strings.TrimSpace(d[k]); x != "-" {
				return x
			}
			return ""
		}
		if e.IP == "" { // próba na samej maszynie albo Windows nie podał skąd
			e.Method, e.UA = orHost(winLogon[d["LogonType"]], "inny"), val("ProcessName")
			if d["LogonType"] != "10" {
				e.Service = "windows-local"
			}
			if ws := val("WorkstationName"); ws != "" {
				e.Target = ws
			}
		}
		if e.Tag = winReason[strings.ToLower(d["SubStatus"])]; e.Tag == "" {
			e.Tag = winReason[strings.ToLower(d["Status"])]
		}
		return e, "Windows: logowania"
	}
	return nil, "Windows"
}

func unescapePath(p string) string {
	for i := 0; i < 2; i++ {
		q, err := url.PathUnescape(p)
		if err != nil || q == p {
			break
		}
		p = q
	}
	return p
}
