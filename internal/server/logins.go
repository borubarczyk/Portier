package server

import (
	"portier/internal/proto"
	"regexp"
	"strings"
	"time"
)

// Logowania do panelu qBittorrenta i do VNC. Formaty pochodzą z kodu źródłowego
// programów, a dla RealVNC z dokumentacji producenta i cudzych przykładów.

var reQBit = regexp.MustCompile(`^\(([NIWC])\) (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d) - (.*)$`)
var reAddr = regexp.MustCompile(`[0-9a-fA-F:.]{3,}`)

// parseQBittorrent nie szuka słów „success” i „failure”, bo log jest w języku
// programu. Zawsze jednak sukces ma poziom N i kończy się adresem, a porażka
// ma poziom W i po adresie podaje konto.
func parseQBittorrent(s string, tz int) (*Event, string) {
	const format = "qBittorrent"
	m := reQBit.FindStringSubmatch(s)
	if m == nil {
		return nil, ""
	}
	if !proto.QBitLogin.MatchString(s) {
		return nil, format
	}
	e := &Event{Kind: "login", Service: "qbittorrent"}
	if t, err := time.ParseInLocation("2006-01-02T15:04:05", m[2], time.FixedZone("", tz)); err == nil {
		e.Ts = t.UnixMilli()
	}
	rest := ""
	for _, x := range reAddr.FindAllStringIndex(m[3], -1) {
		ip := strings.TrimRight(m[3][x[0]:x[1]], ".")
		if !strings.HasPrefix(ip, "::") {
			ip = strings.TrimPrefix(ip, ":") // „IP:2001:db8::1” bez odstępu
		}
		if e.IP = usableIP(ip); e.IP != "" {
			rest = strings.Trim(m[3][x[1]:], " .。")
			break
		}
	}
	switch {
	case e.IP == "":
		return nil, format
	case m[1] == "N" && rest == "":
		e.Outcome = "ok"
	case m[1] == "W" && rest != "":
		e.Outcome = "fail"
		if i := strings.IndexAny(rest, ":："); i >= 0 {
			e.User = strings.TrimSpace(strings.TrimLeft(rest[i:], ":："))
		}
	default:
		return nil, format
	}
	return e, format
}

var (
	reUltraTime = regexp.MustCompile(`^(\d\d/\d\d/\d{4} \d\d:\d\d:\d\d)\t(.*)$`)
	// samo „Connection received from” to połączenie, a nie logowanie
	reUltra      = regexp.MustCompile(`^(?:(Password authentication accepted from|Authentication accepted from)|Invalid attempt from client|Connection rejected from client) (\S+)(?: using (.*) account)?(?: \(\w+\) \(ID:-?\d+\))?\s*$`)
	reUltraOther = regexp.MustCompile(`^(?:Connection received from|Client \S+.* disconnected|Viewer message:)`)
	reTight      = regexp.MustCompile(`^Authentication (?:(passed by)|failed from) (\S+)$`)
	// Connections: authenticated: 192.0.2.1::5555 (TCP), as jan (f permissions)
	// Connections: authenticated: jan@example.com (from 192.0.2.1::5555), as jan (d permissions)
	// Connections: disconnected: 192.0.2.1::5555 (TCP) ([AuthFailure] …)
	reReal     = regexp.MustCompile(`(?:^|: )Connections: (?:(authenticated)|disconnected|connected): (?:\S+ \(from )?\[?([0-9a-fA-F:.]+?)\]?::\d+\)?(?: \(\w+\))?((?:[ ,].*)?)$`)
	reRealUser = regexp.MustCompile(`^, as (.+?)(?: \(\w+ permissions\))?$`)
)

func parseVNC(s string, tz int) (*Event, string) {
	e := &Event{Kind: "login", Service: "vnc", Outcome: "fail"}
	format, ok, ip := "", "", ""
	if m := reUltraTime.FindStringSubmatch(s); m != nil {
		if t, err := time.ParseInLocation("02/01/2006 15:04:05", m[1], time.FixedZone("", tz)); err == nil {
			e.Ts = t.UnixMilli()
		}
		if u := reUltra.FindStringSubmatch(m[2]); u != nil {
			format, ok, ip, e.User = "UltraVNC", u[1], u[2], strings.TrimSpace(u[3])
		} else if reUltraOther.MatchString(m[2]) {
			return nil, "UltraVNC"
		}
	} else if m := reTight.FindStringSubmatch(s); m != nil {
		format, ok, ip = "TightVNC", m[1], m[2]
	} else if m := reReal.FindStringSubmatch(s); m != nil {
		format, ok, ip = "RealVNC", m[1], m[2]
		if u := reRealUser.FindStringSubmatch(m[3]); u != nil {
			e.User = u[1]
		}
		if ok == "" && !strings.Contains(m[3], "([AuthFailure]") {
			return nil, format
		}
	}
	if e.IP = usableIP(ip); e.IP == "" {
		return nil, format
	}
	if ok != "" {
		e.Outcome = "ok"
	}
	return e, format
}
