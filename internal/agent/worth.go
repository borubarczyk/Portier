package agent

import (
	"net/netip"
	"regexp"
	"strings"
)

// Linia kontenera jest warta wysłania, gdy mówi, skąd ktoś przyszedł.

var (
	reAddrish = regexp.MustCompile(`[0-9A-Fa-f:.]{3,}`)
	reV4      = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)
	reAccess  = regexp.MustCompile(`(?i)log[- _]?(?:in|on)|logged|auth|password|credential|denied|bouncer|/v1/|zalogow`)
	dockerAny = netip.MustParsePrefix("172.16.0.0/12")
)

func alnum(c byte) bool { return c >= '0' && c <= '9' || c|32 >= 'a' && c|32 <= 'z' }

func addrsIn(s string) (out []netip.Addr) {
	for _, m := range reAddrish.FindAllStringIndex(s, -1) {
		t := strings.TrimRight(s[m[0]:m[1]], ".")
		if !strings.HasSuffix(t, "::") {
			t = strings.TrimRight(t, ":")
		}
		if !strings.HasPrefix(t, "::") {
			t = strings.TrimLeft(t, ":")
		}
		joined := m[0] > 0 && alnum(s[m[0]-1]) && !strings.HasPrefix(s[m[0]:], ":") // np. v4.0.20.3
		if a, err := netip.ParseAddr(t); err == nil && !joined {
			out = append(out, a.Unmap())
			continue
		}
		if p, err := netip.ParseAddrPort(t); err == nil && !joined {
			out = append(out, p.Addr().Unmap())
			continue
		}
		for _, k := range reV4.FindAllStringIndex(t, -1) {
			if k[0] > 0 && (alnum(t[k[0]-1]) || t[k[0]-1] == '.') || k[0] == 0 && joined || k[1] < len(t) && t[k[1]] != ':' {
				continue
			}
			if a, err := netip.ParseAddr(t[k[0]:k[1]]); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

// Worth: czy linia podaje czyjś adres. Adres z sieci kontenerów mówi tylko, że
// rozmawiają ze sobą programy, więc liczy się dopiero przy logowaniu.
func Worth(s string, docker []netip.Prefix) bool {
	inner := false
next:
	for _, a := range addrsIn(s) {
		if a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		for _, p := range docker {
			if p.Contains(a) {
				inner = true
				continue next
			}
		}
		return true
	}
	return inner && reAccess.MatchString(s)
}
