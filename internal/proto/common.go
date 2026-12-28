// Package proto to wspólny język agenta i serwera.
package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Version ustawia budowanie obrazu.
var (
	Version = "dev"
	Built   = "0" // czas zapisu wersji w repozytorium, w sekundach
)

func BuiltAt() int64 {
	n, _ := strconv.ParseInt(Built, 10, 64)
	return n
}

var reVersion = regexp.MustCompile(`^[0-9a-f]{40}$`)

// IsVersion: czy to wersja z GitHuba, a nie zbudowana samodzielnie.
func IsVersion(v string) bool { return reVersion.MatchString(v) }

// Env czyta zmienną środowiskową albo daje wartość domyślną.
func Env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func OrHost(h, alt string) string {
	if h == "" {
		return alt
	}
	return h
}

func IsPrivate(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && (a.IsLoopback() || PrivateAddr(a))
}

// PrivateAddr: adres z Twojej sieci, także z publicznych zakresów w PORTIER_LAN.
func PrivateAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	for _, p := range ownLAN() {
		if p.Contains(a) {
			return true
		}
	}
	return a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// OverlapsLAN: sieć zahacza o publiczne zakresy z PORTIER_LAN.
func OverlapsLAN(p netip.Prefix) bool {
	return slices.ContainsFunc(ownLAN(), p.Overlaps)
}

// W IPv6 urządzenia domowe mają adresy publiczne, więc trzeba podać swój zakres.
var ownLAN = sync.OnceValue(func() (out []netip.Prefix) {
	for _, s := range strings.Split(Env("PORTIER_LAN", ""), ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := ParsePrefix(s)
		if err != nil {
			log.Printf("PORTIER_LAN: %s: %v", s, err)
			continue
		}
		out = append(out, p)
	}
	return
})

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

var reDomain = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)

func CleanDomain(s string) string {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) > 253 || !reDomain.MatchString(s) {
		return ""
	}
	return s
}

// ParseARP czyta tablicę sąsiadów Linuksa, bez wirtualnych sieci kontenerów.
func ParseARP(b string) (out []Neigh) {
	for i, l := range strings.Split(b, "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 || f[2] == "0x0" {
			continue
		}
		skip := false
		for _, p := range []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "lxc", "podman"} {
			skip = skip || strings.HasPrefix(f[5], p)
		}
		if mac := CleanMAC(f[3]); !skip && mac != "" {
			out = append(out, Neigh{MAC: mac, IP: f[0]})
		}
	}
	return out
}

func CleanMAC(s string) string {
	m, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(m) != 6 || m[0]&1 != 0 || bytes.Equal(m, make([]byte, 6)) {
		return ""
	}
	return m.String()
}

func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, errors.New("to nie jest poprawny adres IP ani sieć")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func ParseSkipHeader(h string) (out []string) {
	if s, err := strconv.Unquote(`"` + h + `"`); err == nil {
		_ = json.Unmarshal([]byte(s), &out)
	}
	return out
}
