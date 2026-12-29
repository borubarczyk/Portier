package agent

import (
	"net/netip"
	"portier/internal/proto"
	"slices"
	"strconv"
	"strings"
)

// published to port kontenera wystawiony na hoście, odczytany z plików Dockera.
type published struct {
	proto, addr, container string
	port, inner            int
}

// rawPort to jeden wpis z tablicy systemu.
type rawPort struct {
	proto.Listen
	ip   netip.Addr
	sure bool // na pewno usługa, a nie chwilowe gniazdo programu
}

// mergePorts skleja wpisy tego samego programu na różnych adresach. Porty UDP z
// zakresu tymczasowego (od low) biorą też zwykłe programy przy wysyłaniu, więc
// zostają tylko te, na których program słucha również po TCP.
func mergePorts(raw []rawPort, low int) []proto.Listen {
	type key struct {
		proto, proc, container string
		port                   int
	}
	at := map[key]int{}
	out := []proto.Listen{}
	add := func(r rawPort) {
		k := key{r.Proto, r.Proc, r.Container, r.Port}
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, r.Listen)
		}
		if a := r.ip.Unmap().WithZone("").String(); r.ip.IsValid() && !slices.Contains(out[i].Addrs, a) {
			out[i].Addrs = append(out[i].Addrs, a)
		}
	}
	for _, r := range raw {
		if r.Proto == "tcp" {
			add(r)
		}
	}
	for _, r := range raw {
		if r.Proto != "udp" {
			continue
		}
		if _, tcp := at[key{"tcp", r.Proc, r.Container, r.Port}]; r.Port < low || r.sure || tcp {
			add(r)
		}
	}
	return out
}

const maxSocks = 400

func pathKey(container, proc string) string {
	if container != "" {
		return container + "|" + proc
	}
	return proc
}

func uniqueSocks(in []proto.Sock) (out []proto.Sock) {
	seen := map[int]bool{}
	for _, k := range in {
		if k.Port > 0 && !seen[k.Port] && len(out) < maxSocks {
			seen[k.Port] = true
			out = append(out, k)
		}
	}
	return out
}

type dockerPorts map[string][]struct{ HostIp, HostPort string }

func (d dockerPorts) list(container string) (out []published) {
	for k, l := range d {
		num, pr, _ := strings.Cut(k, "/")
		inner, err := strconv.Atoi(num)
		if err != nil || (pr != "tcp" && pr != "udp") {
			continue
		}
		for _, h := range l {
			if port, err := strconv.Atoi(h.HostPort); err == nil && port > 0 {
				out = append(out, published{pr, h.HostIp, container, port, inner})
			}
		}
	}
	return out
}
