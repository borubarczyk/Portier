package server

import (
	"context"
	"time"
)

func (d *RDNS) demo() {
	d.ask = func(_ context.Context, server, ip string) (string, error) {
		if n := map[string]string{"192.168.1.57": "ksiegowosc-pc.firma.example.com", "192.168.1.20": "laptop-01.firma.example.com"}[ip]; n != "" && server == "192.168.1.10" {
			return n, nil
		}
		return "", errNoName
	}
	d.servers = []rdnsServer{{Addr: "192.168.1.10", State: "Działa", OK: true}, {Addr: "192.168.1.31", State: "Działa", OK: true}}
	for _, ip := range []string{"192.168.1.57", "192.168.1.20"} {
		n, s := d.lookup(context.Background(), ip)
		d.remember(ip, n, s, time.Now())
	}
}
