package server

import (
	"bufio"
	"context"
	"log"
	"net"
	"strings"
	"time"
)

// listenSyslog przyjmuje logi z dowolnego urządzenia w sieci lokalnej.
func listenSyslog(ctx context.Context, addr string, st *Store) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return err
	}
	type msg struct{ ip, s string }
	ch := make(chan msg, 20000)
	push := func(ip, s string) {
		select {
		case ch <- msg{ip, s}:
		default: // zalew logów: lepiej zgubić linię niż zatrzymać serwer
		}
	}
	go func() { <-ctx.Done(); pc.Close(); l.Close() }()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			if ip := cleanIP(a.String()); isPrivate(ip) {
				push(ip, string(buf[:n]))
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			ip := cleanIP(c.RemoteAddr().String())
			if !isPrivate(ip) {
				c.Close()
				continue
			}
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				sc.Buffer(nil, 1<<20)
				for sc.Scan() {
					push(ip, sc.Text())
				}
			}()
		}
	}()
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		pend := map[string]*Batch{}
		n := 0
		for {
			select {
			case <-ctx.Done():
				return
			case m := <-ch:
				b := pend[m.ip]
				if b == nil {
					b = &Batch{Source: "syslog", Name: "Syslog z " + m.ip}
					pend[m.ip] = b
				}
				b.Lines = append(b.Lines, Line{S: strings.TrimSpace(m.s)})
				if n++; n < 2000 {
					continue
				}
			case <-tick.C:
			}
			_, off := time.Now().Zone()
			for ip, b := range pend {
				name, _, _ := st.book.Find(ip)
				if name == "" || strings.HasPrefix(name, "Sieć") {
					name = ip
				}
				if err := st.Ingest(&Payload{Agent: name, OS: "syslog", TZ: off, Batches: []Batch{*b}}); err != nil {
					log.Println("syslog:", err)
				}
			}
			pend, n = map[string]*Batch{}, 0
		}
	}()
	log.Println("Syslog (UDP i TCP) na", addr)
	return nil
}
