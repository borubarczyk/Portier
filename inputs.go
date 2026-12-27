package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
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

// pollUnifi pobiera listę urządzeń, żeby adresy lokalne miały nazwy.
func pollUnifi(ctx context.Context, st *Store, book *Book) {
	base, key := strings.TrimRight(env("UNIFI_URL", ""), "/"), env("UNIFI_KEY", "")
	if base == "" || key == "" {
		return
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if env("UNIFI_INSECURE", "") == "1" { // konsola ma zwykle własny certyfikat
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	cl := &http.Client{Timeout: 15 * time.Second, Transport: tr}
	get := func(path string, out any) error {
		rq, err := http.NewRequestWithContext(ctx, "GET", base+"/proxy/network/integration/v1"+path, nil)
		if err != nil {
			return err
		}
		rq.Header.Set("X-API-KEY", key)
		rq.Header.Set("Accept", "application/json")
		rs, err := cl.Do(rq)
		if err != nil {
			return err
		}
		defer rs.Body.Close()
		if rs.StatusCode != 200 {
			return fmt.Errorf("UniFi odpowiedziało %s", rs.Status)
		}
		return json.NewDecoder(io.LimitReader(rs.Body, 16<<20)).Decode(out)
	}
	type client struct {
		Name string `json:"name"`
		IP   string `json:"ipAddress"`
	}
	round := func() (int, error) {
		var sites struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := get("/sites", &sites); err != nil {
			return 0, err
		}
		n := 0
		for _, s := range sites.Data {
			for _, kind := range []string{"clients", "devices"} {
				for off := 0; ; {
					var pg struct {
						Total int      `json:"totalCount"`
						Data  []client `json:"data"`
					}
					if err := get(fmt.Sprintf("/sites/%s/%s?offset=%d&limit=200", s.ID, kind, off), &pg); err != nil {
						return n, err
					}
					for _, c := range pg.Data {
						if c.IP != "" && c.Name != "" {
							book.SetAuto(c.IP, c.Name)
							n++
						}
					}
					off += len(pg.Data)
					if len(pg.Data) == 0 || off >= pg.Total {
						break
					}
				}
			}
		}
		return n, nil
	}
	last := ""
	for {
		n, err := round()
		msg := fmt.Sprintf("UniFi: %d nazw urządzeń", n)
		if err != nil {
			msg = "UniFi: " + err.Error()
		} else {
			st.mu.Lock()
			st.agents["UniFi"] = &AgentStat{Name: "UniFi", OS: "api", Last: time.Now().UnixMilli()}
			st.mu.Unlock()
		}
		if msg != last {
			log.Println(msg)
			last = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// Ntfy wysyła ważne alerty na telefon.
type Ntfy struct{ ch chan *Alert }

func NewNtfy() *Ntfy {
	u, tok := env("NTFY_URL", ""), env("NTFY_TOKEN", "")
	if u == "" {
		return &Ntfy{}
	}
	n := &Ntfy{ch: make(chan *Alert, 20)}
	cl := &http.Client{Timeout: 10 * time.Second}
	go func() {
		for a := range n.ch {
			rq, err := http.NewRequest("POST", u, bytes.NewReader([]byte(a.Title+"\n"+a.Text)))
			if err != nil {
				log.Println("ntfy:", err)
				continue
			}
			rq.Header.Set("Title", "Portier")
			rq.Header.Set("Priority", map[bool]string{true: "urgent", false: "default"}[a.Sev >= 3])
			if tok != "" {
				rq.Header.Set("Authorization", "Bearer "+tok)
			}
			rs, err := cl.Do(rq)
			if err != nil {
				log.Println("ntfy:", err)
				continue
			}
			rs.Body.Close()
			if rs.StatusCode >= 300 {
				log.Println("ntfy:", rs.Status)
			}
		}
	}()
	return n
}

func (n *Ntfy) Send(al []*Alert) {
	if n.ch == nil {
		return
	}
	for _, a := range al {
		if a.Sev < 2 || time.Now().UnixMilli()-a.Ts > 3600000 { // historia z pierwszego uruchomienia nie dzwoni
			continue
		}
		select {
		case n.ch <- a:
		default:
		}
	}
}
