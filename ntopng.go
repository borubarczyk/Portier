package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Flow to jedna rozmowa w sieci widziana przez ntopng.
type Flow struct {
	Src   string  `json:"src"`
	Dst   string  `json:"dst"`
	Port  int     `json:"port"`
	App   string  `json:"app"`
	Bps   float64 `json:"bps"`
	Bytes float64 `json:"bytes"`

	SrcName string `json:"src_name"`
	DstName string `json:"dst_name"`
	IP      string `json:"ip"` // strona, o którą warto zapytać (zwykle ta z internetu)
	Verdict string `json:"verdict"`
	Geo     Geo    `json:"geo"`
}

// NetLive trzyma ostatnie minuty ruchu w pamięci.
type NetLive struct {
	mu      sync.Mutex
	on      bool
	err     string
	series  [][3]float64 // czas (ms), pobieranie, wysyłanie w bitach na sekundę
	flows   []Flow
	flowErr string
	watched time.Time
	prev    map[string]float64
	prevAt  time.Time
	ifBytes float64
	ifAt    time.Time
}

const netPoints = 200

func (n *NetLive) push(t time.Time, down, up float64) {
	n.series = append(n.series, [3]float64{float64(t.UnixMilli()), down, up})
	if len(n.series) > netPoints {
		n.series = n.series[len(n.series)-netPoints:]
	}
}

// dig szuka wartości pod ścieżką "a.b" w odpowiedzi JSON.
func dig(m map[string]any, path string) any {
	var v any = m
	for _, k := range strings.Split(path, ".") {
		o, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = o[k]
	}
	return v
}

func digNum(m map[string]any, paths ...string) (float64, bool) {
	for _, p := range paths {
		switch x := dig(m, p).(type) {
		case float64:
			return x, true
		case string:
			if f, err := strconv.ParseFloat(x, 64); err == nil {
				return f, true
			}
		}
	}
	return 0, false
}

func digStr(m map[string]any, paths ...string) string {
	for _, p := range paths {
		if s, ok := dig(m, p).(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// iface liczy prędkość z przyrostu bajtów, bo jednostki pól "bps" różnią się
// między wersjami ntopng. Z pól throughput bierzemy tylko proporcję kierunków.
func (n *NetLive) iface(m map[string]any, now time.Time) error {
	total, ok := digNum(m, "bytes", "stats.bytes")
	if !ok {
		return errors.New("odpowiedź ntopng nie zawiera licznika bajtów")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if dt := now.Sub(n.ifAt).Seconds(); !n.ifAt.IsZero() && dt > 0 && total >= n.ifBytes {
		rate := (total - n.ifBytes) * 8 / dt
		d, _ := digNum(m, "throughput.download.bps", "throughput.download")
		u, _ := digNum(m, "throughput.upload.bps", "throughput.upload")
		share := 1.0
		if d+u > 0 {
			share = d / (d + u)
		}
		n.push(now, rate*share, rate*(1-share))
	}
	n.ifBytes, n.ifAt = total, now
	return nil
}

func (n *NetLive) setFlows(data []any, now time.Time) error {
	var out []Flow
	next := map[string]float64{}
	n.mu.Lock()
	defer n.mu.Unlock()
	dt := now.Sub(n.prevAt).Seconds()
	for _, x := range data {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		f := Flow{Src: cleanIP(digStr(m, "client.ip", "cli.ip", "cli_ip", "client")), Dst: cleanIP(digStr(m, "server.ip", "srv.ip", "srv_ip", "server"))}
		if f.Src == "" || f.Dst == "" {
			continue
		}
		p, _ := digNum(m, "server.port", "srv.port", "srv_port")
		cp, _ := digNum(m, "client.port", "cli.port", "cli_port")
		f.Port = int(p)
		f.App = clip(digStr(m, "protocol.l7", "l7_proto.label", "l7_proto", "application", "proto.l7"), 40)
		f.Bytes, _ = digNum(m, "bytes", "total_bytes")
		k := fmt.Sprintf("%s|%v|%s|%v|%s", f.Src, cp, f.Dst, p, digStr(m, "protocol.l4"))
		next[k] = f.Bytes
		if old, ok := n.prev[k]; ok && dt > 0 && f.Bytes >= old {
			f.Bps = (f.Bytes - old) * 8 / dt
		}
		out = append(out, f)
	}
	n.prev, n.prevAt = next, now
	n.flows = out
	if len(out) == 0 && len(data) > 0 {
		return errors.New("nie rozpoznaję formatu przepływów w tej wersji ntopng")
	}
	return nil
}

func (n *NetLive) run(ctx context.Context) {
	base := strings.TrimRight(env("NTOPNG_URL", ""), "/")
	if base == "" {
		return
	}
	n.mu.Lock()
	n.on = true
	n.mu.Unlock()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if env("NTOPNG_INSECURE", "") == "1" {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	cl := &http.Client{Timeout: 10 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ifid := url.QueryEscape(env("NTOPNG_IFID", "0"))
	get := func(path string) (any, error) {
		rq, err := http.NewRequestWithContext(ctx, "GET", base+"/lua/rest/v2/get/"+path, nil)
		if err != nil {
			return nil, err
		}
		if t := env("NTOPNG_TOKEN", ""); t != "" {
			rq.Header.Set("Authorization", "Token "+t)
		} else {
			rq.SetBasicAuth(env("NTOPNG_USER", "admin"), env("NTOPNG_PASSWORD", ""))
		}
		rs, err := cl.Do(rq)
		if err != nil {
			return nil, errors.New("ntopng nie odpowiada")
		}
		defer rs.Body.Close()
		if rs.StatusCode >= 300 && rs.StatusCode < 404 {
			return nil, errors.New("ntopng odrzucił logowanie, sprawdź token albo hasło")
		}
		if rs.StatusCode != 200 {
			return nil, fmt.Errorf("ntopng odpowiedział %s", rs.Status)
		}
		var o struct {
			RC    int    `json:"rc"`
			RCStr string `json:"rc_str"`
			Rsp   any    `json:"rsp"`
		}
		if json.NewDecoder(io.LimitReader(rs.Body, 32<<20)).Decode(&o) != nil {
			return nil, errors.New("ntopng nie zwrócił danych, sprawdź adres i logowanie")
		}
		if o.RC != 0 {
			return nil, fmt.Errorf("ntopng: %s (sprawdź NTOPNG_IFID)", clip(o.RCStr, 80))
		}
		return o.Rsp, nil
	}
	last := "-"
	for {
		x, err := get("interface/data.lua?ifid=" + ifid)
		if err == nil {
			m, _ := x.(map[string]any)
			err = n.iface(m, time.Now())
		}
		n.mu.Lock()
		watch := time.Since(n.watched) < 20*time.Second
		n.mu.Unlock()
		var ferr error
		if err == nil && watch { // lista przepływów jest ciężka, pobieramy ją tylko dla patrzących
			var y any
			if y, ferr = get("flow/active.lua?ifid=" + ifid + "&currentPage=1&perPage=100&sortColumn=column_thpt&sortOrder=desc"); ferr == nil {
				list, ok := y.([]any)
				if m, isMap := y.(map[string]any); isMap {
					list, ok = m["data"].([]any)
				}
				if !ok {
					ferr = errors.New("nie rozpoznaję formatu przepływów w tej wersji ntopng")
				} else {
					ferr = n.setFlows(list, time.Now())
				}
			}
		}
		n.mu.Lock()
		n.err, n.flowErr = "", ""
		if err != nil {
			n.err = err.Error()
		}
		if ferr != nil {
			n.flowErr = ferr.Error()
		}
		msg := n.err + n.flowErr
		n.mu.Unlock()
		if msg != last {
			if last = msg; msg == "" {
				msg = "działa"
			}
			log.Println("ntopng:", msg)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (s *Server) netState(r *http.Request) (any, error) {
	n := s.net
	n.mu.Lock()
	n.watched = time.Now()
	flows := append([]Flow{}, n.flows...)
	out := map[string]any{"on": n.on, "error": n.err, "flow_error": n.flowErr, "series": append([][3]float64{}, n.series...)}
	n.mu.Unlock()
	sort.SliceStable(flows, func(a, b int) bool { return flows[a].Bps > flows[b].Bps })
	if len(flows) > 60 {
		flows = flows[:60]
	}
	for i := range flows {
		f := &flows[i]
		f.IP = f.Dst
		if isPrivate(f.Dst) && !isPrivate(f.Src) {
			f.IP = f.Src
		}
		f.SrcName, _, _ = s.book.Find(f.Src)
		f.DstName, _, _ = s.book.Find(f.Dst)
		v := s.st.IP(f.IP)
		f.Verdict, f.Geo = v.Verdict, v.Geo
	}
	out["flows"] = flows
	return out, nil
}

// demo udaje ruch w sieci.
func (n *NetLive) demo(ctx context.Context) {
	n.on = true
	down, up := 40e6, 8e6
	step := func(t time.Time) {
		down = max(2e6, min(300e6, down*(0.82+rand.Float64()*0.38)))
		up = max(1e6, min(90e6, up*(0.82+rand.Float64()*0.38)))
		n.push(t, down, up)
	}
	for i := netPoints; i > 0; i-- {
		step(time.Now().Add(-time.Duration(i) * 3 * time.Second))
	}
	fl := []Flow{{Src: "192.168.1.20", Dst: "192.0.2.15", Port: 443, App: "TLS.YouTube"}, {Src: "203.0.113.24", Dst: "192.168.1.31", Port: 32400, App: "Plex"}, {Src: "192.168.1.31", Dst: "203.0.113.77", Port: 51413, App: "BitTorrent"}, {Src: "198.51.100.4", Dst: "192.168.1.31", Port: 22, App: "SSH"}, {Src: "192.168.1.20", Dst: "192.168.1.31", Port: 445, App: "SMB"}}
	for {
		n.mu.Lock()
		step(time.Now())
		n.flows = nil
		for i, f := range fl {
			f.Bps = down / float64(i*i*3+2) * (0.7 + rand.Float64()*0.6)
			f.Bytes = f.Bps * 60
			n.flows = append(n.flows, f)
		}
		n.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}
