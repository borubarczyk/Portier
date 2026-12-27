package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// csFake udaje lokalne API CrowdSec w pamięci: dla trybu demo i testów.
type csFake struct {
	mu     sync.Mutex
	pass   string
	alerts []csFakeAlert
	next   int64
}

type csFakeAlert struct {
	csAlert
	until time.Time
}

func (f *csFake) put(d csDecision, ago time.Duration) {
	f.next++
	d.ID = f.next
	left, _ := time.ParseDuration(d.Duration)
	f.alerts = append(f.alerts, csFakeAlert{csAlert{ID: f.next, CreatedAt: time.Now().Add(-ago).Format(time.RFC3339), Decisions: []csDecision{d}}, time.Now().Add(left)})
}

// view zwraca trwające alerty obejmujące sieć; decisions=false jak with_decisions w LAPI.
func (f *csFake) view(q netip.Prefix, all, capi, decisions bool) []csAlert {
	out := []csAlert{}
	for _, a := range f.alerts {
		d := a.Decisions[0]
		p, _ := toPrefix(d.Value)
		if time.Now().After(a.until) || !(all || covers(p, q)) || (!capi && (d.Origin == "CAPI" || d.Origin == "lists")) {
			continue
		}
		d.Duration = time.Until(a.until).Round(time.Second).String()
		x := a.csAlert
		x.Decisions = nil
		if decisions {
			x.Decisions = []csDecision{d}
		}
		out = append(out, x)
	}
	return out
}

func (f *csFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	send := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	jwt := r.Header.Get("Authorization") == "Bearer "+f.pass+"-token"
	m := http.NewServeMux()
	m.HandleFunc("GET /health", func(http.ResponseWriter, *http.Request) { send(200, map[string]string{"status": "up"}) })
	m.HandleFunc("GET /v1/decisions", func(http.ResponseWriter, *http.Request) {
		send(403, map[string]string{"message": "access forbidden"})
	})
	m.HandleFunc("POST /v1/watchers/login", func(_ http.ResponseWriter, r *http.Request) {
		var in struct {
			ID   string `json:"machine_id"`
			Pass string `json:"password"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.ID != "portier" || in.Pass != f.pass || r.UserAgent() != "portier/1" {
			send(401, map[string]string{"message": "incorrect Username or Password"})
			return
		}
		send(200, map[string]any{"token": f.pass + "-token", "expire": time.Now().Add(time.Hour)})
	})
	m.HandleFunc("GET /v1/alerts", func(_ http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p, ok := toPrefix(q.Get("range"))
		send(200, f.view(p, !ok, q.Get("include_capi") != "false", q.Get("with_decisions") != "false"))
	})
	m.HandleFunc("GET /v1/alerts/{id}", func(_ http.ResponseWriter, r *http.Request) {
		for _, a := range f.view(netip.Prefix{}, true, true, true) {
			if fmt.Sprint(a.ID) == r.PathValue("id") {
				send(200, a)
				return
			}
		}
		send(404, map[string]string{"message": "object not found"})
	})
	m.HandleFunc("POST /v1/alerts", func(_ http.ResponseWriter, r *http.Request) {
		var in []csAlert
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			send(400, map[string]string{"message": "bad request"})
			return
		}
		for _, a := range in {
			for _, d := range a.Decisions {
				f.put(d, 0)
			}
		}
		send(201, []string{fmt.Sprint(f.next)})
	})
	m.HandleFunc("GET /v1/allowlists/check/{ip}", func(_ http.ResponseWriter, r *http.Request) {
		send(200, map[string]bool{"allowlisted": r.PathValue("ip") == "192.0.2.15"})
	})
	m.HandleFunc("DELETE /v1/decisions/{id}", func(_ http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		for i := range f.alerts {
			if f.alerts[i].ID == id {
				f.alerts[i].until = time.Now()
				send(200, map[string]string{"nbDeleted": "1"})
				return
			}
		}
		send(500, map[string]string{"message": "decision doesn't exist"})
	})
	if p := r.URL.Path; !jwt && p != "/health" && p != "/v1/decisions" && p != "/v1/watchers/login" {
		send(401, map[string]string{"message": "cookie token is empty"})
		return
	}
	m.ServeHTTP(w, r)
}

func (c *CrowdSec) runDemo() error {
	f := &csFake{pass: "demo"}
	for _, x := range []struct {
		scope, value, origin, why, left string
		ago                             time.Duration
	}{
		{"Ip", "198.51.100.4", "crowdsec", "crowdsecurity/ssh-bf", "2h40m", 80 * time.Minute},
		{"Ip", "198.51.100.33", csOrigin, csReason, "143h", 25 * time.Hour},
		{"Range", "192.0.2.40/29", csOrigin, "zablokowane ręcznie", "20h", 4 * time.Hour},
		{"Ip", "198.51.100.58", "CAPI", "http:scan", "90h", 6 * time.Hour},
	} {
		f.put(csDecision{Duration: x.left, Origin: x.origin, Scenario: x.why, Scope: x.scope, Value: x.value, Type: "ban"}, x.ago)
	}
	now := time.Now()
	for _, x := range []csLog{
		{Ts: now.Add(-49 * time.Hour).UnixMilli(), Action: "block", Target: "198.51.100.19", Until: now.Add(-25 * time.Hour).UnixMilli()},
		{Ts: now.Add(-48 * time.Hour).UnixMilli(), Action: "unblock", Target: "198.51.100.19", Note: csReason},
		{Ts: now.Add(-25 * time.Hour).UnixMilli(), Action: "block", Target: "198.51.100.33", Until: now.Add(143 * time.Hour).UnixMilli()},
	} {
		x.Who = "admin"
		if err := c.recorded(x, func() error { return nil }); err != nil {
			return err
		}
	}
	c.st.mu.Lock()
	c.st.parser.bouncers = map[string]int64{"crowdsec-firewall-bouncer": now.UnixMilli()}
	c.st.mu.Unlock()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	go http.Serve(l, f) // kończy się razem z programem
	c.demo = true
	c.set(newCSClient(csConfig{URL: "http://" + l.Addr().String(), Login: "portier", Password: "demo"}))
	return nil
}
