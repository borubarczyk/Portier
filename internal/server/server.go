package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"portier/install"
	"portier/internal/proto"
	"portier/web"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func same(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

type Server struct {
	unifi    *Unifi    // nil w trybie demo
	adguards *AdGuards // nil w trybie demo
	st       *Store
	book     *Book
	auth     *Auth
	token    string
	demo     bool
	ntfy     *Ntfy
	chans    *Channels
	cs       *CrowdSec
	updates  *Updates
	rollout  *Rollout
	rdns     *RDNS
	certs    *Certs
	weekMu   sync.Mutex // jeden raport tygodniowy naraz
	mu       sync.Mutex
	clients  map[chan []byte]bool
}

// Run uruchamia serwer; demo pokazuje zmyślone dane.
func Run(demo bool) error {
	dir := env("PORTIER_DATA", "data")
	if demo {
		var err error
		if dir, err = os.MkdirTemp("", "portier-demo"); err != nil {
			return err
		}
		defer os.RemoveAll(dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	book, err := OpenBook(filepath.Join(dir, "adresy.yaml"))
	if err != nil {
		return fmt.Errorf("adresy.yaml: %w", err)
	}
	geo := OpenGeo(env("PORTIER_GEO", "geo"))
	if demo {
		geo.fixed = demoGeo()
	}
	if !geo.Ready() {
		log.Println("Brak baz geolokalizacji: mapa i kraje będą puste (PORTIER_GEO)")
	}
	st, err := OpenStore(filepath.Join(dir, "portier.db"), book, geo)
	if err != nil {
		return err
	}
	st.lists = OpenThreats(filepath.Join(dir, "listy"), st)
	s := &Server{st: st, book: book, demo: demo, updates: NewUpdates(), rollout: NewRollout(st), rdns: NewRDNS(st), clients: map[chan []byte]bool{}}
	if s.auth, err = NewAuth(st.db, demo); err != nil {
		return err
	}
	s.token = env("PORTIER_TOKEN", "")
	if s.token == "" {
		s.token = st.KV("token", func() string { return randHex(24) })
	}
	if g := *cfg(); demo && g.Home == "" {
		g.Home = "52.23,21.01"
		general.Store(&g)
	}
	if s.ntfy, err = NewNtfy(st); err != nil {
		return err
	}
	if s.chans, err = NewChannels(st); err != nil {
		return err
	}
	if s.cs, err = NewCrowdSec(st); err != nil {
		return err
	}
	if demo {
		if err := s.cs.runDemo(); err != nil {
			return err
		}
	}
	st.onLive = func(ev []*Event, al []*Alert) {
		for _, a := range al {
			st.dress(a) // powiadomienie w panelu mówi, gdzie i co zrobić
		}
		s.broadcast(map[string]any{"events": ev, "alerts": al})
		s.ntfy.Send(al)
		s.chans.Send(al)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s.certs = NewCerts(ctx, st, demo)
	retention := func() time.Duration { return time.Duration(cfg().Days) * 24 * time.Hour }
	if demo {
		st.lists.demo(time.Now())
		s.rdns.demo()
		demoWeeks(st, time.Now())
		s.auth.demoAudit(time.Now())
		go runDemo(ctx, st, book)
		go st.net.demo(ctx)
		if err := s.certs.demoData(time.Now()); err != nil {
			return err
		}
	} else {
		if a := env("PORTIER_SYSLOG", ":5514"); a != "off" {
			if err := listenSyslog(ctx, a, st); err != nil {
				return fmt.Errorf("syslog: %w", err)
			}
		}
		if a := env("PORTIER_NETFLOW", ":2055"); a != "off" {
			if err := listenNetFlow(ctx, a, st); err != nil {
				return fmt.Errorf("netflow: %w", err)
			}
		}
		if s.unifi, err = NewUnifi(ctx, st); err != nil {
			return err
		}
		s.adguards = NewAdGuards(ctx, st)
		if err := s.adguards.Load(); err != nil {
			return err
		}
		go st.watch(ctx)
		go st.linkWatch(ctx)
		go st.lists.watch(ctx)
		keep, err := backupKeep()
		if err != nil {
			return err
		}
		if keep > 0 {
			go st.dailyBackup(ctx, keep)
		}
		go s.dailyReport(ctx)
		go s.certs.watch()
		go s.updates.watch(ctx)
		go s.rdns.run(ctx)
	}
	go s.weeklyReports(ctx)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(20 * time.Second):
				if err := st.Flush(retention()); err != nil {
					log.Println("zapis:", err)
				}
				if err := st.net.Save(st, time.Now().Add(-retention()).UnixMilli()); err != nil {
					log.Println("zapis ruchu:", err)
				}
				if err := st.trimLink(time.Now().Add(-retention()).UnixMilli()); err != nil {
					log.Println("łącze:", err)
				}
				if err := book.reload(); err != nil {
					log.Println("adresy.yaml:", err)
				}
			}
		}
	}()
	addr := env("PORTIER_LISTEN", ":8099")
	srv := &http.Server{Addr: addr, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	log.Println("Portier słucha na", addr)
	err = srv.ListenAndServe()
	if ferr := st.Flush(retention()); ferr != nil {
		log.Println("zapis:", ferr)
	}
	if ferr := st.net.Save(st, time.Now().Add(-retention()).UnixMilli()); ferr != nil {
		log.Println("zapis ruchu:", ferr)
	}
	st.db.Close()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (s *Server) broadcast(v any) {
	d, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.clients {
		select {
		case c <- d:
		default: // wolny klient; dogoni przy następnym odświeżeniu
		}
	}
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		w.WriteHeader(400)
		v = map[string]string{"error": err.Error()}
	}
	json.NewEncoder(w).Encode(v)
}

func (s *Server) routes() http.Handler {
	_ = mime.AddExtensionType(".webmanifest", "application/manifest+json")
	m := http.NewServeMux()
	files := http.FileServerFS(web.Files)
	m.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })
	m.HandleFunc("POST /api/ingest", s.ingest)
	m.HandleFunc("POST /api/login", s.auth.login)
	m.HandleFunc("GET /auth/start", s.auth.oidcStart)
	m.HandleFunc("GET /auth/callback", s.auth.oidcCallback)
	m.HandleFunc("GET /dl/{f}", s.download)

	type handler = func(*http.Request, *Session) (any, error)
	guard := func(pat string, allow func(*Session) bool, f handler) {
		m.HandleFunc(pat, func(w http.ResponseWriter, r *http.Request) {
			ses := s.auth.session(r)
			if ses == nil {
				w.WriteHeader(401)
				return
			}
			if !allow(ses) {
				w.WriteHeader(403)
				fmt.Fprint(w, `{"error":"Nie masz do tego uprawnień"}`)
				return
			}
			change := ""
			if r.Method != "GET" && r.Method != "HEAD" {
				change = describe(pat, r)
			}
			v, err := f(r, ses)
			if err == nil && change != "" {
				s.auth.audit(ses.Name, s.auth.ip(r), auditChange, change)
			}
			reply(w, v, err)
		})
	}
	// anyone: także w trakcie ustawiania MFA; user i api: obie role; admin: tylko admin
	anyone := func(pat string, f handler) { guard(pat, func(*Session) bool { return true }, f) }
	user := func(pat string, f handler) { guard(pat, func(x *Session) bool { return !x.Setup }, f) }
	admin := func(pat string, f handler) {
		guard(pat, func(x *Session) bool { return !x.Setup && x.Role == roleAdmin }, f)
	}
	api := func(pat string, f func(*http.Request) (any, error)) {
		user(pat, func(r *http.Request, _ *Session) (any, error) { return f(r) })
	}
	api("GET /api/state", s.state)
	api("GET /api/timeline", s.timeline)
	api("GET /api/ips", func(r *http.Request) (any, error) {
		f, err := s.st.newFilter(r)
		if err != nil {
			return nil, err
		}
		return f.listPeriod()
	})
	api("GET /api/open", func(*http.Request) (any, error) {
		l, err := s.st.Alerts()
		urgent := 0
		for _, a := range l {
			if a.Urg == urgNow {
				urgent++
			}
		}
		return map[string]int{"open": len(l), "urgent": urgent}, err
	})
	api("GET /api/events", s.eventList)
	api("GET /api/event", s.event)
	api("GET /api/entity", s.entity)
	api("GET /api/graph", s.graph)
	api("GET /api/alerts", s.alertList)
	api("GET /api/alert", s.alertOne)
	api("GET /api/source", s.sourceOne)
	api("GET /api/facets", func(r *http.Request) (any, error) {
		f, err := s.st.newFilter(r)
		if err != nil {
			return nil, err
		}
		return f.facets(r.URL.Query().Get("field"), strings.TrimSpace(r.URL.Query().Get("s")))
	})
	api("GET /api/about", func(*http.Request) (any, error) {
		return map[string]any{"version": proto.Version, "started": s.st.started.UnixMilli(), "demo": s.demo}, nil
	})
	api("GET /api/libs", func(*http.Request) (any, error) { return libList(), nil })
	admin("GET /api/system", func(r *http.Request, _ *Session) (any, error) { return s.system(r.URL.Query().Get("fresh") == "1") })
	admin("POST /api/system/vacuum", func(*http.Request, *Session) (any, error) { return "ok", s.st.Vacuum() })
	admin("GET /api/general", func(*http.Request, *Session) (any, error) { return cfg(), nil })
	admin("GET /api/update", func(*http.Request, *Session) (any, error) {
		v := s.updates.view()
		v["roll"] = s.rollout.view()
		return v, nil
	})
	admin("POST /api/update/check", func(r *http.Request, _ *Session) (any, error) { return "ok", s.updates.check(r.Context()) })
	admin("POST /api/update/agents", func(*http.Request, *Session) (any, error) { return "ok", s.rollout.resume() })
	admin("POST /api/update/start", func(r *http.Request, x *Session) (any, error) {
		log.Println("Aktualizację zlecił:", x.Name)
		return "ok", s.updates.start()
	})
	admin("POST /api/general", func(r *http.Request, _ *Session) (any, error) {
		var g General
		if err := decode(r, &g); err != nil {
			return nil, err
		}
		return "ok", s.st.SaveGeneral(g)
	})
	admin("GET /api/lists", func(*http.Request, *Session) (any, error) { return s.st.lists.view(nil), nil })
	admin("POST /api/lists", func(r *http.Request, _ *Session) (any, error) {
		var in struct {
			ID string
			On bool
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return "ok", s.st.lists.Switch(in.ID, in.On)
	})
	admin("POST /api/lists/refresh", func(r *http.Request, _ *Session) (any, error) {
		if s.demo {
			return nil, errors.New("w trybie demo listy są zmyślone")
		}
		s.st.lists.refresh(r.Context(), true)
		return "ok", nil
	})
	admin("POST /api/source", func(r *http.Request, _ *Session) (any, error) {
		var in struct {
			Agent, Name string
			Skip        bool
			Web, Read   *bool
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Read != nil {
			return "ok", s.st.setRead(in.Agent, in.Name, *in.Read)
		}
		if in.Web != nil {
			return "ok", s.st.setWeb(in.Agent, in.Name, *in.Web)
		}
		return "ok", s.st.setSkipped(in.Agent, in.Name, in.Skip)
	})
	api("GET /api/ip", s.ip)
	api("GET /api/logins", s.loginList)
	api("GET /api/web", s.web)
	api("GET /api/net", s.netState)
	api("GET /api/paths", s.paths)
	api("GET /api/flow", s.flow)
	api("GET /api/conns", s.connList)
	api("GET /api/conn", s.connOne)
	api("GET /api/ports", s.portList)
	api("GET /api/port", s.portOne)
	admin("POST /api/port", func(r *http.Request, x *Session) (any, error) {
		var in struct {
			portID
			Expected bool
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return "ok", s.st.expectPort(in.portID, in.Expected, x.Name, time.Now())
	})
	api("GET /api/addresses", func(r *http.Request) (any, error) { return s.book.All(), nil })
	user("GET /api/sources", func(r *http.Request, x *Session) (any, error) {
		a, b := s.st.sourceViews()
		out := map[string]any{"sources": a, "agents": b}
		if x.Role == roleAdmin {
			t, err := s.st.Tokens()
			if err != nil {
				return nil, err
			}
			out["tokens"], out["shared"] = t, s.sharedOn()
		}
		return out, nil
	})
	admin("PUT /api/addresses", func(r *http.Request, _ *Session) (any, error) {
		var a Address
		if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&a); err != nil {
			return nil, err
		}
		return "ok", s.book.Put(a)
	})
	admin("DELETE /api/addresses", func(r *http.Request, _ *Session) (any, error) { return "ok", s.book.Delete(r.URL.Query().Get("ip")) })
	admin("POST /api/ack", func(r *http.Request, x *Session) (any, error) {
		id, now := r.URL.Query().Get("id"), time.Now().UnixMilli()
		var err error
		switch {
		case id == "all":
			_, err = s.st.db.Exec(`UPDATE alerts SET ack=1,ack_by=?,ack_ts=? WHERE ack=0`, x.Name, now)
		case r.URL.Query().Get("undo") == "1":
			_, err = s.st.db.Exec(`UPDATE alerts SET ack=0,ack_by='',ack_ts=0 WHERE id=?`, id)
		default:
			_, err = s.st.db.Exec(`UPDATE alerts SET ack=1,ack_by=?,ack_ts=? WHERE id=?`, x.Name, now, id)
		}
		return "ok", err
	})
	m.HandleFunc("GET /api/options", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]bool{"sso": s.auth.issuer != ""}, nil)
	})
	anyone("GET /api/me", func(r *http.Request, x *Session) (any, error) {
		var mfa bool
		if !x.SSO {
			if err := s.st.db.QueryRow(`SELECT totp_on FROM users WHERE name=?`, x.Name).Scan(&mfa); err != nil {
				return nil, err
			}
		}
		return map[string]any{"name": x.Name, "role": x.Role, "sso": x.SSO, "setup": x.Setup, "mfa": mfa, "idle": s.auth.sec.get().Idle}, nil
	})
	anyone("POST /api/logout", func(r *http.Request, x *Session) (any, error) {
		_, err := s.st.db.Exec(`DELETE FROM sessions WHERE id=?`, x.key)
		s.auth.audit(x.Name, s.auth.ip(r), auditIn, "Wylogowanie")
		return "ok", err
	})
	anyone("POST /api/mfa/start", func(r *http.Request, x *Session) (any, error) { return s.auth.mfaStart(x) })
	anyone("POST /api/mfa/enable", func(r *http.Request, x *Session) (any, error) {
		var in struct{ Code string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return "ok", s.auth.mfaEnable(x, in.Code)
	})
	user("POST /api/password", func(r *http.Request, x *Session) (any, error) {
		var in struct{ Old, New string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return "ok", s.auth.changePassword(x, in.Old, in.New)
	})
	s.muteRoutes(func(p string, f func(*http.Request, *Session) (any, error)) { admin(p, f) })
	api("GET /api/usage", s.deviceUsage)
	api("GET /api/link", s.linkView)
	api("GET /api/topology", s.topology)
	api("GET /api/devices", func(r *http.Request) (any, error) {
		d, err := s.st.Devices()
		return map[string]any{"devices": d, "learning": s.st.learningUntil(time.Now())}, err
	})
	admin("PUT /api/devices", func(r *http.Request, _ *Session) (any, error) {
		var in struct {
			MAC, Name string
			Watch     *bool
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Watch != nil {
			return "ok", s.st.WatchDevice(in.MAC, *in.Watch)
		}
		return "ok", s.st.SaveDevice(in.MAC, in.Name)
	})
	admin("DELETE /api/devices", func(r *http.Request, _ *Session) (any, error) {
		return "ok", s.st.ForgetDevice(r.URL.Query().Get("mac"))
	})
	if s.certs != nil {
		s.certs.routes(api, func(p string, f func(*http.Request, *Session) (any, error)) { admin(p, f) })
	}
	noDemo := errors.New("w trybie demo tego nie zmienisz")
	admin("GET /api/config", func(r *http.Request, _ *Session) (any, error) {
		out := map[string]any{"ntfy": s.ntfy.Info(), "crowdsec": s.cs.Info(r.Context()), "unifi": map[string]any{"url": "", "from": ""}}
		if s.unifi != nil {
			out["unifi"] = s.unifi.Info()
		}
		return out, nil
	})
	admin("POST /api/config/unifi", func(r *http.Request, _ *Session) (any, error) {
		var c unifiConfig
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		if s.unifi == nil {
			return nil, noDemo
		}
		return "ok", s.unifi.Save(r.Context(), c)
	})
	admin("DELETE /api/config/unifi", func(r *http.Request, _ *Session) (any, error) {
		if s.unifi == nil {
			return nil, noDemo
		}
		return "ok", s.unifi.Delete()
	})
	admin("POST /api/config/ntfy", func(r *http.Request, _ *Session) (any, error) {
		var c struct {
			ntfyConfig
			DropToken bool `json:"drop_token"`
		}
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		if s.demo {
			return nil, noDemo
		}
		return "ok", s.ntfy.Save(c.ntfyConfig, c.DropToken)
	})
	admin("DELETE /api/config/ntfy", func(r *http.Request, _ *Session) (any, error) {
		if s.demo {
			return nil, noDemo
		}
		return "ok", s.ntfy.Delete()
	})
	s.blockRoutes(admin)
	if s.chans != nil {
		s.channelRoutes(func(p string, f func(*http.Request, *Session) (any, error)) { admin(p, f) }, noDemo)
	}
	admin("GET /api/resolvers", func(*http.Request, *Session) (any, error) { return s.rdns.view(), nil })
	admin("POST /api/resolvers", func(r *http.Request, _ *Session) (any, error) {
		var in struct {
			Addr string
			Up   bool
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Up {
			return map[string]string{}, s.rdns.Change(in.Addr, true)
		}
		w, err := s.rdns.Add(r.Context(), in.Addr)
		return map[string]string{"warning": w}, err
	})
	admin("DELETE /api/resolvers", func(r *http.Request, _ *Session) (any, error) {
		return "ok", s.rdns.Change(r.URL.Query().Get("addr"), false)
	})
	// jawna prośba admina, bo pytanie o obcy adres może wyjść do internetu
	admin("POST /api/resolvers/ask", func(r *http.Request, _ *Session) (any, error) {
		var in struct{ IP string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.rdns.Ask(r.Context(), in.IP)
	})
	admin("GET /api/adguard", func(r *http.Request, _ *Session) (any, error) {
		if s.adguards == nil {
			return []agConfig{}, nil
		}
		return s.adguards.List(), nil
	})
	admin("GET /api/adguard/found", func(*http.Request, *Session) (any, error) { return s.adguardsFound() })
	admin("POST /api/adguard", func(r *http.Request, _ *Session) (any, error) {
		var c agConfig
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		if s.adguards == nil {
			return nil, errors.New("w trybie demo nie można podłączyć AdGuarda")
		}
		w, err := s.adguards.Save(r.Context(), c)
		return map[string]string{"warning": w}, err
	})
	admin("DELETE /api/adguard", func(r *http.Request, _ *Session) (any, error) {
		if s.adguards == nil {
			return "ok", nil
		}
		return "ok", s.adguards.Delete(r.URL.Query().Get("url"))
	})
	admin("POST /api/tokens", func(r *http.Request, _ *Session) (any, error) {
		var in struct{ Name string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		t, err := s.st.NewToken(in.Name)
		return map[string]string{"token": t, "name": strings.TrimSpace(in.Name)}, err
	})
	admin("DELETE /api/tokens", func(r *http.Request, _ *Session) (any, error) {
		_, err := s.st.db.Exec(`DELETE FROM agent_tokens WHERE name=?`, r.URL.Query().Get("name"))
		return "ok", err
	})
	admin("POST /api/shared", func(r *http.Request, _ *Session) (any, error) {
		var in struct{ On bool }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return "ok", s.st.setKV("shared_off", map[bool]string{true: "0", false: "1"}[in.On])
	})
	m.HandleFunc("GET /api/status", s.tile)
	admin("GET /api/tile", func(r *http.Request, _ *Session) (any, error) {
		return map[string]string{"key": s.st.KV("status_key", func() string { return randHex(20) })}, nil
	})
	admin("POST /api/tile", func(r *http.Request, _ *Session) (any, error) {
		return "ok", s.st.setKV("status_key", randHex(20))
	})
	m.HandleFunc("GET /api/backup", s.backup)
	admin("DELETE /api/agents", func(r *http.Request, _ *Session) (any, error) {
		return "ok", s.st.forgetAgent(r.URL.Query().Get("name"))
	})
	api("GET /api/report", func(r *http.Request) (any, error) {
		x, err := s.report(time.Now())
		c, from := s.ntfy.config()
		return map[string]any{"report": x, "ntfy": from != "", "at": c.Report}, err
	})
	admin("POST /api/report", func(r *http.Request, _ *Session) (any, error) {
		x, err := s.report(time.Now())
		if err != nil {
			return nil, err
		}
		return "ok", s.ntfy.Push(x.Title, x.text(), 3)
	})
	user("GET /api/reports", func(*http.Request, *Session) (any, error) { return s.weeklyView(time.Now()) })
	admin("POST /api/reports", func(*http.Request, *Session) (any, error) { return s.weeklyNow(time.Now()) })
	admin("POST /api/config/reports", func(r *http.Request, _ *Session) (any, error) {
		var c weeklyConfig
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		return "ok", s.st.saveWeekly(c)
	})
	m.HandleFunc("GET /api/reports/{f}", s.weeklyDownload)
	// kto o co pytał to dane domowników, więc tylko dla admina
	admin("GET /api/dns", func(r *http.Request, _ *Session) (any, error) {
		return s.st.dnsTop(cleanIP(r.URL.Query().Get("ip")), since(r), 60)
	})
	admin("GET /api/users", func(r *http.Request, _ *Session) (any, error) { return s.auth.users() })
	admin("POST /api/users", func(r *http.Request, _ *Session) (any, error) {
		var in struct{ Name, Password, Role string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return "ok", s.auth.addUser(in.Name, in.Password, in.Role)
	})
	admin("PATCH /api/users", func(r *http.Request, _ *Session) (any, error) {
		var in struct{ Name, Action, Value string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		switch in.Action {
		case "role":
			if !validRole(in.Value) {
				return nil, fmt.Errorf("nieznana rola")
			}
			return "ok", s.auth.changeUser(`UPDATE users SET role=? WHERE name=?`, in.Value, in.Name)
		case "mfa":
			return "ok", s.auth.changeUser(`UPDATE users SET totp='',totp_on=0,last_step=0 WHERE name=?`, in.Name)
		case "delete":
			return "ok", s.auth.changeUser(`DELETE FROM users WHERE name=?`, in.Name)
		}
		return nil, fmt.Errorf("nieznana operacja")
	})
	admin("GET /api/security", func(r *http.Request, _ *Session) (any, error) { return s.securityView(r), nil })
	admin("POST /api/security", func(r *http.Request, x *Session) (any, error) {
		var c SecurityCfg
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		return "ok", s.auth.saveSecurity(r, x, c)
	})
	admin("GET /api/sessions", func(_ *http.Request, x *Session) (any, error) { return s.sessionList(x) })
	admin("DELETE /api/sessions", func(r *http.Request, x *Session) (any, error) { return "ok", s.dropSessions(r, x) })
	admin("GET /api/audit", func(*http.Request, *Session) (any, error) { return s.auditList() })
	admin("GET /api/start", func(*http.Request, *Session) (any, error) { return s.startView(), nil })
	admin("POST /api/start", func(r *http.Request, _ *Session) (any, error) { return "ok", s.saveStart(r) })
	admin("GET /api/hints", func(r *http.Request, _ *Session) (any, error) { return s.hints(r), nil })
	m.HandleFunc("GET /api/stream", s.stream)

	// odrzuca zmiany wysyłane przez cudze strony (CSRF); agenci nie są przeglądarkami i przechodzą
	safe := http.NewCrossOriginProtection().Handler(m)
	return s.auth.protect(safe)
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	if s.st.busy.Load() { // porządkowanie bazy: agent ponowi za chwilę
		w.WriteHeader(503)
		return
	}
	own, ok := s.agentAuth(r)
	if !ok {
		w.WriteHeader(401)
		return
	}
	var p Payload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&p); err != nil || p.Agent == "" {
		w.WriteHeader(400)
		return
	}
	p.Agent = clip(p.Agent, 60)
	if own != "" {
		p.Agent = own // własny token pozwala mówić tylko we własnym imieniu
	} else if p.Shared = true; s.reserved(p.Agent) {
		w.WriteHeader(401)
		return
	}
	// agent z tej samej maszyny nie wychodzi do sieci, więc nie ma czego podsłuchać
	o := s.auth.sec.get().from(r)
	p.Plain = !o.claimed && !o.peer.IsLoopback() && !isGateway(o.peer)
	if err := s.st.Ingest(&p); err != nil {
		log.Println("ingest:", err)
		w.WriteHeader(500)
		return
	}
	s.st.seeOrLog(p.Neigh, p.Agent, time.Now())
	s.st.portsOrLog(&p, time.Now())
	s.noteAgent(p.Agent, p.IPs, r)
	s.noteSelf(r)
	if s.rollout != nil {
		if v := s.rollout.offer(&p, time.Now()); v != "" {
			w.Header().Set("X-Portier-Update", v)
		}
	}
	w.Header().Set("X-Portier-Read", skipHeader(s.st.readFor(p.Agent)))
	w.Header().Set("X-Portier-Skip", skipHeader(s.st.skipFor(p.Agent)))
	w.WriteHeader(204)
}

// download wydaje agenta innym maszynom. Pliki nie zawierają żadnych tajemnic.
func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	f := r.PathValue("f")
	switch f {
	case "install.sh", "install.ps1":
		b, err := install.Files.ReadFile(f)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
	case "portier-linux-amd64", "portier-linux-arm64", "portier-windows-amd64.exe":
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeFile(w, r, filepath.Join(env("PORTIER_DL", "dl"), f))
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	if x := s.auth.session(r); x == nil || x.Setup {
		w.WriteHeader(401)
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		w.WriteHeader(500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no") // nginx nie może tego buforować
	c := make(chan []byte, 64)
	s.mu.Lock()
	s.clients[c] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.clients, c)
		s.mu.Unlock()
	}()
	fmt.Fprint(w, ": start\n\n")
	fl.Flush()
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case d := <-c:
			fmt.Fprintf(w, "data: %s\n\n", d)
		case <-tick.C:
			if s.auth.session(r) == nil {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
		}
		fl.Flush()
	}
}

func hours(r *http.Request) int {
	h, _ := strconv.Atoi(r.URL.Query().Get("h"))
	if h < 1 || h > 24*365 {
		h = 24
	}
	return h
}

func since(r *http.Request) int64 {
	return time.Now().Add(-time.Duration(hours(r)) * time.Hour).UnixMilli()
}

// backup wydaje kopię do pobrania. Zawiera skróty haseł i sekrety MFA, więc tylko admin.
func (s *Server) backup(w http.ResponseWriter, r *http.Request) {
	x := s.auth.session(r)
	if x == nil || x.Setup || x.Role != roleAdmin {
		w.WriteHeader(403)
		return
	}
	dir, err := os.MkdirTemp(filepath.Dir(s.book.path), ".pobieranie")
	if err != nil {
		reply(w, nil, err)
		return
	}
	defer os.RemoveAll(dir)
	full := r.URL.Query().Get("full") == "1"
	f := filepath.Join(dir, "k.zip")
	if err := s.st.Backup(f, full); err != nil {
		log.Println("kopia:", err)
		reply(w, nil, errors.New("kopia się nie udała, szczegóły są w logach serwera"))
		return
	}
	s.auth.audit(x.Name, s.auth.ip(r), auditChange, map[bool]string{true: "Pobrano pełną kopię z historią", false: "Pobrano kopię ustawień"}[full])
	kind := "ustawienia"
	if full {
		kind = "calosc"
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="portier-%s-%s.zip"`, kind, time.Now().Format("2006-01-02")))
	http.ServeFile(w, r, f)
}

// tile: krótki stan dla strony domowej. Osobny klucz pokazuje tylko te liczby.
func (s *Server) tile(w http.ResponseWriter, r *http.Request) {
	key := s.st.getKV("status_key")
	if key == "" || !same(bearer(r), key) {
		w.WriteHeader(401)
		return
	}
	v, err := s.stateSince(time.Now().Add(-24 * time.Hour).UnixMilli())
	if err != nil {
		reply(w, nil, err)
		return
	}
	devs, err := s.st.Devices()
	fresh := 0
	for _, d := range devs {
		if !d.Known {
			fresh++
		}
	}
	reply(w, map[string]any{"stan": tr(v["head"].(string)), "opis": tr(v["sub"].(string)), "sprawy": len(v["alerts"].([]Alert)), "atakuje": v["counts"].(map[string]int)["attack"],
		"zalogowani": v["logins_ok"], "nieudane": v["logins_fail"], "nowe_urzadzenia": fresh}, err)
}

func (s *Server) state(r *http.Request) (any, error) {
	f, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	return s.stateFor(f)
}

func (s *Server) stateSince(from int64) (map[string]any, error) {
	return s.stateFor(&Filter{st: s.st, from: from})
}

// stateFor: liczby i listy podlegają filtrowi, ale nagłówek i alarmy nie.
// Filtr nie może sprawić, że panel ogłosi spokój w czasie ataku.
func (s *Server) stateFor(f *Filter) (map[string]any, error) {
	ips, err := f.list()
	if err != nil {
		return nil, err
	}
	w, wargs := f.where()
	alerts, err := s.st.Alerts()
	if err != nil {
		return nil, err
	}
	feed, err := s.st.Events(w, 150, wargs...)
	if err != nil {
		return nil, err
	}
	var okN, failN, web int
	err = s.st.db.QueryRow(`SELECT COALESCE(SUM(kind='login' AND outcome='ok'),0),COALESCE(SUM(kind='login' AND outcome='fail'),0),COALESCE(SUM(status>0 AND kind IN('web','login')),0) FROM events WHERE `+w, wargs...).Scan(&okN, &failN, &web)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	count := map[string]int{}
	nowAttack, unknown, guests, targets := 0, 0, 0, 0
	points := []map[string]any{}
	for _, i := range ips {
		if i.Out {
			targets++
		}
		if i.In {
			guests++
			count[i.Verdict]++
			if !i.Private && !i.Labelled && i.Name == "" {
				unknown++
			}
		}
		if (i.Geo.Lat != 0 || i.Geo.Lon != 0) && len(points) < 3000 {
			points = append(points, map[string]any{"ip": i.IP, "lat": i.Geo.Lat, "lon": i.Geo.Lon, "v": i.Verdict, "last": i.Last, "name": i.Name, "city": i.Geo.City, "cc": i.Geo.CC, "in": i.In, "out": i.Out})
		}
	}
	for _, i := range f.allIPs() {
		if i.Verdict == "attack" && now-i.Last < 10*60000 {
			nowAttack++
		}
	}
	critical := 0
	for _, a := range alerts {
		if a.Sev >= 3 {
			critical++
		}
	}
	mood, head := "calm", "Brak aktywnych zagrożeń"
	switch {
	case critical > 0:
		mood, head = "alarm", "Wymagana reakcja"
	case nowAttack > 0:
		mood, head = "busy", "Wykryto próby ataku"
	case len(alerts) > 0:
		mood, head = "busy", "Alarmy do sprawdzenia"
	}
	var sub []string
	if nowAttack > 0 {
		t := plural(nowAttack, "adres atakuje", "adresy atakują", "adresów atakuje") + " w tej chwili"
		if critical == 0 {
			t += ", nie widać, żeby się udało"
		}
		sub = append(sub, t+".")
	}
	if len(f.allIPs()) == 0 {
		head, sub = "Czekam na pierwsze dane", []string{"Dodaj maszynę w Ustawieniach albo skieruj tu syslog."}
	} else {
		sub = append(sub, fmt.Sprintf("Wchodzące: %s, w tym %s.", plural(guests, "adres", "adresy", "adresów"), plural(unknown, "nieznany", "nieznane", "nieznanych")))
		if targets > 0 {
			sub = append(sub, fmt.Sprintf("Wychodzące: %s.", plural(targets, "adres", "adresy", "adresów")))
		}
		sub = append(sub, fmt.Sprintf("Logowania: %s, %s.", plural(okN, "udane", "udane", "udanych"), plural(failN, "nieudane", "nieudane", "nieudanych")))
	}
	blind := s.blind(time.Now())
	var stopped, from int
	if err := s.st.db.QueryRow(`SELECT COUNT(*),COUNT(DISTINCT ip) FROM events WHERE `+w+` AND kind='net' AND outcome='fail' AND tag IN('fw_block','threat')`, wargs...).Scan(&stopped, &from); err != nil {
		return nil, err
	}
	if stopped > 0 {
		sub = append(sub, fmt.Sprintf("Zapora zatrzymała %s z %s.", plural(stopped, "próbę", "próby", "prób"), plural(from, "adresu", "adresów", "adresów")))
	}
	return map[string]any{"blind": blind, "mood": mood, "head": head, "sub": strings.Join(sub, " "), "alerts": alerts, "feed": feed, "points": points,
		"counts": count, "logins_ok": okN, "logins_fail": failN, "web": web, "home": cfg().point(), "demo": s.demo, "geo": s.st.geo.Ready()}, nil
}

func (s *Server) timeline(r *http.Request) (any, error) {
	h := hours(r)
	from := since(r)
	const buckets = 96
	step := int64(h) * 3600000 / buckets
	f, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	f.from = from
	where, wargs := f.where()
	if ip := r.URL.Query().Get("ip"); ip != "" {
		where, wargs = "ts>=? AND ip=?", []any{from, ip}
	}
	rows, err := s.st.db.Query(`SELECT ip,(ts-?)/? b,COUNT(*),MAX(sev),SUM(kind='login') FROM events WHERE ip!='' AND `+where+` GROUP BY ip,b`, append([]any{from, step}, wargs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type lane struct {
		IP    string   `json:"ip"`
		Info  *IPInfo  `json:"info"`
		Cells [][4]int `json:"cells"`
		n     int
	}
	m := map[string]*lane{}
	for rows.Next() {
		var ip string
		var b, n, sev, lg int
		if err := rows.Scan(&ip, &b, &n, &sev, &lg); err != nil {
			return nil, err
		}
		l := m[ip]
		if l == nil {
			l = &lane{IP: ip}
			m[ip] = l
		}
		l.Cells = append(l.Cells, [4]int{min(b, buckets-1), n, sev, lg})
		l.n += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []*lane{}
	for _, l := range m {
		l.Info = s.st.IP(l.IP)
		out = append(out, l)
	}
	total := len(out)
	recent := func(a, b *lane) int { return cmp.Compare(b.Info.Last, a.Info.Last) }
	rank := map[string]int{"attack": 0, "watch": 1, "normal": 2, "known": 3}
	slices.SortFunc(out, func(a, b *lane) int {
		return cmp.Or(cmp.Compare(rank[a.Info.Verdict], rank[b.Info.Verdict]), recent(a, b))
	})
	if r.URL.Query().Get("short") == "1" && total > 40 { // skrót: najgroźniejsi i najświeżsi
		rest := out[20:]
		slices.SortFunc(rest, recent)
		out = append(out[:20:20], rest[:20]...)
	}
	out = out[:min(len(out), 500)]
	return map[string]any{"from": from, "step": step, "buckets": buckets, "lanes": out, "total": total}, nil
}

func (s *Server) ip(r *http.Request) (any, error) {
	ip := cleanIP(r.URL.Query().Get("ip"))
	if ip == "" {
		return nil, fmt.Errorf("to nie jest adres IP")
	}
	i := s.st.IP(ip)
	ev, err := s.st.Events("ip=?", 400, ip)
	if err != nil {
		return nil, err
	}
	type cnt struct {
		Name string `json:"name"`
		N    int    `json:"n"`
		OK   int    `json:"ok"`
		Fail int    `json:"fail"`
		Last int64  `json:"last"`
	}
	group := func(q string) ([]cnt, error) {
		out := []cnt{}
		rows, err := s.st.db.Query(q, ip)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var c cnt
			if err := rows.Scan(&c.Name, &c.N, &c.OK, &c.Fail, &c.Last); err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		return out, rows.Err()
	}
	users, err := group(`SELECT user,COUNT(*) n,SUM(outcome='ok'),SUM(outcome='fail'),MAX(ts) FROM events WHERE ip=? AND kind='login' AND user!='' GROUP BY user ORDER BY SUM(outcome='ok') DESC,n DESC LIMIT 50`)
	if err != nil {
		return nil, err
	}
	sites, err := group(`SELECT target,COUNT(*) n,SUM(status<400),SUM(status>=400),MAX(ts) FROM events WHERE ip=? AND path!='' AND target!='' AND kind IN('web','login') GROUP BY target ORDER BY n DESC LIMIT 30`)
	if err != nil {
		return nil, err
	}
	codes, err := s.st.codes("ip=?", ip)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, u := range users {
		names = append(names, u.Name)
	}
	conns, err := s.st.Conns("ip=? ORDER BY ended=0 DESC,last DESC LIMIT 60", ip)
	if err != nil {
		return nil, err
	}
	if err := s.st.fillLogins(conns); err != nil {
		return nil, err
	}
	var moved struct{ Down, Up int64 } // z punktu widzenia tego adresu
	if err := s.st.db.QueryRow(`SELECT COALESCE(MAX(d),0),COALESCE(MAX(u),0) FROM (SELECT SUM(CASE WHEN inip=?1 THEN down ELSE up END) d,SUM(CASE WHEN inip=?1 THEN up ELSE down END) u FROM netflow WHERE (inip=?1 OR peer=?1) AND hour>=?2 GROUP BY agent)`, ip, since(r)-3600000).Scan(&moved.Down, &moved.Up); err != nil {
		return nil, err
	}
	return map[string]any{"moved": []int64{moved.Down, moved.Up}, "domain": s.st.net.domain(ip), "dns": s.rdns.name(ip), "why": s.st.why(ip), "lists": s.st.lists.view(append([]string{}, i.Lists...)), "half": cfg().Fade, "info": i, "story": story(i, names), "events": ev, "users": users, "sites": sites, "codes": codes, "conns": conns}, nil
}

func (s *Server) loginList(r *http.Request) (any, error) {
	f, err := s.st.newFilter(r)
	if err != nil {
		return nil, err
	}
	w, args := f.where()
	rows, err := s.st.db.Query(`SELECT user,service,SUM(outcome='ok'),SUM(outcome='fail'),COUNT(DISTINCT ip),MAX(ts) FROM events WHERE kind='login' AND user!='' AND `+w+` GROUP BY user,service ORDER BY SUM(outcome='ok')>0 DESC,COUNT(*) DESC LIMIT 500`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	acc := []map[string]any{}
	for rows.Next() {
		var u, sv string
		var ok, fail, ips int
		var last int64
		if err := rows.Scan(&u, &sv, &ok, &fail, &ips, &last); err != nil {
			return nil, err
		}
		acc = append(acc, map[string]any{"user": u, "service": serviceLabel(sv), "key": sv, "ok": ok, "fail": fail, "ips": ips, "last": last})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	good, err := s.st.Events("((kind='login' AND outcome!='fail') OR kind='sudo' OR kind='logout') AND "+w, 200, args...)
	if err != nil {
		return nil, err
	}
	bad, err := s.st.Events("kind='login' AND outcome='fail' AND "+w, 200, args...)
	return map[string]any{"accounts": acc, "good": good, "bad": bad}, err
}
