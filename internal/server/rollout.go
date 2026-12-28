package server

import (
	"encoding/json"
	"log"
	"sync"
	"time"

	"portier/internal/proto"
)

// Aktualizacja agentów po jednej maszynie. Serwer tylko proponuje wersję; agent
// sam sprawdza na GitHubie, czy plik jest prawdziwy. Gdy na którejś maszynie
// nowa wersja nie zadziała, pozostałe zostają przy starej.

const (
	rolloutKey   = "cfg|agenci-stop"
	rolloutCalm  = 5 * time.Minute  // po starcie serwera, żeby nie rozsyłać wersji, która sama zaraz padnie
	rolloutGap   = 2 * time.Minute  // przerwa po udanej maszynie
	rolloutLimit = 20 * time.Minute // tyle ma maszyna na powrót
	rolloutSkip  = 6 * time.Hour    // ponowna próba po błędzie, który niczego nie zepsuł
)

type rolloutStop struct {
	Version string `json:"version"`
	Agent   string `json:"agent"`
	Why     string `json:"why"`
}

type Rollout struct {
	mu      sync.Mutex
	st      *Store
	version string
	started time.Time
	cur     string // maszyna, która właśnie się aktualizuje
	at      time.Time
	good    time.Time
	skip    map[string]time.Time
	stop    rolloutStop
}

func NewRollout(st *Store) *Rollout {
	r := &Rollout{st: st, version: proto.Version, started: time.Now(), skip: map[string]time.Time{}}
	_ = json.Unmarshal([]byte(st.getKV(rolloutKey)), &r.stop)
	return r
}

func (r *Rollout) halt(agent, why string) *Alert {
	r.cur, r.stop = "", rolloutStop{r.version, agent, why}
	b, _ := json.Marshal(r.stop)
	if err := r.st.setKV(rolloutKey, string(b)); err != nil {
		log.Println("aktualizacja agentów:", err)
	}
	return &Alert{Ts: time.Now().UnixMilli(), Key: ownAlert + "agentupd|" + agent + "|" + r.version, Sev: 2, Title: "Aktualizacja agenta nie udała się: " + agent,
		Text: "Powód: " + why + ". Pozostałe maszyny zostają przy dotychczasowej wersji. Sprawdź tę maszynę, a potem wznów aktualizację w Ustawieniach, w sekcji Aktualizacje."}
}

// offer zwraca wersję, którą agent ma teraz zainstalować, albo pusty napis.
func (r *Rollout) offer(p *Payload, now time.Time) string {
	r.mu.Lock()
	v, al := r.decide(p, now)
	r.mu.Unlock()
	if al != nil {
		r.st.raise(al)
	}
	return v
}

func (r *Rollout) decide(p *Payload, now time.Time) (string, *Alert) {
	if p.Version == r.version {
		if r.cur == p.Agent {
			r.cur, r.good = "", now
		}
		return "", nil
	}
	if !cfg().AgentUpdates || !proto.IsVersion(r.version) || p.Update != "self" || r.stop.Version == r.version || now.Sub(r.started) < rolloutCalm {
		return "", nil
	}
	if p.UpdateFor == r.version && p.UpdateNote != "" {
		if p.UpdateBack {
			return "", r.halt(p.Agent, clip(p.UpdateNote, 200))
		}
		if r.cur == p.Agent { // nic się nie zmieniło, np. brak dostępu do GitHuba
			r.cur, r.skip[p.Agent] = "", now
		}
	}
	if r.cur != "" && r.cur != p.Agent {
		if now.Sub(r.at) > rolloutLimit {
			return "", r.halt(r.cur, "maszyna nie wróciła po aktualizacji")
		}
		return "", nil
	}
	if r.cur == p.Agent {
		if now.Sub(r.at) > rolloutLimit {
			r.cur, r.skip[p.Agent] = "", now
			return "", nil
		}
		return r.version, nil
	}
	if now.Sub(r.good) < rolloutGap || now.Sub(r.skip[p.Agent]) < rolloutSkip {
		return "", nil
	}
	r.cur, r.at = p.Agent, now
	return r.version, nil
}

// resume wznawia po porażce. Agent sam odczeka dobę, zanim znów spróbuje tej samej wersji.
func (r *Rollout) resume() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stop.Agent != "" {
		r.skip[r.stop.Agent] = time.Now()
	}
	r.stop = rolloutStop{}
	return r.st.setKV(rolloutKey, "{}")
}

type agentUpdate struct {
	AgentStat
	State string `json:"state"`
	Text  string `json:"text"`
}

func (r *Rollout) view() map[string]any {
	_, l := r.st.Sources()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []agentUpdate{}
	halted := r.stop.Version == r.version
	for _, a := range l {
		if a.OS != "linux" && a.OS != "windows" {
			continue
		}
		x := agentUpdate{AgentStat: a}
		note := ""
		if a.UpdateFor == r.version && a.UpdateNote != "" {
			note = a.UpdateNote
		}
		switch {
		case a.Version == r.version:
			x.State, x.Text = "ok", "Aktualny, ta sama wersja co serwer"
		case a.Update == "image":
			x.State, x.Text = "image", "Aktualizuje się razem z kontenerem"
		case a.Update == "":
			x.State, x.Text = "manual", "Zaktualizuj raz ręcznie, potem zrobi to sam"
		case a.Update != "self":
			x.State, x.Text = "manual", "Ta instalacja nie aktualizuje się sama"
		case !proto.IsVersion(r.version):
			x.State, x.Text = "off", "Serwer ma wersję zbudowaną samodzielnie"
		case a.UpdateBack && note != "":
			x.State, x.Text = "bad", "Wróciła poprzednia wersja: "+note
		case r.cur == a.Name:
			x.State, x.Text = "now", "Aktualizuje się"
		case note != "":
			x.State, x.Text = "bad", "Nie udało się: "+note
		case !cfg().AgentUpdates:
			x.State, x.Text = "off", "Automatyczna aktualizacja jest wyłączona"
		case halted:
			x.State, x.Text = "off", "Wstrzymana"
		default:
			x.State, x.Text = "wait", "Czeka na swoją kolej"
		}
		out = append(out, x)
	}
	v := map[string]any{"agents": out, "on": cfg().AgentUpdates, "stop": nil}
	if halted {
		v["stop"] = r.stop
	}
	return v
}
