package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Pierwsze kroki. Nowy punkt to jeden wpis na tej liście: check sam wykrywa,
// czy zrobione, i w jednym zdaniu mówi, co widzi.
type startStep struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Why   string `json:"why"`
	Act   string `json:"act"`  // napis na przycisku
	Link  string `json:"link"` // dokąd prowadzi
	Skip  bool   `json:"skip"` // nie każdy tego używa, więc można pominąć
	check func(*Server) (bool, string)
	show  func(*Server) bool // nil = zawsze
}

var startSteps = []startStep{
	{ID: "agent", Name: "Agent działa", Why: "Bez agenta nie widać logowań, stron ani połączeń.", Act: "Dodaj maszynę", Link: "ustawienia/maszyny", Skip: false, check: func(s *Server) (bool, string) {
		_, l := s.st.Sources()
		n := 0
		for _, a := range l {
			if (a.OS == "linux" || a.OS == "windows") && time.Since(time.UnixMilli(a.Last)) < silentAfter() {
				n++
			}
		}
		return n > 0, plural(n, "maszyna wysyła dane", "maszyny wysyłają dane", "maszyn wysyła dane")
	}},
	{ID: "siec", Name: "Własna sieć opisana", Why: "Portier odróżni domowników od obcych i nie będzie alarmował o swoich.", Act: "Opisz sieć", Link: "ustawienia/adresy", Skip: false, check: func(s *Server) (bool, string) {
		for _, a := range s.book.All() {
			if p, err := parsePrefix(a.IP); err == nil && !p.IsSingleIP() && privateAddr(p.Addr()) {
				return true, strings.Trim(a.Name+", "+a.IP, ", ")
			}
		}
		return false, ""
	}},
	{ID: "unifi", Name: "UniFi podłączone", Why: "Nazwy urządzeń i powiadomienia o nowych.", Act: "Podłącz UniFi", Link: "ustawienia/integracje", Skip: true, check: func(s *Server) (bool, string) {
		if s.unifi == nil {
			return false, ""
		}
		i := s.unifi.Info()
		return i["ok"].(bool), i["state"].(string)
	}},
	{ID: "unifilog", Name: "Logi z UniFi (SIEM)", Why: "Co zatrzymuje zapora, wykryte zagrożenia i VPN. Sam klucz API tego nie daje.", Act: "Jak włączyć", Link: "ustawienia/integracje", Skip: true, check: func(s *Server) (bool, string) {
		if x := s.blind(time.Now()); x != "" {
			return false, x
		}
		return s.st.unifiLog.Load() > 0, ""
	}, show: func(s *Server) bool {
		return s.unifi != nil && s.unifi.Info()["ok"] == true || s.st.unifiLog.Load() > 0
	}},
	{ID: "adguard", Name: "AdGuard lub Pi-hole podłączony", Why: "Nazwy stron zamiast adresów i kto o co pytał.", Act: "Podłącz", Link: "ustawienia/integracje", Skip: true, check: func(s *Server) (bool, string) {
		if s.adguards == nil {
			return false, ""
		}
		state := ""
		for _, a := range s.adguards.List() {
			if state = a.State; a.OK {
				return true, orHost(a.Name, a.URL)
			}
		}
		return false, state
	}},
	{ID: "ntfy", Name: "Alarmy na telefon", Why: "Powiadomienie, gdy trzeba zareagować: ntfy, e-mail, Teams, Slack i inne.", Act: "Podłącz powiadomienia", Link: "ustawienia/integracje", Skip: true, check: func(s *Server) (bool, string) {
		if s.chans != nil && len(s.chans.list()) > 0 {
			return true, ""
		}
		if s.ntfy == nil {
			return false, ""
		}
		_, from := s.ntfy.config()
		return from != "", ""
	}},
	{ID: "crowdsec", Name: "CrowdSec podłączony", Why: "Blokowanie adresu jednym kliknięciem.", Act: "Podłącz CrowdSec", Link: "ustawienia/integracje", Skip: true, check: func(s *Server) (bool, string) {
		return s.cs != nil && s.cs.client() != nil, ""
	}},
	{ID: "https", Name: "Panel tylko przez HTTPS", Why: "Hasło i sesja nie idą przez sieć otwartym tekstem.", Act: "Ustaw HTTPS", Link: "ustawienia/bezpieczenstwo", Skip: true, check: func(s *Server) (bool, string) {
		c := s.auth.sec.get()
		return c.HTTPS, c.URL
	}},
	{ID: "kopia", Name: "Kopia zapasowa", Why: "Codzienna kopia ustawień robi się sama.", Act: "Zobacz kopie", Link: "ustawienia/dane", Skip: false, check: func(s *Server) (bool, string) {
		l, _ := os.ReadDir(backupDir())
		for _, e := range l {
			if i, err := e.Info(); err == nil && reBackup.MatchString(e.Name()) && time.Since(i.ModTime()) < 49*time.Hour {
				return true, "Codziennie do " + backupDir()
			}
		}
		if n, _ := backupKeep(); n == 0 {
			return false, "Wyłączona w pliku .env (PORTIER_BACKUP)"
		}
		return false, "Nie ma świeżej kopii"
	}},
}

const startKey = "cfg|start"

type startState struct {
	Hidden bool     `json:"hidden"`
	Skip   []string `json:"skip"`
}

func (s *Server) startState() (x startState) {
	_ = json.Unmarshal([]byte(s.st.getKV(startKey)), &x)
	return x
}

func (s *Server) startView() any {
	type view struct {
		startStep
		Done    bool   `json:"done"`
		Skipped bool   `json:"skipped"`
		State   string `json:"state"`
	}
	st, out, left := s.startState(), []view{}, 0
	for _, x := range startSteps {
		if x.show != nil && !x.show(s) {
			continue
		}
		v := view{startStep: x, Skipped: slices.Contains(st.Skip, x.ID)}
		if v.Done, v.State = x.check(s); !v.Done && !v.Skipped {
			left++
		}
		out = append(out, v)
	}
	return map[string]any{"steps": out, "left": left, "hidden": st.Hidden}
}

func (s *Server) saveStart(r *http.Request) error {
	var in struct {
		Hidden *bool
		ID     string
		Skip   bool
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	x := s.startState()
	if in.Hidden != nil {
		x.Hidden = *in.Hidden
	}
	for _, p := range startSteps {
		if p.ID == in.ID && p.Skip {
			x.Skip = slices.DeleteFunc(x.Skip, func(i string) bool { return i == p.ID })
			if in.Skip {
				x.Skip = append(x.Skip, p.ID)
			}
		}
	}
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	return s.st.setKV(startKey, string(b))
}

/* ---------- Podpowiedzi do pól ---------- */

// lanIP: adres maszyny w sieci domowej, bez sieci Dockera i VPN.
func lanIP(ips map[string]bool) netip.Addr {
	var l []netip.Addr
	for ip := range ips {
		if a := toAddr(ip); a.Is4() && a.IsPrivate() && !dockerNet.Contains(a) {
			l = append(l, a)
		}
	}
	slices.SortFunc(l, func(a, b netip.Addr) int { return b.Compare(a) }) // 192.168 przed 10, bo tam bywa VPN
	if len(l) == 0 {
		return netip.Addr{}
	}
	return l[0]
}

// homeNet zgaduje sieć domową: ta, w której jest najwięcej maszyn z agentem.
func (s *Store) homeNet() (best netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := map[netip.Prefix]int{}
	for _, ips := range s.agentIPs {
		if a := lanIP(ips); a.IsValid() {
			p, _ := a.Prefix(24)
			n[p]++
			if n[p] > n[best] || n[p] == n[best] && best.Addr().Less(p.Addr()) {
				best = p
			}
		}
	}
	return best
}

var (
	reAdGuard = regexp.MustCompile(`(?i)adguard|pi-?hole`)
	reNtfy    = regexp.MustCompile(`(?i)(?:^|[-_ ])ntfy`)
)

// machineWith szuka maszyny z danym kontenerem i portu, na którym ktoś się z nim łączy.
func (s *Store) machineWith(re *regexp.Regexp, not ...int) (ip netip.Addr, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	agent := ""
	for _, x := range s.sources {
		if n, ok := strings.CutPrefix(x.Name, "Kontener "); ok && re.MatchString(n) && (agent == "" || x.Agent < agent) {
			agent = x.Agent
		}
	}
	for a, l := range s.conns {
		for _, c := range l {
			if c.Dir == "in" && re.MatchString(c.Who()) && (agent == "" || agent == a) {
				agent = a
				if !slices.Contains(not, c.Port) && (port == 0 || c.Port < port) {
					port = c.Port
				}
			}
		}
	}
	return lanIP(s.agentIPs[agent]), port
}

// hints podpowiada adresy do wpisania klawiszem Tab. Biorą się tylko z tego, co
// zgłosili agenci: nazwy z logów stron może podstawić każdy, kto otworzy stronę.
func (s *Server) hints(r *http.Request) any {
	out := map[string]string{"unifi": "https://192.168.1.1"} // tak bramy UniFi ustawiają się fabrycznie
	n := s.st.homeNet()
	if me := s.auth.sec.get().from(r).ip; !n.IsValid() && me.Is4() && me.IsPrivate() && !dockerNet.Contains(me) {
		n, _ = me.Prefix(24)
	}
	if n.IsValid() {
		out["lan"], out["unifi"] = n.String(), "https://"+n.Addr().Next().String()
	}
	if ip, port := s.st.machineWith(reAdGuard, 53, 853, 443, 5443); ip.IsValid() {
		if port == 0 {
			port = 3000
		}
		out["adguard"] = strings.TrimSuffix(fmt.Sprintf("http://%s:%d", ip, port), ":80")
	}
	if ip, _ := s.st.machineWith(reNtfy); ip.IsValid() { // ntfy stoi obok, więc zwykle pod tą samą domeną co panel
		host := cleanDomain(strings.Split(r.Host, ":")[0])
		if _, dom, ok := strings.Cut(host, "."); ok && strings.Contains(dom, ".") && !toAddr(host).IsValid() {
			out["ntfy"] = "https://ntfy." + dom + "/portier"
		}
	}
	return out
}

type dnsFound struct {
	URL   string `json:"url"`
	Agent string `json:"agent"`
	Who   string `json:"who"`
}

// adguardsFound: serwery AdGuard i Pi-hole widoczne na maszynach z agentem,
// których panel nie jest jeszcze podłączony.
func (s *Server) adguardsFound() ([]dnsFound, error) {
	out := []dnsFound{}
	have := map[string]bool{}
	if s.adguards != nil {
		for _, a := range s.adguards.List() {
			have[strings.TrimPrefix(strings.TrimPrefix(a.URL, "http://"), "https://")] = true
		}
	}
	rows, err := s.st.db.Query(`SELECT agent,port,inner,proc,container,addrs FROM ports WHERE proto='tcp' AND gone=0 ORDER BY agent,port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type box struct{ agent, who string }
	best, order, done := map[box]int{}, []box{}, map[box]bool{}
	ips := map[string]netip.Addr{}
	for rows.Next() {
		p, addrs := PortRow{}, ""
		if err := rows.Scan(&p.Agent, &p.Port, &p.Inner, &p.Proc, &p.Container, &addrs); err != nil {
			return nil, err
		}
		p.Addrs = strings.Fields(addrs)
		if p.local() || !reAdGuard.MatchString(p.who()) || slices.Contains([]int{53, 443, 784, 853, 5443, 6060, 8853}, p.connPort()) {
			continue
		}
		k := box{p.Agent, p.who()}
		if _, ok := ips[p.Agent]; !ok {
			s.st.mu.Lock()
			ips[p.Agent] = lanIP(s.st.agentIPs[p.Agent])
			s.st.mu.Unlock()
		}
		ip := ips[p.Agent]
		if !ip.IsValid() {
			continue
		}
		at := netip.AddrPortFrom(ip, uint16(p.Port)).String()
		if have[at] || p.Port == 80 && have[ip.String()] {
			done[k] = true
		}
		if best[k] == 0 {
			order = append(order, k)
			best[k] = p.Port
		}
	}
	for _, k := range order {
		if !done[k] {
			out = append(out, dnsFound{strings.TrimSuffix(fmt.Sprintf("http://%s:%d", ips[k.agent], best[k]), ":80"), k.agent, k.who})
		}
	}
	return out, rows.Err()
}
