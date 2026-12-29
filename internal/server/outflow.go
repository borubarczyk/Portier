package server

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Alarm „dużo danych wychodzi do nieznanego adresu”. Liczy ostatnią dobę dla
// każdej pary urządzenie → adres w internecie.

const (
	outflowKey  = "outflow|"
	outflowMany = 5  // więcej naraz z jednego urządzenia to jeden wspólny alarm
	outflowMore = 10 // tyle razy powyżej progu alarmujemy drugi raz
	outflowBack = 10 // samo pobieranie też wysyła potwierdzenia, więc wymagamy co najmniej 1/10 pobranych
)

// Usługi, które wysyłają z wielu zmiennych adresów, więc poznajemy je po firmie.
var bigClouds = []string{"google", "microsoft", "apple", "amazon", "dropbox", "backblaze", "cloudflare", "facebook", "akamai", "fastly"}

func cloudName(org string) string {
	o := strings.ToLower(org)
	if i := slices.IndexFunc(bigClouds, func(c string) bool { return strings.Contains(o, c) }); i >= 0 {
		return bigClouds[i]
	}
	return ""
}

type outPair struct {
	agent, in, peer string
	up, down        int64
}

// outPairs: ile urządzenia wysłały do adresów w internecie. Gdy tę samą parę
// mierzy agent i router, liczy się większy pomiar, a nie suma.
func (s *Store) outPairs(from, to, least int64) ([]outPair, error) {
	rows, err := s.db.Query(`SELECT agent,inip,peer,SUM(up),SUM(down) FROM netflow WHERE hour>=? AND hour<? AND peer!='*' GROUP BY agent,inip,peer HAVING SUM(up)>=? ORDER BY SUM(up) DESC`, from, to, least)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []outPair
	seen := map[[2]string]bool{}
	for rows.Next() {
		var p outPair
		if err := rows.Scan(&p.agent, &p.in, &p.peer, &p.up, &p.down); err != nil {
			return nil, err
		}
		if k := [2]string{p.in, p.peer}; !isPrivate(p.peer) && !seen[k] {
			seen[k] = true
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

func (s *Store) told(prefix string, since int64) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE ts>? AND key LIKE ? ESCAPE '\'`, since, likePrefix(prefix)).Scan(&n)
	return n > 0, err
}

func (s *Store) outflow(now time.Time) error {
	limit := int64(cfg().OutMB) * 1000000
	if limit <= 0 {
		return nil
	}
	day := now.Add(-23 * time.Hour).Truncate(time.Hour).UnixMilli()
	cur, err := s.outPairs(day, now.UnixMilli()+1, limit)
	if err != nil || len(cur) == 0 {
		return err
	}
	// dokąd to urządzenie wysyłało już wcześniej
	past, err := s.outPairs(0, day, 1)
	if err != nil {
		return err
	}
	before := map[[2]string]int64{}
	for _, p := range past {
		before[[2]string{p.in, p.peer}] += p.up
		if c := cloudName(s.geo.Lookup(p.peer).Org); c != "" {
			before[[2]string{p.in, "@" + c}] += p.up
		}
	}
	since := now.Add(-24 * time.Hour).UnixMilli()
	found := map[string][]*Alert{}
	for _, p := range cur {
		if p.up*outflowBack < p.down {
			continue
		}
		i := s.IP(p.peer)
		bad := i.Verdict == "attack" || i.Verdict == "watch"
		// nazwa z DNS nie wystarczy, bo ustawia ją właściciel obcego adresu
		if !bad && (i.Labelled || i.Manual || s.ownIP(p.peer)) {
			continue
		}
		step, need := 1, limit
		if p.up >= limit*outflowMore {
			step, need = 2, limit*outflowMore
		}
		org := i.Geo.Org
		if c := cloudName(org); !bad && (before[[2]string{p.in, p.peer}] >= need || c != "" && before[[2]string{p.in, "@" + c}] >= need) {
			continue
		}
		who := outflowKey + p.in + "|" + p.peer + "|"
		// większy próg też liczy się jako zgłoszenie mniejszego
		dup, err := s.told(who+"2|", since)
		if err == nil && !dup && step == 1 {
			dup, err = s.told(who+"1|", since)
		}
		if err != nil {
			return err
		}
		if dup {
			continue
		}
		sum, _, _, err := s.flowSum(p.agent, p.in, p.peer, day, now.UnixMilli()+3600000)
		if err != nil {
			return err
		}
		_, prog, err := s.flowProgs(p.in, p.peer, s.net.localPort(p.in, p.peer), sum, since)
		if err != nil {
			return err
		}
		a := &Alert{Ts: now.UnixMilli(), Key: fmt.Sprintf("%s%d|%d|%s", who, step, now.UnixMilli(), p.agent), IP: p.peer, Sev: 2, Title: "Dużo danych wychodzi do nieznanego adresu"}
		if i.Verdict == "attack" {
			a.Sev, a.Title = 3, "Dużo danych wychodzi do groźnego adresu"
		}
		name, _, _ := s.book.Find(p.in)
		if name == "" || strings.HasPrefix(name, "Sieć lokalna") {
			name = p.in
		} else {
			name += " (" + p.in + ")"
		}
		dst := p.peer
		if l := strings.Join(slices.DeleteFunc([]string{org, countryPL(i.Geo.CC)}, func(x string) bool { return x == "" }), ", "); l != "" {
			dst += " (" + l + ")"
		}
		a.Text = fmt.Sprintf("Z %s wyszło %s do %s w ciągu ostatniej doby.", name, sizePL(p.up), dst)
		p2p, sure := false, false
		var names []string
		for _, x := range prog {
			p2p, sure = p2p || x.class == "p2p", sure || x.How != "guess"
			names = append(names, x.Who)
		}
		switch {
		case p2p && sure:
			continue // tak działa torrent, a każdy odbiorca to inny adres
		case p2p:
			// domysł: jedno zgłoszenie na dobę zamiast osobnego dla każdego odbiorcy
			pre := outflowKey + p.in + "|p2p:"
			if dup, err = s.told(pre, since); err != nil {
				return err
			}
			if dup || slices.ContainsFunc(found[p.in], func(o *Alert) bool { return strings.HasPrefix(o.Key, pre) }) {
				continue
			}
			a.Key = fmt.Sprintf("%s%s|%d|%d|%s", pre, p.peer, step, now.UnixMilli(), p.agent)
			a.Text += " To prawdopodobnie torrent, bo na tej maszynie działa taki program. Sprawdź, czy udostępnia tylko to, co ma udostępniać."
		case len(names) > 0:
			a.Text += " Program: " + strings.Join(names, ", ") + ". Jeśli to Twoja kopia zapasowa albo udostępnianie, oznacz adres jako zaufany."
		default:
			a.Text += " Nie wiadomo, który program to wysyła. Jeśli to Twoja kopia zapasowa albo udostępnianie, oznacz adres jako zaufany."
		}
		if acts, err := s.peerActs(p.peer, since, now.UnixMilli()); err == nil && len(acts) > 0 && acts[0].Kind == "web" {
			a.Text += " Ten adres otwierał w tym czasie Twoją stronę " + acts[0].Target + "."
		}
		found[p.in] = append(found[p.in], a)
	}
	for in, l := range found {
		if len(l) > outflowMany {
			pre := outflowKey + in + "|*|"
			dup, err := s.told(pre, since)
			if err != nil {
				return err
			}
			if dup {
				continue
			}
			name, _, _ := s.book.Find(in)
			l = []*Alert{{Ts: now.UnixMilli(), Key: pre + strconv.FormatInt(now.UnixMilli(), 10), Sev: slices.MaxFunc(l, func(a, b *Alert) int { return a.Sev - b.Sev }).Sev, Title: "Dużo danych wychodzi do wielu nieznanych adresów",
				Text: fmt.Sprintf("Urządzenie %s wysłało dużo danych do %d nieznanych adresów w ciągu ostatniej doby. Zobacz w widoku Ruch sieciowy, dokąd to idzie.", orHost(name, in), len(l))}}
		}
		s.raise(l...)
	}
	return nil
}

func (s *Store) ownIP(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.agentIPs {
		if m[ip] {
			return true
		}
	}
	return false
}

func (n *NetLive) localPort(in, peer string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.local[[2]string{in, peer}]
}

// flowOfAlert wskazuje przepływ, którego dotyczy alarm.
func flowOfAlert(key string) map[string]string {
	x, ok := strings.CutPrefix(key, outflowKey)
	if !ok {
		return nil
	}
	p := strings.SplitN(x, "|", 5)
	if len(p) < 5 {
		return nil
	}
	return map[string]string{"a": p[0], "b": strings.TrimPrefix(p[1], "p2p:"), "agent": p[4]}
}
