package server

import (
	"log"
	"sort"
	"sync"
	"time"
)

// W ruchliwej sieci każda godzina to setki tysięcy par „urządzenie i adres”.
// Osobno zostają największe, a resztę każdego urządzenia sumujemy w jednym
// wierszu z adresem „*”. Podsumowania się zgadzają, a baza ma stały rozmiar.

const (
	restPeer   = "*"
	flowsFresh = 5000 // par na godzinę i punkt pomiaru przez pierwsze dwie doby
	flowsOld   = 500  // potem
	flowsDays  = 48 * time.Hour
	flowsSmall = 100000 // starsze pary mniejsze niż tyle bajtów i tak trafiają do sumy
	flowsWrite = 10000  // par w jednym zapisie, czyli na 20 sekund
	flowsBatch = 4      // tyle godzin naraz, żeby nie blokować zapisu na długo
)

type flowHour struct {
	hour  int64
	agent string
}

// flowTrim pamięta, które godziny czekają na zwinięcie. Używa jej tylko Save.
type flowTrim struct {
	mu    sync.Mutex
	ready bool
	last  int64 // godzina ostatniego przeglądu
	queue []flowHour
}

func (st *Store) flowHours(q string, args ...any) ([]flowHour, error) {
	rows, err := st.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []flowHour
	for rows.Next() {
		var h flowHour
		if err := rows.Scan(&h.hour, &h.agent); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (n *NetLive) trim(st *Store, now time.Time) error {
	t := &n.trimmer
	t.mu.Lock()
	defer t.mu.Unlock()
	hour, old := now.Truncate(time.Hour).UnixMilli(), now.Add(-flowsDays).Truncate(time.Hour).UnixMilli()
	if !t.ready { // po starcie: raz przejrzyj wszystko, także bazę z poprzedniej wersji
		l, err := st.flowHours(`SELECT hour,agent FROM netflow GROUP BY hour,agent HAVING COUNT(*)>CASE WHEN hour<? THEN ? ELSE ? END ORDER BY hour DESC`, old, flowsOld*2, flowsFresh)
		if err != nil {
			return err
		}
		t.queue, t.ready, t.last = l, true, hour
		if len(l) > 0 {
			log.Printf("ruch sieciowy: godzin do zwinięcia: %d", len(l))
		}
	}
	if t.last != hour { // godzina zamknięta oraz ta, która właśnie skończyła dwie doby
		l, err := st.flowHours(`SELECT DISTINCT hour,agent FROM netflow WHERE hour IN(?,?)`, t.last, old-time.Hour.Milliseconds())
		if err != nil {
			return err
		}
		t.queue, t.last = append(l, t.queue...), hour
	}
	// bieżąca godzina potrafi urosnąć ponad miarę, zanim się skończy
	todo, err := st.flowHours(`SELECT hour,agent FROM netflow WHERE hour=? GROUP BY agent HAVING COUNT(*)>?`, hour, flowsFresh*2)
	if err != nil {
		return err
	}
	k := min(flowsBatch, len(t.queue))
	todo = append(todo, t.queue[:k]...)
	for _, h := range todo {
		if err := st.foldFlows(h, h.hour < old); err != nil {
			return err // kolejka zostaje, spróbujemy za chwilę
		}
	}
	t.queue = t.queue[k:]
	return nil
}

func (st *Store) foldFlows(h flowHour, old bool) error {
	keep, small, up := flowsFresh, int64(0), int64(5000000)
	if old {
		keep, small = flowsOld, flowsSmall
	}
	// alarm o wysyłaniu sumuje dobę, więc przez dwie doby większe wysyłki zostają bez względu na limit
	if o := int64(cfg().OutMB) * 1000000 / 24; o > 0 {
		up = min(up, o)
	}
	if old {
		up = 1 << 62
	}
	tx, err := st.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// najpierw zapis: transakcja zaczęta od odczytu dostałaby odmowę, gdy ktoś zapisze w międzyczasie
	if _, err := tx.Exec(`DELETE FROM netflow WHERE hour=0`); err != nil {
		return err
	}
	var edge int64
	err = tx.QueryRow(`SELECT COALESCE((SELECT down+up FROM netflow WHERE hour=? AND agent=? AND peer!='*' ORDER BY down+up DESC LIMIT 1 OFFSET ?),0)`, h.hour, h.agent, keep).Scan(&edge)
	if err != nil {
		return err
	}
	if edge = max(edge, small); edge == 0 {
		return nil
	}
	const which = ` FROM netflow WHERE hour=? AND agent=? AND peer!='*' AND down+up<=? AND up<?`
	if _, err := tx.Exec(`INSERT INTO netflow SELECT hour,agent,inip,'*',0,0,'',SUM(down),SUM(up)`+which+` GROUP BY inip ON CONFLICT DO UPDATE SET down=down+excluded.down,up=up+excluded.up`, h.hour, h.agent, edge, up); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE`+which, h.hour, h.agent, edge, up); err != nil {
		return err
	}
	return tx.Commit()
}

// foldBatch zwija drobne rozmowy jeszcze przed zapisem. Zapis setek tysięcy
// par naraz blokowałby bazę dłużej, niż agenci chcą czekać.
func foldBatch(use map[useKey]*useVal) map[useKey]*useVal {
	if len(use) <= flowsWrite {
		return use
	}
	// wysłane liczą się poczwórnie, bo to one mogą być wyciekiem
	weight := func(v *useVal) int64 { return v.down + 4*v.up }
	keys := make([]useKey, 0, len(use))
	for k := range use {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool { return weight(use[keys[a]]) > weight(use[keys[b]]) })
	out := make(map[useKey]*useVal, flowsWrite+1000)
	for i, k := range keys {
		v := use[k]
		if i >= flowsWrite {
			k = useKey{hour: k.hour, agent: k.agent, in: k.in, peer: restPeer}
			v = &useVal{down: v.down, up: v.up}
		}
		if o := out[k]; o != nil {
			o.down, o.up = o.down+v.down, o.up+v.up
		} else {
			out[k] = v
		}
	}
	return out
}
