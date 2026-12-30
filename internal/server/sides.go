package server

// Kto wchodzi, a dokąd łączą się nasze maszyny. Ten sam adres może być po obu
// stronach, więc przy każdym pamiętamy ostatni raz w każdą stronę.

const sidesKey = "ip_sides"

func outgoing(e *Event) bool { return e.Kind == "conn" && e.Method == "out" }

func (i *IPInfo) side(e *Event) {
	if outgoing(e) {
		i.LastOut = max(i.LastOut, e.Ts)
	} else {
		i.LastIn = max(i.LastIn, e.Ts)
	}
}

// loadSides uzupełnia adresy zapisane przez starszą wersję. Robi to raz.
func (s *Store) loadSides() error {
	if s.getKV(sidesKey) != "" {
		return nil
	}
	rows, err := s.db.Query(`SELECT ip,MAX(CASE WHEN kind='conn' AND method='out' THEN 0 ELSE ts END),MAX(CASE WHEN kind='conn' AND method='out' THEN ts ELSE 0 END) FROM events WHERE ip!='' GROUP BY ip`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		var in, out int64
		if err := rows.Scan(&ip, &in, &out); err != nil {
			return err
		}
		if i := s.ips[ip]; i != nil {
			i.LastIn, i.LastOut, i.dirty = max(i.LastIn, in), max(i.LastOut, out), true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	return s.setKV(sidesKey, "1")
}
