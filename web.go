package main

import (
	"net/http"
	"strconv"
)

// isWeb wybiera żądania HTTP (także te, które są próbą logowania w aplikacji).
const isWeb = `kind IN('web','login') AND path!='' AND status>0`

type codeStat struct {
	Code int    `json:"code"`
	N    int    `json:"n"`
	IPs  int    `json:"ips"`
	Last int64  `json:"last"`
	Text string `json:"text"`
}

var codeText = map[int]string{
	101: "Połączenie na żywo (WebSocket)", 200: "OK, strona wydana", 201: "Utworzono", 204: "OK, bez treści", 206: "OK, fragment pliku",
	301: "Przeniesiono na stałe", 302: "Przekierowano", 303: "Przekierowano", 304: "Bez zmian od ostatniego razu", 307: "Przekierowano", 308: "Przeniesiono na stałe",
	400: "Błędne żądanie", 401: "Wymaga zalogowania", 403: "Dostęp zabroniony", 404: "Nie ma takiej strony", 405: "Niedozwolona metoda", 408: "Za długo zwlekał",
	410: "Strona usunięta", 413: "Za duży plik", 416: "Zły fragment pliku", 418: "Odmowa", 421: "Zły serwer", 422: "Niepoprawne dane", 429: "Za dużo żądań",
	444: "Nginx rozłączył bez odpowiedzi", 494: "Za duży nagłówek", 495: "Błąd certyfikatu", 497: "HTTP na porcie HTTPS", 499: "Gość rozłączył się sam",
	500: "Błąd aplikacji", 501: "Nieobsługiwane", 502: "Aplikacja nie odpowiada", 503: "Usługa niedostępna", 504: "Aplikacja odpowiada za długo",
}

func codeName(c int) string {
	if t, ok := codeText[c]; ok {
		return t
	}
	switch c / 100 {
	case 1:
		return "Informacja"
	case 2:
		return "Udane"
	case 3:
		return "Przekierowanie"
	case 4:
		return "Odrzucone"
	case 5:
		return "Błąd serwera"
	}
	return "Nieznany kod"
}

func (s *Store) codes(where string, args ...any) ([]codeStat, error) {
	rows, err := s.db.Query(`SELECT status,COUNT(*),COUNT(DISTINCT ip),MAX(ts) FROM events WHERE `+isWeb+` AND `+where+` GROUP BY status ORDER BY 2 DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []codeStat{}
	for rows.Next() {
		var c codeStat
		if err := rows.Scan(&c.Code, &c.N, &c.IPs, &c.Last); err != nil {
			return nil, err
		}
		c.Text = codeName(c.Code)
		out = append(out, c)
	}
	return out, rows.Err()
}

// web: kody odpowiedzi w czasie, według stron i pojedyncze żądania.
func (s *Server) web(r *http.Request) (any, error) {
	const buckets = 48
	from := since(r)
	step := int64(hours(r)) * 3600000 / buckets
	where, args := "ts>=?", []any{from}
	if site := r.URL.Query().Get("site"); site != "" {
		where, args = where+" AND target=?", append(args, site)
	}
	codes, err := s.st.codes(where, args...)
	if err != nil {
		return nil, err
	}
	chart := make([][6]int, buckets) // indeks = klasa kodu
	rows, err := s.st.db.Query(`SELECT (ts-?)/?,status/100,COUNT(*) FROM events WHERE `+isWeb+` AND `+where+` GROUP BY 1,2`, append([]any{from, step}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b, class, n int
		if err := rows.Scan(&b, &class, &n); err != nil {
			return nil, err
		}
		if class >= 1 && class <= 5 && b >= 0 {
			chart[min(b, buckets-1)][class] += n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type site struct {
		Name string `json:"name"`
		N    int    `json:"n"`
		C2   int    `json:"c2"`
		C3   int    `json:"c3"`
		C4   int    `json:"c4"`
		C5   int    `json:"c5"`
		Last int64  `json:"last"`
	}
	sites := []site{}
	sr, err := s.st.db.Query(`SELECT target,COUNT(*),SUM(status/100=2),SUM(status/100=3),SUM(status/100=4),SUM(status/100=5),MAX(ts) FROM events WHERE `+isWeb+` AND ts>=? AND target!='' GROUP BY target ORDER BY 2 DESC LIMIT 100`, from)
	if err != nil {
		return nil, err
	}
	defer sr.Close()
	for sr.Next() {
		var x site
		if err := sr.Scan(&x.Name, &x.N, &x.C2, &x.C3, &x.C4, &x.C5, &x.Last); err != nil {
			return nil, err
		}
		sites = append(sites, x)
	}
	if err := sr.Err(); err != nil {
		return nil, err
	}
	// filtr kodu zawęża tylko listę żądań; "4" to cała grupa 4xx, "404" jeden kod
	if c, _ := strconv.Atoi(r.URL.Query().Get("code")); c >= 100 {
		where, args = where+" AND status=?", append(args, c)
	} else if c > 0 {
		where, args = where+" AND status/100=?", append(args, c)
	}
	reqs, err := s.st.Events(isWeb+" AND "+where, 200, args...)
	return map[string]any{"from": from, "step": step, "codes": codes, "chart": chart, "sites": sites, "requests": reqs}, err
}
