package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Wzór nierozpoznanej linii: bez liczb i identyfikatorów, żeby tysiące
// podobnych wpisów pokazać jako jeden, z licznikiem.
type pattern struct {
	Text string `json:"text"` // ostatni przykład
	N    int    `json:"n"`
	Last int64  `json:"last"`
}

// losowe identyfikatory, np. requestId, tworzyłyby z każdej linii nowy wzór
var reToken = regexp.MustCompile(`[A-Za-z0-9_+=-]{12,}`)

func blur(s string) string {
	s = reToken.ReplaceAllStringFunc(s, func(t string) string {
		digits, turns := 0, 0
		for i := range len(t) {
			if t[i] >= '0' && t[i] <= '9' {
				digits++
			}
			if i > 0 && t[i-1] >= 'a' && t[i-1] <= 'z' && t[i] >= 'A' && t[i] <= 'Z' {
				turns++
			}
		}
		if digits > 1 || turns > 2 {
			return "#"
		}
		return t
	})
	return rePattern.ReplaceAllString(s, "#")
}

var rePattern = regexp.MustCompile(`[0-9a-fA-F]{8,}|\d+`)

const maxPatterns = 40

func (s *SourceStat) note(line string, now int64) {
	k := clip(blur(line), 120)
	p := s.patterns[k]
	if p == nil {
		if len(s.patterns) >= maxPatterns {
			s.other++
			return
		}
		if s.patterns == nil {
			s.patterns = map[string]*pattern{}
		}
		p = &pattern{}
		s.patterns[k] = p
	}
	p.Text, p.N, p.Last = line, p.N+1, now
}

// Znane aplikacje: czego można się po ich logach spodziewać.
var sourceHints = []struct {
	re   *regexp.Regexp
	text string
	skip bool // logi czysto techniczne, można pominąć
}{
	{regexp.MustCompile(`(?i)adguard`), "Stąd Portier bierze logowania do panelu AdGuarda. Zapytania DNS pobiera osobno, przez API: podłącz AdGuard w Ustawieniach, w sekcji Integracje.", false},
	{regexp.MustCompile(`(?i)grafana`), "Stąd Portier bierze logowania do Grafany. Reszta wpisów opisuje jej własną pracę.", false},
	{regexp.MustCompile(`(?i)cadvisor|prometheus|exporter|loki|promtail|telegraf|watchtower|portainer.agent|uptime|speedtest`), "Narzędzie do monitorowania. Jego logi opisują własną pracę, a nie to, kto się łączy.", true},
	{regexp.MustCompile(`(?i)crowdsec`), "Portier czyta stąd blokady (decyzje „ban”). Pozostałe wpisy to wewnętrzne odpytywanie przez bouncery i są pomijane.", false},
	{regexp.MustCompile(`(?i)socket-proxy|haproxy`), "Pośrednik HAProxy. Portier czyta stąd, kto i o co pytał.", false},
	{regexp.MustCompile(`(?i)keycloak$|keycloak[^-]*$`), "Keycloak zapisuje nieudane logowania jako ostrzeżenia. Udane domyślnie pomija: włączysz je w Keycloak ustawieniem KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL=info.", false},
	{regexp.MustCompile(`(?i)(?:^|[-_ ])(?:db|database|postgres\w*|mysql|mariadb|redis|valkey|mongo\w*)(?:$|[-_ \d])`), "Baza danych, z której korzysta inna aplikacja. O dostępie ludzi mówią logi tej aplikacji, a nie bazy.", true},
	{regexp.MustCompile(`(?i)nginx-proxy-manager|\bnpm\b`), "To techniczne logi kontenera. Żądania do stron Portier czyta z plików logów Nginx Proxy Manager, widocznych jako osobne źródło „Logi …”.", true},
}

type sourceView struct {
	SourceStat
	State string `json:"state"` // ok | none | dup | partial | silent | skipped
	Why   string `json:"why"`
	Hint  string `json:"hint"`
	Skip  bool   `json:"can_skip"`
	Web   bool   `json:"web"` // włączone czytanie żądań WWW z aplikacji
}

// security: źródła, w których cisza to dobra wiadomość. Nigdy nie radzimy ich pomijać.
func (s *SourceStat) security() bool {
	for _, p := range []string{"Windows: ", "Logowania systemowe", "Syslog z "} {
		if strings.HasPrefix(s.Name, p) {
			return true
		}
	}
	return reCrowdBox.MatchString(s.Name)
}

func (s *SourceStat) view(skipped bool) sourceView {
	v := sourceView{SourceStat: *s}
	for _, h := range sourceHints {
		if h.re.MatchString(strings.TrimPrefix(strings.TrimPrefix(s.Name, "Kontener "), "Logi ")) && strings.HasPrefix(s.Name, "Kontener ") {
			v.Hint, v.Skip = h.text, h.skip
			break
		}
	}
	miss := s.Lines - s.Known
	switch {
	case skipped:
		v.State, v.Why = "skipped", "Pomijane na Twoje życzenie. Agent nie wysyła stąd danych."
	case s.Offer && !s.On:
		v.State, v.Skip = "offer", false
		v.Why = "Nexterm zapisuje, kto i skąd otworzył sesję. Serwery docelowe widzą tylko adres Nexterma, więc bez tego nie wiadomo, kto się łączył."
		v.Hint = "To jego baza, w której są też zapisane hasła do serwerów. Dlatego czytanie włączasz samodzielnie. Agent czyta tylko tabelę audit_logs i niczego nie zapisuje."
	case s.Offer && s.Lines == 0:
		v.State, v.Why = "ok", "Włączone. Pojawi się tu każda nowa sesja, a przy pierwszym czytaniu także ostatnie."
	case s.Lines == 0 && s.Read == 0 && s.Box:
		v.State, v.Why = "silent", "Kontener działa, ale odkąd działa serwer, nic nie zapisał w logu. Nie widać więc, kto się do niego loguje."
	case s.Lines == 0 && s.Read > 0:
		v.State, v.Skip = "noip", false
		v.Why = "Kontener pisze logi, ale żadna linia nie podaje adresu gościa, więc nie wiadomo, kto się łączy. Agent takich linii nie wysyła."
	case s.Lines == 0:
		v.State, v.Why = "silent", "Od uruchomienia serwera nie przyszła stąd żadna linia."
	case s.Events == 0 && s.Dup > 0:
		v.State, v.Hint, v.Skip = "dup", "", false
		v.Why = "To żądania WWW do aplikacji. Zwykle te same widać już w logach proxy, np. Nginx Proxy Manager, więc Portier ich nie liczy, żeby nie pokazywać wszystkiego dwa razy."
	case s.Events == 0 && miss == 0:
		v.State, v.Skip = "ok", false
		v.Why = "Źródło jest rozpoznawane. Były w nim dotąd tylko wpisy techniczne, a nie logowania ani blokady, dlatego nie ma zdarzeń."
	case s.Events == 0:
		v.State, v.Why = "none", "Czytam to źródło, ale żadna linia nie mówi, kto się łączył ani logował. Zdarzenie powstaje, gdy w linii jest adres IP oraz żądanie WWW albo słowa o udanym lub nieudanym logowaniu."
		if v.Hint == "" {
			v.Skip = true
		}
		for _, p := range s.patterns { // nie doradzaj pomijania czegoś, co sami powinniśmy umieć
			if reIPAny.MatchString(p.Text) && reHTTPLine.MatchString(p.Text) {
				v.Why, v.Hint, v.Skip = "Te linie wyglądają na dziennik strony WWW: jest w nich adres i żądanie. Portier nie zna jednak ich układu, więc nie robi z nich zdarzeń.", "Nie pomijaj tego źródła. Zgłoś przykładową linię autorowi, żeby dodał ten układ.", false
				break
			}
		}
	case miss > s.Lines/2:
		v.State, v.Why = "partial", "Część linii to zdarzenia, a reszta nie dotyczy dostępu. To normalne, gdy aplikacja miesza różne wpisy w jednym logu."
	default:
		v.State, v.Why = "ok", "Źródło działa i jest rozpoznawane."
	}
	if s.security() || s.Had {
		v.Skip = false
		if !skipped && s.Events == 0 && s.Dup == 0 && v.State != "noip" && v.State != "offer" {
			v.State, v.Why = "ok", "Działa, na razie nic się nie wydarzyło."
			if s.Had {
				v.Why = "Działa. Od restartu serwera nic się nie wydarzyło, ale starsze zdarzenia z tego źródła są w historii."
			}
		}
	}
	return v
}

var reHTTPLine = regexp.MustCompile(`\b(?:GET|POST|HEAD|PUT|DELETE|PATCH|OPTIONS) /\S* HTTP/`)

const skipKey = "cfg|skip" // „maszyna|źródło”

const webKey = "cfg|web" // „maszyna|źródło”

func (s *Store) marks(key string) map[string]bool {
	m := map[string]bool{}
	_ = json.Unmarshal([]byte(s.getKV(key)), &m)
	return m
}

func (s *Store) mark(key, agent, name string, on bool) (map[string]bool, error) {
	s.skipMu.Lock()
	defer s.skipMu.Unlock()
	m := s.marks(key)
	k := agent + "|" + name
	if on {
		m[k] = true
	} else {
		delete(m, k)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return m, s.setKV(key, string(b))
}

func (s *Store) skipped() map[string]bool { return s.marks(skipKey) }

func (s *Store) setSkipped(agent, name string, on bool) error {
	_, err := s.mark(skipKey, agent, name, on)
	return err
}

// setWeb włącza czytanie żądań WWW z aplikacji, którą otwiera się bez proxy.
func (s *Store) setWeb(agent, name string, on bool) error {
	m, err := s.mark(webKey, agent, name, on)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.parser.web = m
	return nil
}

// skipFor: źródła, których dana maszyna ma nie czytać. Agent dostaje je
// w nagłówku odpowiedzi, starsze wersje po prostu go nie zauważą.
func (s *Store) skipFor(agent string) []string {
	out := []string{}
	for k := range s.skipped() {
		if a, n, ok := strings.Cut(k, "|"); ok && a == agent {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Store) sourceViews() ([]sourceView, []AgentStat) {
	src, agents := s.Sources()
	read := s.marks(readKey)
	skip, web := s.skipped(), s.marks(webKey)
	out := []sourceView{}
	s.mu.Lock()
	for i := range src {
		src[i].On = read[src[i].Agent+"|"+src[i].Name]
		src[i].Had = s.hadEvents[src[i].Agent+"|"+src[i].Name]
	}
	s.mu.Unlock()
	for i := range src {
		k := src[i].Agent + "|" + src[i].Name
		v := src[i].view(skip[k])
		v.Web = web[k]
		out = append(out, v)
		delete(skip, k)
	}
	for k := range skip { // pominięte wcześniej, więc bez statystyk po restarcie
		a, n, _ := strings.Cut(k, "|")
		out = append(out, (&SourceStat{Agent: a, Name: n}).view(true))
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Agent+"|"+out[a].Name < out[b].Agent+"|"+out[b].Name })
	return out, agents
}

func (s *Server) sourceOne(r *http.Request) (any, error) {
	agent, name := r.URL.Query().Get("agent"), r.URL.Query().Get("name")
	l, _ := s.st.sourceViews()
	for _, v := range l {
		if v.Agent != agent || v.Name != name {
			continue
		}
		s.st.mu.Lock()
		pats := []pattern{}
		probes := []probeView{}
		other := 0
		if x := s.st.sources[agent+"|"+name]; x != nil {
			for _, p := range x.patterns {
				pats = append(pats, *p)
			}
			other = x.other
			probes = s.st.probeViews(x)
		}
		s.st.mu.Unlock()
		sort.Slice(pats, func(a, b int) bool { return pats[a].N > pats[b].N })
		ev, err := s.st.Events("agent=? AND source=?", 30, agent, name)
		return map[string]any{"source": v, "patterns": pats, "probes": probes, "other": other, "events": ev, "since": s.st.started.UnixMilli()}, err
	}
	return nil, errors.New("nie ma takiego źródła")
}

// skipHeader zapisuje listę samym ASCII, bo nagłówki HTTP nie przenoszą polskich znaków.
func skipHeader(l []string) string {
	b, _ := json.Marshal(l)
	return strings.Trim(strconv.QuoteToASCII(string(b)), `"`)
}
