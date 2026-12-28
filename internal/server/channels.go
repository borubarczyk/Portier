package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kanały powiadomień poza ntfy: e-mail, Gotify, Teams, Slack, Discord,
// Telegram i zwykły webhook. Każdy działa niezależnie od pozostałych.

type channel struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	URL    string `json:"url"`    // webhook albo adres serwera; sam bywa tajny
	Secret string `json:"secret"` // token albo hasło
	Chat   string `json:"chat"`   // Telegram: numer rozmowy
	Host   string `json:"host"`   // SMTP
	Port   int    `json:"port"`
	Mode   string `json:"mode"` // tls | starttls | none
	User   string `json:"user"`
	From   string `json:"from"`
	To     string `json:"to"`
	Urgent bool   `json:"urgent"` // tylko pilne
	Report string `json:"report"` // GG:MM albo off
	Attach bool   `json:"attach"` // e-mail: dołącz PDF
}

var channelNames = map[string]string{"email": "E-mail", "gotify": "Gotify", "teams": "Microsoft Teams", "slack": "Slack", "discord": "Discord", "telegram": "Telegram", "webhook": "Webhook"}

type message struct {
	Title, Text, Todo, Link string
	Urg                     int
	file                    string // nazwa i treść załącznika
	data                    []byte
}

type channelState struct {
	OK  int64  `json:"ok"`
	Err string `json:"err"`
	At  int64  `json:"at"`
}

type channelRun struct {
	cfg   channel
	queue chan message
	stop  chan struct{}
}

type Channels struct {
	mu    sync.Mutex
	st    *Store
	run   map[string]*channelRun
	order []string
	state map[string]channelState
	http  *http.Client
	wait  time.Duration // przerwa przed ponowną próbą
	group time.Duration // tyle czekamy, żeby połączyć serię alarmów
	tls   *tls.Config   // tylko testy
}

const (
	channelsKey = "cfg|channels"
	channelMost = 20
)

func NewChannels(st *Store) (*Channels, error) {
	c := &Channels{st: st, run: map[string]*channelRun{}, state: map[string]channelState{}, wait: 20 * time.Second, group: 3 * time.Second,
		http: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	l, err := c.stored()
	if err != nil {
		return nil, err
	}
	c.apply(l)
	return c, nil
}

func (c *Channels) stored() (l []channel, err error) {
	if v := c.st.getKV(channelsKey); v != "" {
		err = json.Unmarshal([]byte(v), &l)
	}
	return
}

func (c *Channels) apply(l []channel) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.run
	c.run, c.order = map[string]*channelRun{}, nil
	for _, x := range l {
		c.order = append(c.order, x.ID)
		if r := old[x.ID]; r != nil && r.cfg == x {
			c.run[x.ID] = r
			delete(old, x.ID)
			continue
		}
		r := &channelRun{x, make(chan message, 100), make(chan struct{})}
		c.run[x.ID] = r
		go c.work(r)
	}
	for _, r := range old {
		close(r.stop)
	}
}

func (c *Channels) list() (out []channel) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range c.order {
		out = append(out, c.run[id].cfg)
	}
	return
}

// work wysyła po kolei. Serię alarmów łączy w jedną wiadomość, a po błędzie próbuje jeszcze dwa razy.
func (c *Channels) work(r *channelRun) {
	for {
		var m message
		select {
		case <-r.stop:
			return
		case m = <-r.queue:
		}
		batch := []message{m}
		if m.data == nil && m.Urg > 0 {
			end := time.After(c.group)
		more:
			for len(batch) < 100 {
				select {
				case x := <-r.queue:
					batch = append(batch, x)
				case <-end:
					break more
				}
			}
		}
		if len(batch) > 3 {
			batch = []message{joined(batch)}
		}
		for _, m := range batch {
			var err error
			for try := range 3 {
				if err = c.deliver(r.cfg, m); err == nil {
					break
				}
				if try < 2 {
					select {
					case <-r.stop:
						return
					case <-time.After(c.wait * time.Duration(1+try*2)):
					}
				}
			}
			c.note(r.cfg.ID, err)
			if err != nil {
				log.Printf("powiadomienie (%s): %v", channelNames[r.cfg.Kind], err)
			}
		}
	}
}

func joined(l []message) message {
	out := message{Title: fmt.Sprintf("Portier: nowe alarmy (%d)", len(l)), Link: l[0].Link}
	var s []string
	for i, m := range l {
		out.Urg = max(out.Urg, m.Urg)
		if i < 15 {
			s = append(s, "• "+tr(strings.TrimPrefix(m.Title, "Portier: ")))
		}
	}
	if len(l) > 15 {
		s = append(s, "…")
	}
	out.Text = strings.Join(s, "\n")
	return out
}

func (c *Channels) note(id string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.state[id]
	s.At, s.Err = time.Now().UnixMilli(), ""
	if err != nil {
		s.Err = err.Error()
	} else {
		s.OK = s.At
	}
	c.state[id] = s
}

func (c *Channels) put(want func(channel) bool, m func(channel) message) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.run {
		if want(r.cfg) {
			select {
			case r.queue <- m(r.cfg):
			default:
			}
		}
	}
}

func panelLink(view string) string {
	if u := strings.TrimRight(env("PORTIER_PUBLIC_URL", ""), "/"); u != "" {
		return u + "/#" + view
	}
	return ""
}

func (c *Channels) Send(al []*Alert) {
	for _, a := range al {
		if a.Sev < 2 || time.Now().UnixMilli()-a.Ts > 3600000 {
			continue
		}
		m := message{Title: "Portier: " + a.Title, Text: a.Text, Todo: a.Todo, Link: panelLink("alarmy"), Urg: max(a.Urg, 1)}
		c.put(func(x channel) bool { return !x.Urgent || a.Urg == urgNow }, func(channel) message { return m })
	}
}

/* ---------- Wysyłka ---------- */

func (m message) body() string {
	s := []string{tr(m.Text)}
	if m.Todo != "" {
		s = append(s, tr("Co zrobić")+": "+tr(m.Todo))
	}
	if m.Link != "" {
		s = append(s, m.Link)
	}
	return strings.Join(s, "\n\n")
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func (c *Channels) deliver(x channel, m message) error {
	title, body := tr(m.Title), m.body()
	switch x.Kind {
	case "email":
		return c.mail(x, title, body, m)
	case "gotify":
		return c.post(x, strings.TrimRight(x.URL, "/")+"/message", map[string]string{"X-Gotify-Key": x.Secret}, map[string]any{"title": title, "message": body, "priority": map[int]int{urgNow: 8, urgSoon: 5}[m.Urg]})
	case "slack":
		esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
		return c.post(x, x.URL, nil, map[string]any{"text": cut("*"+esc.Replace(title)+"*\n"+esc.Replace(body), 3500)})
	case "discord":
		return c.post(x, x.URL, nil, map[string]any{"content": cut("**"+title+"**\n"+body, 1900), "allowed_mentions": map[string]any{"parse": []string{}}})
	case "telegram":
		return c.post(x, "https://api.telegram.org/bot"+x.Secret+"/sendMessage", nil, map[string]any{"chat_id": x.Chat, "text": cut(title+"\n\n"+body, 4000), "disable_web_page_preview": true})
	case "teams":
		block := func(t string, add map[string]any) map[string]any {
			b := map[string]any{"type": "TextBlock", "text": cut(t, 5000), "wrap": true}
			for k, v := range add {
				b[k] = v
			}
			return b
		}
		text := tr(m.Text)
		blocks := []any{block(title, map[string]any{"weight": "Bolder", "size": "Medium"}), block(strings.ReplaceAll(text, "\n", "\n\n"), nil)}
		if m.Todo != "" {
			blocks = append(blocks, block(tr("Co zrobić")+": "+tr(m.Todo), nil))
		}
		card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": blocks}
		if m.Link != "" {
			card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": tr("Otwórz panel"), "url": m.Link}}
		}
		return c.post(x, x.URL, nil, map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil, "content": card}}})
	}
	h := map[string]string{}
	if x.Secret != "" {
		h["Authorization"] = "Bearer " + x.Secret
	}
	return c.post(x, x.URL, h, map[string]any{"title": title, "text": tr(m.Text), "todo": tr(m.Todo), "urgency": map[int]string{urgNow: "urgent", urgSoon: "important", urgLater: "later"}[m.Urg], "link": m.Link, "time": time.Now().Format(time.RFC3339)})
}

func (c *Channels) post(x channel, to string, head map[string]string, v any) error {
	name := channelNames[x.Kind]
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	rq, err := http.NewRequest("POST", to, bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("niepoprawny adres (%s)", name)
	}
	rq.Header.Set("Content-Type", "application/json")
	for k, v := range head {
		rq.Header.Set(k, v)
	}
	rs, err := c.http.Do(rq)
	if err != nil {
		return netReason(name, err) // treść błędu zawierałaby tajny adres
	}
	defer rs.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(rs.Body, 1<<20))
	switch k := rs.StatusCode; {
	case k >= 200 && k < 300:
		return nil
	case k >= 300 && k < 400:
		return errors.New("ten adres przekierowuje gdzie indziej, spróbuj z https://")
	case k == 401 || k == 403:
		return fmt.Errorf("%s nie przyjmuje tego klucza.\nSprawdź, czy jest cały i czy nie został cofnięty", name)
	case k == 404 || k == 410:
		return fmt.Errorf("%s nie zna tego adresu.\nSkopiuj go jeszcze raz, mógł też zostać usunięty", name)
	case k == 400:
		return fmt.Errorf("%s odrzucił wiadomość.\nSprawdź adres i pozostałe pola", name)
	case k == 429:
		return fmt.Errorf("%s ogranicza liczbę wiadomości, spróbuj za chwilę", name)
	default:
		return fmt.Errorf("%s odpowiedział kodem %d", name, k)
	}
}

func (c *Channels) mail(x channel, title, body string, m message) error {
	from, to, err := mailAddrs(x)
	if err != nil {
		return err
	}
	conf := &tls.Config{ServerName: x.Host, MinVersion: tls.VersionTLS12}
	if c.tls != nil {
		conf = c.tls
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	addr := net.JoinHostPort(x.Host, strconv.Itoa(x.Port))
	dial := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	if x.Mode == "tls" {
		conn, err = (&tls.Dialer{NetDialer: dial, Config: conf}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dial.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return netReason("Serwer poczty", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	cl, err := smtp.NewClient(conn, x.Host)
	if err != nil {
		return errors.New("serwer poczty nie odpowiada jak SMTP.\nSprawdź port i rodzaj szyfrowania: 465 to zwykle TLS, a 587 STARTTLS")
	}
	defer cl.Close()
	if x.Mode == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("serwer poczty nie oferuje STARTTLS, więc hasło poszłoby otwartym tekstem.\nSpróbuj TLS na porcie 465")
		}
		if err := cl.StartTLS(conf); err != nil {
			return netReason("Serwer poczty", err)
		}
	}
	if x.User != "" {
		if err := cl.Auth(mailAuth(cl, x)); err != nil {
			return errors.New("serwer poczty odrzucił login lub hasło.\nGmail i wielu innych wymaga osobnego hasła do aplikacji")
		}
	}
	if err := cl.Mail(from.Address); err != nil {
		return errors.New("serwer poczty nie pozwala wysyłać z tego adresu nadawcy")
	}
	var list []string
	for _, a := range to {
		if err := cl.Rcpt(a.Address); err != nil {
			return fmt.Errorf("serwer poczty odrzucił odbiorcę %s", a.Address)
		}
		list = append(list, a.String())
	}
	w, err := cl.Data()
	if err != nil {
		return errors.New("serwer poczty nie przyjął wiadomości")
	}
	if _, err := w.Write(mailText(from.String(), strings.Join(list, ", "), title, body, m)); err != nil {
		return errors.New("połączenie z serwerem poczty zostało przerwane")
	}
	if err := w.Close(); err != nil {
		return errors.New("serwer poczty nie przyjął wiadomości")
	}
	_ = cl.Quit()
	return nil
}

type loginAuth struct{ user, pass string }

func (a loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("brak szyfrowania")
	}
	return "LOGIN", nil, nil
}

func (a loginAuth) Next(ask []byte, more bool) ([]byte, error) {
	switch {
	case !more:
		return nil, nil
	case strings.HasPrefix(strings.ToLower(string(ask)), "user"):
		return []byte(a.user), nil
	}
	return []byte(a.pass), nil
}

// część serwerów, np. Microsoft, zna tylko LOGIN
func mailAuth(cl *smtp.Client, x channel) smtp.Auth {
	if _, l := cl.Extension("AUTH"); strings.Contains(l, "LOGIN") && !strings.Contains(l, "PLAIN") {
		return loginAuth{x.User, x.Secret}
	}
	return smtp.PlainAuth("", x.User, x.Secret, x.Host)
}

func mailAddrs(x channel) (from *mail.Address, to []*mail.Address, err error) {
	if from, err = mail.ParseAddress(x.From); err != nil {
		return nil, nil, errors.New("niepoprawny adres nadawcy")
	}
	if to, err = mail.ParseAddressList(x.To); err != nil || len(to) > 20 {
		return nil, nil, errors.New("niepoprawna lista odbiorców, rozdziel adresy przecinkami, najwyżej 20")
	}
	return from, to, nil
}

func b64Lines(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var o strings.Builder
	for len(s) > 76 {
		o.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	return o.String() + s + "\r\n"
}

func mailText(from, to, title, body string, m message) []byte {
	title = strings.Join(strings.Fields(title), " ") // tytuł bywa z logów, nowa linia dodałaby nagłówek
	var o strings.Builder
	head := func(k, v string) { o.WriteString(k + ": " + v + "\r\n") }
	head("From", from)
	head("To", to)
	head("Subject", mime.BEncoding.Encode("utf-8", title))
	head("Date", time.Now().Format(time.RFC1123Z))
	head("Message-ID", "<"+randHex(16)+"@portier>")
	head("Auto-Submitted", "auto-generated")
	head("MIME-Version", "1.0")
	if m.Urg == urgNow {
		head("X-Priority", "1")
	}
	text := "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64Lines([]byte(body))
	if m.data == nil {
		o.WriteString(text)
		return []byte(o.String())
	}
	edge := "portier" + randHex(12)
	head("Content-Type", `multipart/mixed; boundary="`+edge+`"`)
	o.WriteString("\r\n--" + edge + "\r\n" + text + "--" + edge + "\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"" + m.file + "\"\r\n\r\n" + b64Lines(m.data) + "--" + edge + "--\r\n")
	return []byte(o.String())
}

/* ---------- Ustawienia ---------- */

func (x *channel) clean() error {
	if channelNames[x.Kind] == "" {
		return errors.New("nieznany rodzaj powiadomień")
	}
	for _, p := range []*string{&x.Name, &x.URL, &x.Secret, &x.Chat, &x.Host, &x.User, &x.From, &x.To} {
		if *p = strings.TrimSpace(*p); len(*p) > 2000 || strings.ContainsAny(*p, "\r\n") {
			return errors.New("jedno z pól jest za długie albo ma w środku nową linię")
		}
	}
	x.Name = clip(x.Name, 60)
	var err error
	if x.Report, err = cleanReport(orHost(x.Report, "off")); err != nil {
		return err
	}
	switch x.Kind {
	case "email":
		if x.Host == "" || strings.ContainsAny(x.Host, "/: ") || x.Port < 1 || x.Port > 65535 {
			return errors.New("podaj serwer SMTP, np. smtp.example.com, i port")
		}
		if x.Mode != "tls" && x.Mode != "starttls" && x.Mode != "none" {
			return errors.New("wybierz rodzaj szyfrowania")
		}
		if x.Mode == "none" && (x.User != "" || x.Secret != "") {
			return errors.New("bez szyfrowania hasło poszłoby otwartym tekstem. Wybierz TLS albo STARTTLS")
		}
		_, _, err = mailAddrs(*x)
		return err
	case "telegram":
		if x.Secret == "" || strings.ContainsAny(x.Secret, "/?# ") || x.Chat == "" {
			return errors.New("podaj token bota i numer rozmowy")
		}
		return nil
	}
	u, err := url.Parse(x.URL)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("podaj pełny adres, zaczynający się od https://")
	}
	if u.Scheme != "https" && (x.Kind == "slack" || x.Kind == "teams" || x.Kind == "discord") {
		return errors.New("ten adres musi zaczynać się od https://")
	}
	if x.Kind == "gotify" && x.Secret == "" {
		return errors.New("podaj token aplikacji z Gotify")
	}
	return nil
}

// target: dokąd idzie, bez tajnych części.
func (x *channel) target() string {
	switch x.Kind {
	case "email":
		return x.To
	case "telegram":
		return x.Chat
	}
	return hostOf(x.URL)
}

// view nie zwraca haseł ani adresów webhooków, bo znający je może pisać na kanał.
func (c *Channels) view() []map[string]any {
	out := []map[string]any{}
	for _, x := range c.list() {
		c.mu.Lock()
		s := c.state[x.ID]
		c.mu.Unlock()
		v := map[string]any{"id": x.ID, "kind": x.Kind, "kind_name": channelNames[x.Kind], "name": x.Name, "target": x.target(), "urgent": x.Urgent, "report": x.Report, "attach": x.Attach, "state": s,
			"host": x.Host, "port": x.Port, "mode": x.Mode, "user": x.User, "from": x.From, "to": x.To, "chat": x.Chat}
		if x.Kind == "gotify" {
			v["url"] = x.URL
		}
		out = append(out, v)
	}
	return out
}

func (c *Channels) store(l []channel) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if err := c.st.setKV(channelsKey, string(b)); err != nil {
		return err
	}
	c.apply(l)
	return nil
}

// Save wysyła próbną wiadomość i zapisuje tylko, gdy została przyjęta.
func (c *Channels) Save(x channel) error {
	l := c.list()
	at := -1
	for i, o := range l {
		if o.ID == x.ID && x.ID != "" {
			at = i
			if x.Kind != o.Kind {
				return errors.New("rodzaju nie da się zmienić, dodaj nowy kanał")
			}
			if x.URL == "" {
				x.URL = o.URL
			}
			if x.Secret == "" && o.Secret != "" {
				if x.URL != o.URL || x.Host != o.Host || x.Port != o.Port || x.User != o.User { // zapisanego hasła nie wysyłamy gdzie indziej
					return errors.New("adres lub login się zmienił, wpisz hasło albo token jeszcze raz")
				}
				x.Secret = o.Secret
			}
		}
	}
	if at < 0 && len(l) >= channelMost {
		return errors.New("najwyżej 20 kanałów")
	}
	if err := x.clean(); err != nil {
		return err
	}
	if err := c.deliver(x, message{Title: "Portier podłączony", Text: "Tu będą przychodzić alarmy.", Link: panelLink("alarmy"), Urg: urgLater}); err != nil {
		return err
	}
	if at < 0 {
		x.ID = randHex(6)
		l = append(l, x)
	} else {
		l[at] = x
	}
	if err := c.store(l); err != nil {
		return err
	}
	c.note(x.ID, nil)
	return nil
}

func (c *Channels) Test(id string) error {
	for _, x := range c.list() {
		if x.ID == id {
			err := c.deliver(x, message{Title: "Portier: wiadomość próbna", Text: "Jeśli to widzisz, powiadomienia działają.", Link: panelLink("alarmy"), Urg: urgLater})
			c.note(id, err)
			return err
		}
	}
	return errors.New("nie ma takiego kanału")
}

func (c *Channels) Delete(id string) error {
	var l []channel
	for _, x := range c.list() {
		if x.ID != id {
			l = append(l, x)
		}
	}
	return c.store(l)
}

/* ---------- Raporty ---------- */

func (s *Server) channelReports(now time.Time) {
	for _, x := range s.chans.list() {
		at, err := time.Parse("15:04", x.Report)
		key := "report|" + x.ID
		if err != nil || !dueReport(now, at.Hour(), at.Minute(), s.st.getKV(key)) {
			continue
		}
		r, err := s.report(now)
		if err == nil {
			err = s.st.setKV(key, now.Format("2006-01-02"))
		}
		if err != nil {
			log.Println("raport dzienny:", err)
			continue
		}
		s.chans.put(func(y channel) bool { return y.ID == x.ID }, func(channel) message {
			return message{Title: r.Title, Text: r.text(), Link: panelLink("przeglad")}
		})
	}
}

// channelWeekly zawiadamia o gotowym raporcie PDF te kanały, które dostają raporty.
func (s *Server) channelWeekly(name, text string) {
	s.chans.put(func(x channel) bool { return x.Report != "off" || x.Attach }, func(x channel) message {
		m := message{Title: "Portier: raport tygodniowy", Text: text + " Pobierzesz go w panelu: Ustawienia, Raporty.", Link: panelLink("ustawienia/raporty")}
		if x.Kind == "email" && x.Attach {
			if b, err := os.ReadFile(filepath.Join(s.weeklyDir(), name)); err == nil {
				m.file, m.data, m.Text = name, b, text
			}
		}
		return m
	})
}

func (s *Server) channelRoutes(admin func(string, func(*http.Request, *Session) (any, error)), noDemo error) {
	admin("GET /api/channels", func(*http.Request, *Session) (any, error) { return s.chans.view(), nil })
	admin("PUT /api/channels", func(r *http.Request, _ *Session) (any, error) {
		var x channel
		if err := decode(r, &x); err != nil {
			return nil, err
		}
		if s.demo {
			return nil, noDemo
		}
		return "ok", s.chans.Save(x)
	})
	admin("POST /api/channels", func(r *http.Request, _ *Session) (any, error) {
		return "ok", s.chans.Test(r.URL.Query().Get("id"))
	})
	admin("DELETE /api/channels", func(r *http.Request, _ *Session) (any, error) {
		return "ok", s.chans.Delete(r.URL.Query().Get("id"))
	})
}
