package server

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testChannels(t *testing.T) *Channels {
	t.Helper()
	c, err := NewChannels(testStore(t))
	if err != nil {
		t.Fatal(err)
	}
	c.wait, c.group = time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { c.apply(nil) })
	return c
}

func TestChannelFormats(t *testing.T) {
	c := testChannels(t)
	var got map[string]any
	var head http.Header
	var path string
	code := 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, head, path = nil, r.Header, r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(code)
	}))
	defer srv.Close()
	c.http.Transport = srv.Client().Transport
	m := message{Title: "Tytuł <b>", Text: "Treść & @everyone", Todo: "Zrób to", Urg: urgNow}
	send := func(x channel) string {
		t.Helper()
		if x.URL == "" {
			x.URL = srv.URL + "/tajne"
		}
		if err := x.clean(); err != nil {
			t.Fatal(err)
		}
		if err := c.deliver(x, m); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(got)
		return string(b)
	}
	if s := send(channel{Kind: "slack"}); !strings.Contains(got["text"].(string), "&lt;b&gt;") || !strings.Contains(s, "Zrób to") {
		t.Fatal(s)
	}
	if send(channel{Kind: "discord"}); len(got["allowed_mentions"].(map[string]any)["parse"].([]any)) != 0 {
		t.Fatal("treść z logu nie może nikogo wywoływać")
	}
	if send(channel{Kind: "gotify", Secret: "klucz"}); head.Get("X-Gotify-Key") != "klucz" || got["priority"] != 8.0 || !strings.HasSuffix(path, "/message") {
		t.Fatal(head, got, path)
	}
	if s := send(channel{Kind: "teams"}); !strings.Contains(s, `"AdaptiveCard"`) || !strings.Contains(s, "application/vnd.microsoft.card.adaptive") {
		t.Fatal(s)
	}
	if send(channel{Kind: "webhook", Secret: "x"}); got["urgency"] != "urgent" || head.Get("Authorization") != "Bearer x" {
		t.Fatal(got, head)
	}
	for _, code = range []int{302, 400, 401, 404, 429, 500} {
		if err := c.deliver(channel{Kind: "slack", URL: srv.URL + "/tajne"}, m); err == nil || strings.Contains(err.Error(), "tajne") {
			t.Fatal(code, err)
		}
	}
	srv.Close()
	if err := c.deliver(channel{Kind: "slack", URL: srv.URL + "/tajne"}, m); err == nil || strings.Contains(err.Error(), "tajne") {
		t.Fatal(err)
	}
}

func TestChannelsQueue(t *testing.T) {
	c := testChannels(t)
	in := make(chan map[string]any, 50)
	fail := 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail > 0 { // dwie nieudane próby, trzecia przechodzi
			fail--
			w.WriteHeader(500)
			return
		}
		var v map[string]any
		_ = json.NewDecoder(r.Body).Decode(&v)
		in <- v
	}))
	defer srv.Close()
	next := func() map[string]any {
		t.Helper()
		select {
		case v := <-in:
			return v
		case <-time.After(5 * time.Second):
			t.Fatal("nic nie przyszło")
		}
		return nil
	}
	fail = 0
	if err := c.Save(channel{Kind: "webhook", URL: srv.URL + "/tajne", Secret: "haslo", Urgent: true, Report: "off"}); err != nil {
		t.Fatal(err)
	}
	next() // próbna
	v, _ := json.Marshal(c.view())
	if strings.Contains(string(v), "tajne") || strings.Contains(string(v), "haslo") {
		t.Fatal("panel nie może poznać tajnych pól", string(v))
	}
	now := time.Now().UnixMilli()
	fail = 2
	c.Send([]*Alert{{Ts: now, Sev: 2, Urg: urgSoon, Title: "zwykły"}, {Ts: now, Sev: 2, Urg: urgNow, Title: "pilny"}, {Ts: now - 2*3600000, Sev: 3, Urg: urgNow, Title: "dawny"}})
	if m := next(); m["title"] != "Portier: pilny" {
		t.Fatal(m)
	}
	var many []*Alert
	for i := range 9 {
		many = append(many, &Alert{Ts: now, Sev: 3, Urg: urgNow, Title: fmt.Sprint("nr ", i)})
	}
	c.Send(many)
	if m := next(); !strings.Contains(m["title"].(string), "(9)") || !strings.Contains(m["text"].(string), "nr 8") {
		t.Fatal(m)
	}
	id := c.list()[0].ID
	if err := c.Save(channel{ID: id, Kind: "webhook", URL: srv.URL + "/inny", Report: "off"}); err == nil {
		t.Fatal("zapisanego tokenu nie wysyłamy pod nowy adres")
	}
	if err := c.Save(channel{ID: id, Kind: "webhook", Name: "nowa nazwa", Report: "08:00"}); err != nil || c.list()[0].Secret != "haslo" || !strings.HasSuffix(c.list()[0].URL, "/tajne") {
		t.Fatal(err, c.list())
	}
	again, err := NewChannels(c.st)
	if err != nil || len(again.list()) != 1 { // po restarcie
		t.Fatal(err)
	}
	again.apply(nil)
	if err := c.Delete(id); err != nil || len(c.list()) != 0 {
		t.Fatal(err)
	}
}

// fakeSMTP przyjmuje jedną wiadomość i oddaje całą rozmowę.
func fakeSMTP(t *testing.T, mode string, cert tls.Certificate) (port int, talk chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	talk = make(chan string, 5)
	conf := &tls.Config{Certificates: []tls.Certificate{cert}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if mode == "tls" {
				c = tls.Server(c, conf)
			}
			var all strings.Builder
			r := bufio.NewReader(c)
			fmt.Fprint(c, "220 poczta\r\n")
			data := false
			for {
				s, err := r.ReadString('\n')
				if err != nil {
					break
				}
				all.WriteString(s)
				u := strings.ToUpper(strings.TrimSpace(s))
				switch {
				case data:
					if u == "." {
						data = false
						fmt.Fprint(c, "250 ok\r\n")
					}
				case strings.HasPrefix(u, "EHLO"):
					if _, enc := c.(*tls.Conn); mode == "starttls" && !enc {
						fmt.Fprint(c, "250-poczta\r\n250 STARTTLS\r\n")
					} else {
						fmt.Fprint(c, "250-poczta\r\n250 AUTH PLAIN LOGIN\r\n")
					}
				case u == "STARTTLS":
					fmt.Fprint(c, "220 dalej\r\n")
					c = tls.Server(c, conf)
					r = bufio.NewReader(c)
				case strings.HasPrefix(u, "AUTH"):
					fmt.Fprint(c, "235 ok\r\n")
				case u == "DATA":
					data = true
					fmt.Fprint(c, "354 pisz\r\n")
				case u == "QUIT":
					fmt.Fprint(c, "221 pa\r\n")
				default:
					fmt.Fprint(c, "250 ok\r\n")
				}
			}
			talk <- all.String()
			c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, talk
}

func TestChannelMail(t *testing.T) {
	c := testChannels(t)
	web := httptest.NewTLSServer(nil)
	defer web.Close()
	c.tls = web.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	c.tls.ServerName = "example.com"
	for _, mode := range []string{"tls", "starttls"} {
		port, talk := fakeSMTP(t, mode, web.TLS.Certificates[0])
		x := channel{Kind: "email", Host: "127.0.0.1", Port: port, Mode: mode, User: "u", Secret: "p", From: "Portier <portier@example.com>", To: "a@example.com, b@example.com"}
		if err := x.clean(); err != nil {
			t.Fatal(err)
		}
		if err := c.deliver(x, message{Title: "Zażółć\r\nBcc: zly@example.com", Text: "gęślą", Urg: urgNow, file: "r.pdf", data: []byte("%PDF")}); err != nil {
			t.Fatal(mode, err)
		}
		s := <-talk
		if strings.Contains(s, "\nBcc:") || !strings.Contains(s, "RCPT TO:<b@example.com>") || !strings.Contains(s, `filename="r.pdf"`) || !strings.Contains(s, base64.StdEncoding.EncodeToString([]byte("gęślą"))) {
			t.Fatal(mode, s)
		}
		if i, j := strings.Index(s, "AUTH"), strings.Index(s, "STARTTLS"); mode == "starttls" && (j < 0 || i < j) {
			t.Fatal("hasło ma iść dopiero po zaszyfrowaniu")
		}
	}
	// serwer bez STARTTLS: hasła nie wysyłamy wcale
	port, talk := fakeSMTP(t, "none", web.TLS.Certificates[0])
	if err := c.deliver(channel{Kind: "email", Host: "127.0.0.1", Port: port, Mode: "starttls", User: "u", Secret: "p", From: "a@example.com", To: "b@example.com"}, message{Title: "t"}); err == nil {
		t.Fatal("ma odmówić")
	}
	if s := <-talk; strings.Contains(s, "AUTH") {
		t.Fatal(s)
	}
	for _, bad := range []channel{{Kind: "email", Host: "h", Port: 25, Mode: "none", Secret: "p", From: "a@b.pl", To: "a@b.pl"}, {Kind: "email", Host: "h", Port: 25, Mode: "tls", From: "a@b.pl\r\nX: y", To: "a@b.pl"}, {Kind: "slack", URL: "http://x.example.com/a"}, {Kind: "telegram", Secret: "a/b", Chat: "1"}, {Kind: "gotify", URL: "https://x.example.com"}, {Kind: "inny"}} {
		if bad.clean() == nil {
			t.Fatalf("%+v", bad)
		}
	}
}
