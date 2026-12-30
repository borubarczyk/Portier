package proto

// Line to surowa linia logu. T (ms) jest ustawione, gdy źródło zna dokładny czas.
type Line struct {
	T int64  `json:"t,omitempty"`
	S string `json:"s"`
}

// Batch to porcja linii z jednego źródła na jednej maszynie.
type Batch struct {
	Source string `json:"source"` // file | auth | container | winevent | syslog | unifi
	Name   string `json:"name"`   // nazwa pokazywana w panelu, np. "Kontener keycloak"
	Image  string `json:"image,omitempty"`
	Lines  []Line `json:"lines"`
}

// Quiet: ile linii źródła agent pominął, bo nie było w nich adresu IP.
type Quiet struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

type Conn struct {
	Dir       string `json:"dir"` // in | out
	Proc      string `json:"proc"`
	Container string `json:"container,omitempty"`
	IP        string `json:"ip"`
	Port      int    `json:"port"` // port usługi (lokalny dla in, zdalny dla out)
	Open      int    `json:"open"`
}

// Listen to port, na którym program tej maszyny czeka na połączenia.
type Listen struct {
	Proto     string   `json:"proto"` // tcp | udp
	Port      int      `json:"port"`  // port na maszynie, także dla kontenera
	Addrs     []string `json:"addrs"`
	Proc      string   `json:"proc,omitempty"`
	Container string   `json:"container,omitempty"`
	Inner     int      `json:"inner,omitempty"` // port w kontenerze, gdy Docker go wystawia
}

// Sock to gniazdo UDP programu. System nie mówi, z kim rozmawia, ale zna jego port.
type Sock struct {
	Port      int    `json:"port"`
	Proc      string `json:"proc,omitempty"`
	Container string `json:"container,omitempty"`
}

// Payload wysyła agent do serwera.
type Payload struct {
	Agent      string            `json:"agent"`
	OS         string            `json:"os"`
	TZ         int               `json:"tz"` // przesunięcie strefy w sekundach
	IPs        []string          `json:"ips,omitempty"`
	Batches    []Batch           `json:"batches,omitempty"`
	Conns      []Conn            `json:"conns,omitempty"`
	HasConn    bool              `json:"has_conn,omitempty"`
	Net        *NetSample        `json:"net,omitempty"`
	Neigh      []Neigh           `json:"neigh,omitempty"`
	Version    string            `json:"version,omitempty"`
	Update     string            `json:"update,omitempty"`      // kto aktualizuje agenta: self | image | off
	UpdateFor  string            `json:"update_for,omitempty"`  // której wersji dotyczy uwaga
	UpdateNote string            `json:"update_note,omitempty"` // dlaczego się nie udało
	UpdateBack bool              `json:"update_back,omitempty"` // nowa wersja nie działała i wróciła poprzednia
	Ports      []Listen          `json:"ports,omitempty"`
	HasPorts   bool              `json:"has_ports,omitempty"`
	Offers     []string          `json:"offers,omitempty"` // źródła, które czekają na zgodę
	Boxes      map[string]string `json:"boxes,omitempty"`  // adres w sieci Dockera → kontener
	Quiet      []Quiet           `json:"quiet,omitempty"`
	Socks      []Sock            `json:"socks,omitempty"`
	Paths      map[string]string `json:"paths,omitempty"` // program albo „kontener|program” → plik na dysku
	PortsErr   string            `json:"ports_err,omitempty"`
	Shared     bool              `json:"-"` // przysłane ze wspólnym tokenem
	Plain      bool              `json:"-"` // przysłane przez sieć bez szyfrowania
}

// Event to jedno rozpoznane zdarzenie dostępu.
type Event struct {
	Via     string `json:"-"`              // dokąd proxy przekazało żądanie
	Held    bool   `json:"-"`              // adres należy do proxy, prawdziwego jeszcze szukamy
	Self    bool   `json:"self,omitempty"` // zwykły ruch do panelu Portiera
	ID      int64  `json:"id"`
	Ts      int64  `json:"ts"`
	Agent   string `json:"agent"`
	Source  string `json:"source"`
	Kind    string `json:"kind"`    // web | login | logout | sudo | conn | net
	Service string `json:"service"` // ssh, rdp, immich, unifi…
	IP      string `json:"ip"`
	User    string `json:"user"`
	Outcome string `json:"outcome"` // ok | fail | ""
	Target  string `json:"target"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Status  int    `json:"status"`
	UA      string `json:"ua"`
	Text    string `json:"text"` // opis po ludzku
	Tag     string `json:"tag"`
	Sev     int    `json:"sev"` // 0 zwykłe, 1 warte uwagi, 2 ostrzeżenie, 3 krytyczne
	Raw     string `json:"raw"`

	Name    string `json:"name,omitempty"`    // uzupełniane przy odczycie
	Verdict string `json:"verdict,omitempty"` // uzupełniane przy odczycie
	CC      string `json:"cc,omitempty"`
	Code    string `json:"code,omitempty"` // opis kodu HTTP, uzupełniany przy odczycie
}

// NetFlow to ruch jednej pary adresów od poprzedniego pomiaru.
// Down i Up liczymy z punktu widzenia strony In (Twojej).
type NetFlow struct {
	In     string `json:"in"`
	Out    string `json:"out"`
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Served bool   `json:"served"` // to In jest serwerem, a Out się do niego łączy
	Down   int64  `json:"down"`
	Up     int64  `json:"up"`
	Local  int    `json:"lport,omitempty"` // port po stronie In: po nim poznajemy program
	Proc   string `json:"proc,omitempty"`  // program po stronie In, gdy system podaje go wprost (Windows)
	Sure   bool   `json:"sure,omitempty"`  // wiadomo, kto zaczął; inaczej to domysł z numerów portów
}

type NetSample struct {
	Iface string            `json:"iface"`
	Secs  float64           `json:"secs"`
	Down  int64             `json:"down"`
	Up    int64             `json:"up"`
	Flows []NetFlow         `json:"flows,omitempty"`
	Names map[string]string `json:"names,omitempty"` // adres → nazwa z DNS lub TLS
	Error string            `json:"error,omitempty"`
}

type Neigh struct {
	MAC   string `json:"mac"`
	IP    string `json:"ip"`
	Name  string `json:"name,omitempty"`
	How   string `json:"how,omitempty"` // Wi-Fi, kabel
	Guest bool   `json:"guest,omitempty"`
}

// Who to kontener albo program, który trzyma połączenie.
func (c *Conn) Who() string { return OrHost(c.Container, c.Proc) }
