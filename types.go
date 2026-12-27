package main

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

type Conn struct {
	Dir       string `json:"dir"` // in | out
	Proc      string `json:"proc"`
	Container string `json:"container,omitempty"`
	IP        string `json:"ip"`
	Port      int    `json:"port"` // port usługi (lokalny dla in, zdalny dla out)
	Open      int    `json:"open"`
}

// Payload wysyła agent do serwera.
type Payload struct {
	Agent   string     `json:"agent"`
	OS      string     `json:"os"`
	TZ      int        `json:"tz"` // przesunięcie strefy w sekundach
	IPs     []string   `json:"ips,omitempty"`
	Batches []Batch    `json:"batches,omitempty"`
	Conns   []Conn     `json:"conns,omitempty"`
	HasConn bool       `json:"has_conn,omitempty"`
	Net     *NetSample `json:"net,omitempty"`
	Neigh   []Neigh    `json:"neigh,omitempty"`
	Version string     `json:"version,omitempty"`
	shared  bool       // przysłane ze wspólnym tokenem
}

// Event to jedno rozpoznane zdarzenie dostępu.
type Event struct {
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
