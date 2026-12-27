package agent

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"portier/internal/proto"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func ipv4(src, dst string, proto byte, sp, dp uint16, data []byte) []byte {
	hl := 8
	if proto == 6 {
		hl = 20
	}
	b := make([]byte, 20+hl, 20+hl+len(data))
	b[0], b[9] = 0x45, proto
	binary.BigEndian.PutUint16(b[2:], uint16(20+hl+len(data)))
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sp)
	binary.BigEndian.PutUint16(b[22:], dp)
	if proto == 6 {
		b[32] = 5 << 4
	}
	return append(b, data...)
}

func TestMeter(t *testing.T) {
	// prawdziwy ClientHello z biblioteki standardowej
	c1, c2 := net.Pipe()
	go tls.Client(c1, &tls.Config{ServerName: "video.example.com"}).Handshake()
	hello := make([]byte, 4096)
	n, _ := c2.Read(hello)
	c2.Close()

	m := NewMeter()
	m.iface = "eth0"
	m.setOwn([]string{"192.168.1.5"})
	m.packet(ipv4("192.168.1.5", "203.0.113.9", 6, 50000, 443, hello[:n]))
	m.packet(ipv4("203.0.113.9", "192.168.1.5", 6, 443, 50000, make([]byte, 960)))
	m.packet(ipv4("198.51.100.4", "192.168.1.5", 6, 41000, 22, make([]byte, 60)))
	q := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("Blog.example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("cdn.example."), Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 50}}}}}
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m.packet(ipv4("192.168.1.1", "192.168.1.9", 17, 53, 40000, raw))
	for i := range hello[:n] { // ucięte i uszkodzone pakiety nie mogą wywrócić agenta
		m2 := NewMeter()
		p := ipv4("192.168.1.5", "203.0.113.9", 6, 50000, 443, hello[:n])
		m2.packet(p[:i])
		p[40+i] ^= 0xff
		m2.packet(p)
	}
	s := m.sample(m.since.Add(3 * time.Second))
	if s.Names["203.0.113.9"] != "video.example.com" || s.Names["203.0.113.50"] != "blog.example.org" {
		t.Fatalf("%v", s.Names)
	}
	if s.Down != 1000+100 || s.Up != int64(n+40) {
		t.Fatalf("down %d up %d", s.Down, s.Up)
	}
	var web, ssh proto.NetFlow
	for _, f := range s.Flows {
		switch f.Port {
		case 443:
			web = f
		case 22:
			ssh = f
		}
	}
	if web.In != "192.168.1.5" || web.Served || web.Down != 1000 || !ssh.Served || ssh.Out != "198.51.100.4" || ssh.Down != 100 {
		t.Fatalf("%+v %+v", web, ssh)
	}
}
