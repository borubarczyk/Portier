package agent

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"portier/internal/proto"
	"testing"
)

func TestMergePorts(t *testing.T) {
	r := func(pr string, port int, proc, ip string, sure bool) rawPort {
		return rawPort{proto.Listen{Proto: pr, Port: port, Proc: proc}, netip.MustParseAddr(ip), sure}
	}
	got := mergePorts([]rawPort{
		r("udp", 51413, "torrent", "0.0.0.0", false), r("tcp", 51413, "torrent", "0.0.0.0", false), r("tcp", 51413, "torrent", "::", false), r("tcp", 51413, "torrent", "::", false),
		r("udp", 40000, "przegladarka", "0.0.0.0", false), r("udp", 51820, "", "::", true), r("udp", 53, "dnsmasq", "fe80::1%eth0", false),
	}, 32768)
	want := `[{tcp 51413 [0.0.0.0 ::] torrent  0} {udp 51413 [0.0.0.0] torrent  0} {udp 51820 [::]   0} {udp 53 [fe80::1] dnsmasq  0}]`
	if fmt.Sprint(got) != want {
		t.Fatalf("\n jest %v\n ma   %v", got, want)
	}
}

func TestDockerPorts(t *testing.T) {
	var d dockerPorts
	if err := json.Unmarshal([]byte(`{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8081"}],"81/tcp":null,"x/tcp":[{"HostPort":"1"}],"90/tcp":[{"HostPort":""}],"9/sctp":[{"HostPort":"9"}]}`), &d); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(d.list("npm")); got != "[{tcp 127.0.0.1 npm 8081 80}]" {
		t.Fatal(got)
	}
}
