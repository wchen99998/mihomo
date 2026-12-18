package dns

import (
	"context"
	"net"
	"testing"

	"github.com/metacubex/mihomo/adapter/inbound"
	D "github.com/miekg/dns"
)

type stubDNSService struct{}

func (stubDNSService) ServeMsg(_ context.Context, msg *D.Msg) (*D.Msg, error) {
	resp := new(D.Msg)
	resp.SetReply(msg)
	return resp, nil
}

func TestReCreateServerRapidRestartNoRace(t *testing.T) {
	// Pick an unused local port.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()

	lc := inbound.NewListenConfig()
	svc := stubDNSService{}
	defer ReCreateServer("", nil, nil)

	client := &D.Client{Net: "udp"}
	for i := 0; i < 30; i++ {
		ReCreateServer(addr, lc, svc)
		if i%5 == 0 {
			m := new(D.Msg)
			m.SetQuestion("example.com.", D.TypeA)
			resp, _, err := client.Exchange(m, addr)
			if err != nil {
				t.Fatalf("cycle %d: UDP DNS query failed: %v", i, err)
			}
			if resp.Rcode != D.RcodeSuccess {
				t.Fatalf("cycle %d: unexpected rcode %d", i, resp.Rcode)
			}
		}
		ReCreateServer("", nil, nil)
	}
}
