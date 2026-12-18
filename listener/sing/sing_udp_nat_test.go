package sing

import (
	"context"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
)

func TestDestinationAwareUDPNATKeys(t *testing.T) {
	tun := &captureTunnel{}
	h, err := NewListenerHandler(ListenerConfig{
		Tunnel:                 tun,
		Type:                   C.TUN,
		DestinationAwareUDPNAT: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	src := M.SocksaddrFrom(netip.MustParseAddr("198.18.0.1"), 54321)
	dst1 := M.SocksaddrFrom(netip.MustParseAddr("1.1.1.1"), 443)
	dst2 := M.SocksaddrFrom(netip.MustParseAddr("223.5.5.5"), 443)

	send := func(dst M.Socksaddr) {
		b := buf.NewPacket()
		_, _ = b.Write([]byte("hello"))
		h.NewPacket(context.Background(), src.AddrPort(), b, M.Metadata{
			Source:      src,
			Destination: dst,
		}, func(network.PacketConn) network.PacketWriter {
			return &stubPacketWriter{}
		})
	}

	send(dst1)
	send(dst2)

	if len(tun.packets) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(tun.packets))
	}
	k1 := C.NewPacketAdapter(tun.packets[0], tun.metadata[0]).Key()
	k2 := C.NewPacketAdapter(tun.packets[1], tun.metadata[1]).Key()
	if k1 == k2 {
		t.Fatalf("expected distinct NAT keys for different destinations, both were %q", k1)
	}
	tun.packets[0].Drop()
	tun.packets[1].Drop()
}
