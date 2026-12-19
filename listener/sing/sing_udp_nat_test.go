package sing

import (
	"net/netip"
	"testing"

	M "github.com/metacubex/sing/common/metadata"
)

func TestDestinationAwareUDPNATKeys(t *testing.T) {
	src := netip.MustParseAddrPort("198.18.0.1:54321")
	dst1 := M.SocksaddrFrom(netip.MustParseAddr("1.1.1.1"), 443)
	dst2 := M.SocksaddrFrom(netip.MustParseAddr("223.5.5.5"), 443)

	k1 := tunUDPNATKey(src, dst1)
	k2 := tunUDPNATKey(src, dst2)
	if k1 == k2 {
		t.Fatalf("expected distinct NAT keys for different destinations, both were %q", k1)
	}
}
