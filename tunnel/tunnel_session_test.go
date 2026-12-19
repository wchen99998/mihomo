package tunnel

import (
	"errors"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestResolveMetadataReturnsErrSessionClosedWhenProxiesEmpty(t *testing.T) {
	oldProxies, oldProviders := UpdateProxies(map[string]C.Proxy{}, nil)
	oldMode := Mode()
	defer func() {
		UpdateProxies(oldProxies, oldProviders)
		SetMode(oldMode)
	}()

	meta := &C.Metadata{
		NetWork: C.TCP,
		Host:    "example.com",
		DstIP:   netip.MustParseAddr("1.1.1.1"),
		DstPort: 443,
	}

	for _, m := range []TunnelMode{Rule, Direct, Global} {
		SetMode(m)
		p, _, err := resolveMetadata(meta)
		if p != nil || !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("mode %v: expected (nil, ErrSessionClosed), got (%v, %v)", m, p, err)
		}
	}
}
