package outbound

import (
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/vless"
)

func TestNewVless_FlowValidation(t *testing.T) {
	base := VlessOption{
		Name:   "test-vless",
		Server: "127.0.0.1",
		Port:   443,
		UUID:   "b831381d-6324-4d53-ad4f-8cda48b30811",
		TLS:    true,
	}

	for _, tc := range []struct {
		flow    string
		wantErr bool
		wantVal string
	}{
		{"", false, ""},
		{vless.XRV, false, vless.XRV},
		{vless.XRV + "-udp443", false, vless.XRV},
		{"bad", true, ""},
		{"xtls-rprx-direct", true, ""},
		{"xtls-rprx-vision-bogus", true, ""},
	} {
		opt := base
		opt.Flow = tc.flow
		v, err := NewVless(opt)
		if tc.wantErr {
			if err == nil {
				t.Errorf("flow %q: expected error, got nil", tc.flow)
			}
			continue
		}
		if err != nil {
			t.Errorf("flow %q: unexpected error: %v", tc.flow, err)
			continue
		}
		if v.option.Flow != tc.wantVal {
			t.Errorf("flow %q: got normalized flow %q, want %q", tc.flow, v.option.Flow, tc.wantVal)
		}
	}
}

func TestParseVlessAddr_XUDPZeroAlloc(t *testing.T) {
	meta := &C.Metadata{
		NetWork: C.UDP,
		DstIP:   netip.MustParseAddr("8.8.8.8"),
		DstPort: 53,
	}
	allocs := testing.AllocsPerRun(100, func() {
		dst := parseVlessAddr(meta, true)
		if !dst.Mux || !dst.UDP {
			t.Fatal("expected Mux=true, UDP=true")
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs for XUDP parseVlessAddr, got %v", allocs)
	}
}
