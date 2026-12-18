package config

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

func TestParseTailscaleNameServer(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantAddr   string
		wantParams map[string]string
		wantErr    bool
	}{
		{
			name:     "simple ts scheme",
			input:    "ts://tailscale",
			wantAddr: "tailscale",
		},
		{
			name:     "simple tailscale scheme",
			input:    "tailscale://my-ts",
			wantAddr: "my-ts",
		},
		{
			name:     "percent encoded spaces and colon",
			input:    "ts://Office%20VPN%3A%20Tokyo",
			wantAddr: "Office VPN: Tokyo",
		},
		{
			name:     "raw spaces and colon",
			input:    "ts://Office VPN: Tokyo",
			wantAddr: "Office VPN: Tokyo",
		},
		{
			name:     "non-ascii utf8",
			input:    "tailscale://公司网络",
			wantAddr: "公司网络",
		},
		{
			name:     "literal plus preserved",
			input:    "ts://corp+vpn",
			wantAddr: "corp+vpn",
		},
		{
			name:       "fragment params preserved",
			input:      "ts://Office%20VPN#disable-ipv6=true&ecs=1.2.3.0/24",
			wantAddr:   "Office VPN",
			wantParams: map[string]string{"disable-ipv6": "true", "ecs": "1.2.3.0/24"},
		},
		{
			name:    "empty name",
			input:   "ts://",
			wantErr: true,
		},
		{
			name:    "empty name with fragment",
			input:   "tailscale://#disable-ipv6=true",
			wantErr: true,
		},
		{
			name:    "malformed percent escape",
			input:   "ts://bad%ZZname",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			servers, err := parseNameServer([]string{tc.input}, false, false)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, servers, 1)
			require.Equal(t, "tailscale", servers[0].Net)
			require.Equal(t, tc.wantAddr, servers[0].Addr)
			for k, v := range tc.wantParams {
				require.Equal(t, v, servers[0].Params[k])
			}
		})
	}
}

type stubDialerProxyAdapter struct {
	*outbound.Base
	dialerProxy string
}

func (s *stubDialerProxyAdapter) ProxyInfo() C.ProxyInfo {
	info := s.Base.ProxyInfo()
	info.DialerProxy = s.dialerProxy
	return info
}

func newStubProxy(name, dialerProxy string) C.Proxy {
	return adapter.NewProxy(&stubDialerProxyAdapter{
		Base: outbound.NewBase(outbound.BaseOption{
			Name: name,
			Type: C.Tailscale,
		}),
		dialerProxy: dialerProxy,
	})
}

func newSelectorGroup(t *testing.T, name string, members []C.Proxy) C.Proxy {
	t.Helper()
	hc := provider.NewHealthCheck(members, "", 5000, 0, true, nil)
	pd, err := provider.NewCompatibleProvider(name+"-pd", members, hc)
	require.NoError(t, err)
	sel, err := outboundgroup.NewSelector(
		outboundgroup.GroupCommonOption{Name: name},
		outboundgroup.SelectorOption{},
		adapter.NewProxy(outbound.NewCompatible()),
		[]P.ProxyProvider{pd},
	)
	require.NoError(t, err)
	return adapter.NewProxy(sel)
}

func TestValidateDialerProxies_GroupCycles(t *testing.T) {
	direct := adapter.NewProxy(outbound.NewDirect())

	t.Run("inescapable cycle through selector", func(t *testing.T) {
		tsA := newStubProxy("tsA", "G1")
		g1 := newSelectorGroup(t, "G1", []C.Proxy{tsA})
		proxies := map[string]C.Proxy{
			"DIRECT": direct,
			"tsA":    tsA,
			"G1":     g1,
		}
		err := validateDialerProxies(proxies)
		require.Error(t, err)
		require.Contains(t, err.Error(), "circular dialer-proxy")
	})

	t.Run("selector with non-cyclic escape is allowed", func(t *testing.T) {
		tsA := newStubProxy("tsA", "PROXY")
		g := newSelectorGroup(t, "PROXY", []C.Proxy{direct, tsA})
		proxies := map[string]C.Proxy{
			"DIRECT": direct,
			"tsA":    tsA,
			"PROXY":  g,
		}
		require.NoError(t, validateDialerProxies(proxies))
	})

	t.Run("nested inescapable cycle through two groups", func(t *testing.T) {
		tsA := newStubProxy("tsA", "G1")
		g2 := newSelectorGroup(t, "G2", []C.Proxy{tsA})
		g1 := newSelectorGroup(t, "G1", []C.Proxy{g2})
		proxies := map[string]C.Proxy{
			"tsA": tsA,
			"G1":  g1,
			"G2":  g2,
		}
		err := validateDialerProxies(proxies)
		require.Error(t, err)
		require.Contains(t, err.Error(), "circular dialer-proxy")
	})
}
