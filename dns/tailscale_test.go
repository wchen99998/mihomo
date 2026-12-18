package dns

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/trie"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type mockResetDNSClient struct {
	addr   string
	resets atomic.Int32
}

func (m *mockResetDNSClient) Address() string { return m.addr }
func (m *mockResetDNSClient) ResetConnection() {
	m.resets.Add(1)
}
func (m *mockResetDNSClient) ExchangeContext(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	resp := new(D.Msg)
	resp.SetReply(msg)
	return resp, nil
}

func TestTailscaleDNSClient_ResetConnectionForwards(t *testing.T) {
	mock := &mockResetDNSClient{addr: "tailscale://ts-reset-test"}
	unreg := RegisterTailscaleDnsClient("ts-reset-test", mock)
	defer unreg()

	c := newTailscaleClient("ts-reset-test")
	c.ResetConnection()
	require.Equal(t, int32(1), mock.resets.Load())
}

func TestTailscaleDNSClient_StackedDuplicateRegistration(t *testing.T) {
	first := &mockResetDNSClient{addr: "tailscale://dup-ts-1"}
	second := &mockResetDNSClient{addr: "tailscale://dup-ts-2"}

	unreg1 := RegisterTailscaleDnsClient("dup-ts", first)
	defer unreg1()
	unreg2 := RegisterTailscaleDnsClient("dup-ts", second)

	c := newTailscaleClient("dup-ts")
	c.ResetConnection()
	require.Equal(t, int32(0), first.resets.Load())
	require.Equal(t, int32(1), second.resets.Load())

	// Removing second must restore first instead of dropping the name.
	unreg2()
	c.ResetConnection()
	require.Equal(t, int32(1), first.resets.Load())
	require.Equal(t, int32(1), second.resets.Load())
}

func TestBootstrapResolverExcludingTailscale(t *testing.T) {
	defaultClient := &mockResetDNSClient{addr: "udp://1.1.1.1:53"}
	defaultRes := &Resolver{main: []dnsClient{defaultClient}}

	t.Run("main uses self tailscale falls back to defaultResolver", func(t *testing.T) {
		r := &Resolver{
			main:            []dnsClient{newTailscaleClient("ts0")},
			defaultResolver: defaultRes,
		}
		got := r.BootstrapResolverExcludingTailscale("controlplane.tailscale.com", "ts0")
		require.Equal(t, defaultRes, got)
	})

	t.Run("policy only routes ts.net to self allows controlplane via main", func(t *testing.T) {
		tr := trie.New[[]dnsClient]()
		require.NoError(t, tr.Insert("+.ts.net", []dnsClient{newTailscaleClient("ts0")}))
		r := &Resolver{
			main:            []dnsClient{&mockResetDNSClient{addr: "udp://8.8.8.8:53"}},
			policy:          []dnsPolicy{domainTriePolicy{tr}},
			defaultResolver: defaultRes,
		}
		// Control plane does not match +.ts.net policy -> safe to use r directly.
		require.Equal(t, r, r.BootstrapResolverExcludingTailscale("controlplane.tailscale.com", "ts0"))
		// Host matching +.ts.net policy routes to ts0 -> excluded, falls back to defaultRes.
		require.Equal(t, defaultRes, r.BootstrapResolverExcludingTailscale("node.ts.net", "ts0"))
		// Different outbound name is unaffected.
		require.Equal(t, r, r.BootstrapResolverExcludingTailscale("node.ts.net", "ts1"))
	})

	t.Run("wrapped client in main detected", func(t *testing.T) {
		wrapped := wrapClientWithDisableTypes(newTailscaleClient("ts0"), map[string]string{"disable-ipv6": "true"})
		r := &Resolver{
			main:            []dnsClient{wrapped},
			defaultResolver: defaultRes,
		}
		require.Equal(t, defaultRes, r.BootstrapResolverExcludingTailscale("controlplane.tailscale.com", "ts0"))
	})
}
