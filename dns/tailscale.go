package dns

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	D "github.com/miekg/dns"
)

type tailscaleDNSClient struct {
	name string
}

type tailscaleResolverEntry struct {
	id     uint64
	client dnsClient
}

var (
	tailscaleResolverID atomic.Uint64
	tailscaleResolverMu sync.RWMutex
	tailscaleResolvers  = map[string][]tailscaleResolverEntry{}
)

var _ dnsClient = (*tailscaleDNSClient)(nil)

func RegisterTailscaleDnsClient(name string, client dnsClient) func() {
	id := tailscaleResolverID.Add(1)
	tailscaleResolverMu.Lock()
	tailscaleResolvers[name] = append(tailscaleResolvers[name], tailscaleResolverEntry{
		id:     id,
		client: client,
	})
	tailscaleResolverMu.Unlock()

	return func() {
		tailscaleResolverMu.Lock()
		entries := tailscaleResolvers[name]
		for i := range entries {
			if entries[i].id == id {
				entries = append(entries[:i], entries[i+1:]...)
				break
			}
		}
		if len(entries) == 0 {
			delete(tailscaleResolvers, name)
		} else {
			tailscaleResolvers[name] = entries
		}
		tailscaleResolverMu.Unlock()
	}
}

func lookupTailscaleDnsClient(name string) (dnsClient, bool) {
	tailscaleResolverMu.RLock()
	entries := tailscaleResolvers[name]
	var client dnsClient
	var ok bool
	if len(entries) > 0 {
		client = entries[len(entries)-1].client
		ok = client != nil
	}
	tailscaleResolverMu.RUnlock()
	return client, ok
}

func newTailscaleClient(name string) *tailscaleDNSClient {
	return &tailscaleDNSClient{name: name}
}

func (c *tailscaleDNSClient) Address() string {
	return "tailscale://" + c.name
}

func (c *tailscaleDNSClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	client, ok := lookupTailscaleDnsClient(c.name)
	if !ok {
		return nil, fmt.Errorf("proxy %q does not provide Tailscale DNS", c.name)
	}
	return client.ExchangeContext(ctx, m)
}

func (c *tailscaleDNSClient) ResetConnection() {
	client, ok := lookupTailscaleDnsClient(c.name)
	if ok {
		client.ResetConnection()
	}
}

func unwrapDNSClient(c dnsClient) dnsClient {
	for {
		u, ok := c.(interface{ Unwrap() dnsClient })
		if !ok {
			return c
		}
		c = u.Unwrap()
	}
}

func isTailscaleDNSClientFor(c dnsClient, name string) bool {
	if c == nil || name == "" {
		return false
	}
	raw := unwrapDNSClient(c)
	if tc, ok := raw.(*tailscaleDNSClient); ok && tc.name == name {
		return true
	}
	return raw.Address() == "tailscale://"+name
}
