package outbound

import (
	"fmt"
	"sync"

	C "github.com/metacubex/mihomo/constant"
)

// tailscaleCommitMu serializes top-level and cross-provider lifecycle commits
// and state-dir validation so concurrent provider refreshes cannot race past
// state-dir uniqueness checks (strict lock order: tailscaleCommitMu -> t.mu ->
// activeTailscaleMu/dns.tailscaleResolverMu).
var tailscaleCommitMu sync.Mutex

type TailscaleOption struct {
	BasicOption
	Name          string `proxy:"name"`
	Hostname      string `proxy:"hostname,omitempty"`
	AuthKey       string `proxy:"auth-key,omitempty"`
	AuthKeyFile   string `proxy:"auth-key-file,omitempty"`
	ClientID      string `proxy:"client-id,omitempty"`
	ClientSecret  string `proxy:"client-secret,omitempty"`
	IDToken       string `proxy:"id-token,omitempty"`
	Audience      string `proxy:"audience,omitempty"`
	ControlURL    string `proxy:"control-url,omitempty"`
	Tailnet       string `proxy:"tailnet,omitempty"`
	StateDir      string `proxy:"state-dir,omitempty"`
	MemStore      *bool  `proxy:"mem-store,omitempty"`
	Ephemeral     bool   `proxy:"ephemeral,omitempty"`
	ForceReauth   bool   `proxy:"force-reauth,omitempty"`
	EagerStart    bool   `proxy:"eager-start,omitempty"`
	ListenPort    int    `proxy:"listen-port,omitempty"`
	UDP           bool   `proxy:"udp,omitempty"`
	DerpOnly      bool   `proxy:"derp-only,omitempty"`
	DerpWebsocket bool   `proxy:"derp-websocket,omitempty"`

	AdvertiseTags []string `proxy:"advertise-tags,omitempty"`

	AcceptDNS              *bool  `proxy:"accept-dns,omitempty"`
	AcceptRoutes           *bool  `proxy:"accept-routes,omitempty"`
	ShieldsUp              *bool  `proxy:"shields-up,omitempty"`
	ExitNode               string `proxy:"exit-node,omitempty"`
	ExitNodeAllowLANAccess *bool  `proxy:"exit-node-allow-lan-access,omitempty"`

	RelayServerPort            *int     `proxy:"relay-server-port,omitempty"`
	RelayServerStaticEndpoints []string `proxy:"relay-server-static-endpoints,omitempty"`
}

// lifecycleProxy is implemented by stateful outbounds (such as Tailscale)
// whose global DNS registration, background startup, or exclusive state
// leases must only become live once a configuration is committed.
type lifecycleProxy interface {
	Activate()
	Deactivate()
	StateDirKey() string
}

func unwrapLifecycleProxy(p C.Proxy) (lifecycleProxy, bool) {
	if p == nil {
		return nil, false
	}
	var cur any = p.Adapter()
	for cur != nil {
		if lp, ok := cur.(lifecycleProxy); ok {
			return lp, true
		}
		u, ok := cur.(interface{ Upstream() any })
		if !ok {
			break
		}
		cur = u.Upstream()
	}
	return nil, false
}

// ActivateProxies commits lifecycle-managed proxies (e.g. Tailscale) from a
// newly applied proxy map and deactivates any replaced instances.
func ActivateProxies(newProxies, oldProxies map[string]C.Proxy) {
	tailscaleCommitMu.Lock()
	defer tailscaleCommitMu.Unlock()

	newSet := make(map[lifecycleProxy]struct{})
	for _, p := range newProxies {
		if lp, ok := unwrapLifecycleProxy(p); ok {
			newSet[lp] = struct{}{}
		}
	}
	for _, p := range oldProxies {
		if lp, ok := unwrapLifecycleProxy(p); ok {
			if _, stillActive := newSet[lp]; !stillActive {
				lp.Deactivate()
			}
		}
	}
	for lp := range newSet {
		lp.Activate()
	}
}

func activateProxyListLocked(newProxies, oldProxies []C.Proxy) {
	newSet := make(map[lifecycleProxy]struct{})
	for _, p := range newProxies {
		if lp, ok := unwrapLifecycleProxy(p); ok {
			newSet[lp] = struct{}{}
		}
	}
	for _, p := range oldProxies {
		if lp, ok := unwrapLifecycleProxy(p); ok {
			if _, stillActive := newSet[lp]; !stillActive {
				lp.Deactivate()
			}
		}
	}
	for lp := range newSet {
		lp.Activate()
	}
}

// ActivateProxyList activates lifecycle-managed proxies from a provider update
// and deactivates those that are no longer present.
func ActivateProxyList(newProxies, oldProxies []C.Proxy) {
	tailscaleCommitMu.Lock()
	defer tailscaleCommitMu.Unlock()
	activateProxyListLocked(newProxies, oldProxies)
}

// ValidateTailscaleStateDirs rejects configurations where two distinct
// Tailscale outbounds (top-level or across proxy providers) claim the same
// canonical persistent state-dir.
func ValidateTailscaleStateDirs(proxies map[string]C.Proxy, extraLists ...[]C.Proxy) error {
	owners := make(map[string]string)
	seen := make(map[lifecycleProxy]struct{})
	check := func(label string, p C.Proxy) error {
		lp, ok := unwrapLifecycleProxy(p)
		if !ok {
			return nil
		}
		if _, dup := seen[lp]; dup {
			return nil
		}
		seen[lp] = struct{}{}
		key := lp.StateDirKey()
		if key == "" {
			return nil
		}
		if prev, exists := owners[key]; exists {
			return fmt.Errorf("tailscale proxies [%s] and [%s] share the same state-dir %q; configure distinct state-dir values or mem-store", prev, label, key)
		}
		owners[key] = label
		return nil
	}
	for name, p := range proxies {
		if err := check(name, p); err != nil {
			return err
		}
	}
	for _, list := range extraLists {
		for _, p := range list {
			if p == nil {
				continue
			}
			label := p.Name()
			if pn := p.ProxyInfo().ProviderName; pn != "" {
				label = pn + "/" + label
			}
			if err := check(label, p); err != nil {
				return err
			}
		}
	}
	return nil
}
