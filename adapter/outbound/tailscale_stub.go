//go:build !with_gvisor || no_tailscale

package outbound

import (
	"fmt"

	C "github.com/metacubex/mihomo/constant"
)

type Tailscale struct {
	*Base
}

func NewTailscale(option TailscaleOption) (*Tailscale, error) {
	return nil, fmt.Errorf("tailscale support is disabled by \"no_tailscale\" build tag or not include \"with_gvisor\" build tag")
}

// CloseActiveTailscale is a no-op when Tailscale support is disabled.
func CloseActiveTailscale() {}

// ShutdownTailscale is a no-op when Tailscale support is disabled.
func ShutdownTailscale() {}

// NotifyTailscaleProxySwitch is a no-op when Tailscale support is disabled.
func NotifyTailscaleProxySwitch(groupName string) {}

// ValidateActiveTailscaleStateDirs is a no-op when Tailscale support is disabled.
func ValidateActiveTailscaleStateDirs(newProxies, oldProxies []C.Proxy) error { return nil }

// CommitProxyList activates/deactivates lifecycle proxies without Tailscale state-dir checks.
func CommitProxyList(newProxies, oldProxies []C.Proxy) error {
	ActivateProxyList(newProxies, oldProxies)
	return nil
}
