//go:build darwin && with_gvisor && !no_tailscale

package outbound

import "github.com/metacubex/tailscale/net/netmon"

func updateTailscaleDefaultRouteInterface(ifName string) {
	netmon.UpdateLastKnownDefaultRouteInterface(ifName)
}
