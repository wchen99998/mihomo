//go:build !darwin && with_gvisor && !no_tailscale

package outbound

func updateTailscaleDefaultRouteInterface(ifName string) {}
