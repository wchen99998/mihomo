package listener

import (
	"testing"

	LC "github.com/metacubex/mihomo/listener/config"
)

func TestCleanupClearsLastTunConfForUnchangedRestart(t *testing.T) {
	// Simulate a previously applied enabled TUN config followed by Cleanup().
	tunMux.Lock()
	LastTunConf = LC.Tun{Enable: true, Device: "utun99", MTU: 1500}
	tunLister = nil
	tunMux.Unlock()

	Cleanup()

	if conf := GetTunConf(); conf.Enable {
		t.Fatalf("expected Cleanup() to clear LastTunConf.Enable, got %+v", conf)
	}

	// Calling ReCreateTunWithError with a disabled config after Cleanup must succeed cleanly.
	if err := ReCreateTunWithError(LC.Tun{Enable: false}, nil); err != nil {
		t.Fatalf("unexpected error for disabled TUN: %v", err)
	}
	if err := LastTunError(); err != nil {
		t.Fatalf("expected nil LastTunError, got %v", err)
	}
}

func TestCleanupAllHandlesSlashInTunnelProxyName(t *testing.T) {
	tunnelMux.Lock()
	tunnelTCPListeners["127.0.0.1:1/example.com:80/Region/A"] = nil
	tunnelUDPListeners["127.0.0.1:1/example.com:53/Region/B/Sub"] = nil
	tunnelMux.Unlock()

	CleanupAll()

	tunnelMux.Lock()
	tcpCount := len(tunnelTCPListeners)
	udpCount := len(tunnelUDPListeners)
	tunnelMux.Unlock()
	if tcpCount != 0 || udpCount != 0 {
		t.Fatalf("expected all tunnel listeners cleared, got tcp=%d udp=%d", tcpCount, udpCount)
	}
}
