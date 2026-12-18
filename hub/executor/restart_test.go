package executor

import (
	"testing"

	"github.com/metacubex/mihomo/tunnel"
)

const minimalRestartYAML = `
mode: rule
log-level: silent
proxies: []
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,PROXY
`

func TestRestartableSession100Cycles(t *testing.T) {
	// Ensure a clean starting state even if an earlier test called Shutdown().
	ResetForRestart()
	defer ResetForRestart()

	for i := 0; i < 100; i++ {
		cfg, err := ParseWithBytes([]byte(minimalRestartYAML))
		if err != nil {
			t.Fatalf("cycle %d: ParseWithBytes failed: %v", i, err)
		}
		ApplyConfig(cfg, true)
		if status := tunnel.Status(); status != tunnel.Running {
			t.Fatalf("cycle %d: expected Running status after ApplyConfig, got %v", i, status)
		}
		if i%20 == 0 {
			SleepSession()
			WakeSession()
			FlushIdle()
		}
		StopSession()
		if status := tunnel.Status(); status != tunnel.Suspend {
			t.Fatalf("cycle %d: expected Suspend status after StopSession, got %v", i, status)
		}
	}

	// Verify Shutdown() + ResetForRestart() also unlatches cleanly.
	cfg, err := ParseWithBytes([]byte(minimalRestartYAML))
	if err != nil {
		t.Fatal(err)
	}
	ApplyConfig(cfg, true)
	Shutdown()
	ResetForRestart()

	cfg2, err := ParseWithBytes([]byte(minimalRestartYAML))
	if err != nil {
		t.Fatal(err)
	}
	ApplyConfig(cfg2, true)
	if status := tunnel.Status(); status != tunnel.Running {
		t.Fatalf("expected Running status after ResetForRestart + ApplyConfig, got %v", status)
	}
	StopSession()
}
