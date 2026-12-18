package iosmem

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAdmissionGateConcurrencyAndBounds(t *testing.T) {
	const budget = 1 << 20 // 1 MiB
	gate := NewAdmissionGate(budget)

	var wg sync.WaitGroup
	var maxObserved atomic.Int64

	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if gate.TryAcquire(16 * 1024) {
					cur := gate.Used()
					if cur > budget {
						t.Errorf("gate exceeded budget: %d > %d", cur, budget)
					}
					for {
						m := maxObserved.Load()
						if cur <= m || maxObserved.CompareAndSwap(m, cur) {
							break
						}
					}
					gate.Release(16 * 1024)
				}
			}
		}()
	}
	wg.Wait()

	if used := gate.Used(); used != 0 {
		t.Fatalf("expected 0 bytes used after releases, got %d", used)
	}
	stats := gate.Stats()
	if stats.PeakBytes > budget {
		t.Fatalf("peak exceeded budget: %d > %d", stats.PeakBytes, budget)
	}

	// Verify strict rejection over budget.
	if !gate.TryAcquire(budget) {
		t.Fatal("expected exact budget acquisition to succeed")
	}
	if gate.TryAcquire(1) {
		t.Fatal("expected acquisition past budget to fail")
	}
	if gate.Stats().Drops == 0 {
		t.Fatal("expected drop counter to increment")
	}
	gate.Release(budget)
}

func TestGovernorPressureAndShedHook(t *testing.T) {
	gate := NewAdmissionGate(DefaultPayloadBudgetBytes)
	gov := NewGovernor(gate)
	gov.Configure(DefaultGoMemLimitBytes, DefaultGoGCPercent)

	var shedCount atomic.Int32
	unreg := gov.RegisterShedHook(func(level PressureLevel) {
		if level >= PressureWarning {
			shedCount.Add(1)
		}
	})
	defer unreg()

	gov.OnMemoryPressure(PressureWarning)
	if shedCount.Load() != 1 {
		t.Fatalf("expected 1 shed invocation, got %d", shedCount.Load())
	}
	if gate.Budget() != DefaultPayloadBudgetBytes/2 {
		t.Fatalf("expected halved budget on warning, got %d", gate.Budget())
	}

	gov.OnMemoryPressure(PressureCritical)
	if shedCount.Load() != 2 {
		t.Fatalf("expected 2 shed invocations, got %d", shedCount.Load())
	}
	if gate.Budget() != DefaultPayloadBudgetBytes/4 {
		t.Fatalf("expected quarter budget on critical, got %d", gate.Budget())
	}

	// Restore normal
	gov.OnMemoryPressure(PressureNormal)
	if gate.Budget() != DefaultPayloadBudgetBytes {
		t.Fatalf("expected restored budget on normal, got %d", gate.Budget())
	}

	// Regression test (P1-8): repeated Configure() calls while Low Power Mode is
	// active must compute from immutable baseBudget and never shrink geometrically.
	gov.OnThermalPower(0, true)
	expectedLPM := (DefaultPayloadBudgetBytes * 3) / 4
	for i := 0; i < 5; i++ {
		gov.Configure(DefaultGoMemLimitBytes, DefaultGoGCPercent)
		if got := gate.Budget(); got != expectedLPM {
			t.Fatalf("iteration %d: budget drifted under LPM: got %d, want %d", i, got, expectedLPM)
		}
	}
	gov.OnThermalPower(0, false)
	if got := gate.Budget(); got != DefaultPayloadBudgetBytes {
		t.Fatalf("expected full baseBudget after clearing LPM, got %d", got)
	}
}

// TestCryptoInitDoesNotDirty32MiBFIPSDRBG verifies that standard AES-GCM + SHA256
// execution in default (non-FIPS) mode does not touch Go 1.27's 32 MiB DRBG buffer
// and keeps heap growth tiny.
func TestCryptoInitDoesNotDirty32MiBFIPSDRBG(t *testing.T) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	key := sha256.Sum256([]byte("mihomo-ios-test-key"))
	blk, err := aes.NewCipher(key[:16])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	pt := make([]byte, 16*1024)
	ct := gcm.Seal(nil, nonce, pt, nil)
	if _, err := gcm.Open(nil, nonce, ct, nil); err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	if after.HeapAlloc > before.HeapAlloc+(4<<20) {
		t.Fatalf("unexpected heap spike during crypto init: before=%d after=%d", before.HeapAlloc, after.HeapAlloc)
	}
}
