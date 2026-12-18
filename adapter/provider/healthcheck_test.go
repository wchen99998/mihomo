package provider

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

type countingURLTestProxy struct {
	C.Proxy
	name    string
	calls   atomic.Int32
	onCheck func(callNum int32)
}

func (p *countingURLTestProxy) Name() string { return p.name }
func (p *countingURLTestProxy) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
	n := p.calls.Add(1)
	if p.onCheck != nil {
		p.onCheck(n)
	}
	return 10, nil
}
func (p *countingURLTestProxy) AliveForTestUrl(url string) bool       { return true }
func (p *countingURLTestProxy) LastDelayForTestUrl(url string) uint16 { return 10 }

func TestHealthCheckLazy_DormantAndNoDeadlinePostpone(t *testing.T) {
	p := &countingURLTestProxy{name: "p1"}
	hc := NewHealthCheck([]C.Proxy{p}, "http://example.invalid", 1000, 1, true, nil)
	// Use short interval & singleDo window for fast deterministic test.
	hc.interval = 80 * time.Millisecond
	hc.singleDo = singledo.NewSingle[struct{}](10 * time.Millisecond)
	defer hc.close()

	go hc.process()

	// 1. Initial check runs once at startup.
	require.Eventually(t, func() bool {
		return p.calls.Load() == 1
	}, 2*time.Second, 5*time.Millisecond)

	// 2. While untouched, lazy health check remains completely dormant (0 extra checks).
	time.Sleep(240 * time.Millisecond)
	require.Equal(t, int32(1), p.calls.Load(), "untouched lazy health check must stay dormant")

	// 3. Touching after dormancy (>= interval) triggers an immediate check.
	hc.touch()
	require.Eventually(t, func() bool {
		return p.calls.Load() == 2
	}, 2*time.Second, 5*time.Millisecond)

	// 4. Repeated touch() calls within the active interval must NOT postpone the armed deadline.
	start := time.Now()
	for time.Since(start) < 120*time.Millisecond {
		hc.touch()
		if p.calls.Load() >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	require.GreaterOrEqual(t, p.calls.Load(), int32(3), "continuous touch() must not postpone active lazy deadline")

	// 5. Once touches stop, health check parks again after any pending deadline fires.
	time.Sleep(100 * time.Millisecond)
	settled := p.calls.Load()
	time.Sleep(240 * time.Millisecond)
	require.Equal(t, settled, p.calls.Load(), "lazy health check must park again once untouched")
}

func TestHealthCheckLazy_TouchDuringCheckDoesNotLoseWakeup(t *testing.T) {
	inSecondCheck := make(chan struct{})
	releaseSecondCheck := make(chan struct{})
	p := &countingURLTestProxy{
		name: "p-slow",
		onCheck: func(n int32) {
			if n == 2 {
				close(inSecondCheck)
				<-releaseSecondCheck
			}
		},
	}

	hc := NewHealthCheck([]C.Proxy{p}, "http://example.invalid", 2000, 1, true, nil)
	hc.interval = 80 * time.Millisecond
	hc.singleDo = singledo.NewSingle[struct{}](10 * time.Millisecond)
	defer hc.close()

	go hc.process()

	// Wait for initial check #1, then let hc go dormant (> interval).
	require.Eventually(t, func() bool {
		return p.calls.Load() == 1
	}, 2*time.Second, 5*time.Millisecond)
	time.Sleep(110 * time.Millisecond)

	// Touch after dormancy triggers synchronous check #2 inside process().
	hc.touch()
	select {
	case <-inSecondCheck:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second health check to start")
	}

	// Touch arrives WHILE synchronous check #2 is in progress!
	time.Sleep(20 * time.Millisecond)
	hc.touch()
	close(releaseSecondCheck)

	// That touch MUST trigger check #3 after interval instead of losing the wakeup.
	require.Eventually(t, func() bool {
		return p.calls.Load() >= 3
	}, 2*time.Second, 10*time.Millisecond, "touch arriving during hc.check() must not lose its wakeup")

	// Concurrent setProxies + registerHealthCheckTask + check under -race
	// (verifies deep-copy of extraOption.filters prevents map data race).
	hc.registerHealthCheckTask("http://extra.invalid", nil, "p-.*", 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			hc.setProxies([]C.Proxy{p})
			hc.registerHealthCheckTask("http://extra.invalid", nil, "other-.*", 1)
		}
	}()
	for i := 0; i < 20; i++ {
		hc.check()
	}
	<-done
}

func TestHealthCheckLazy_SlowCheckWithinSingleDoWindowStillFollowsUp(t *testing.T) {
	// Reproduces slow check exceeding hc.interval with a singleDo dedup window:
	// touch arriving during check #2 must NOT be dropped when singleDo suppresses
	// the immediate re-check.
	inCheck2 := make(chan struct{})
	releaseCheck2 := make(chan struct{})
	p := &countingURLTestProxy{
		name: "p-slow-dedup",
		onCheck: func(n int32) {
			if n == 2 {
				close(inCheck2)
				<-releaseCheck2
			}
		},
	}

	hc := NewHealthCheck([]C.Proxy{p}, "http://example.invalid", 2000, 1, true, nil)
	hc.interval = 60 * time.Millisecond
	hc.singleDo = singledo.NewSingle[struct{}](120 * time.Millisecond)
	defer hc.close()

	go hc.process()

	require.Eventually(t, func() bool {
		return p.calls.Load() == 1
	}, 2*time.Second, 5*time.Millisecond)
	time.Sleep(150 * time.Millisecond) // past singleDo & interval

	hc.touch()
	select {
	case <-inCheck2:
	case <-time.After(2 * time.Second):
		t.Fatal("check #2 did not start")
	}

	// Sleep longer than hc.interval while inside check #2, touch, then finish check #2.
	// Immediate re-check will be suppressed by 120ms singleDo window, then retried once window expires!
	time.Sleep(80 * time.Millisecond)
	hc.touch()
	close(releaseCheck2)

	require.Eventually(t, func() bool {
		return p.calls.Load() >= 3
	}, 2*time.Second, 15*time.Millisecond, "follow-up check suppressed by singleDo must retry and execute")
}

func TestHealthCheckLazy_EmptyProxiesPreservesPendingDemandOnRestore(t *testing.T) {
	p := &countingURLTestProxy{name: "p-restore"}
	hc := NewHealthCheck(nil, "http://example.invalid", 1000, 1, true, nil)
	hc.interval = 80 * time.Millisecond
	hc.singleDo = singledo.NewSingle[struct{}](10 * time.Millisecond)
	defer hc.close()

	go hc.process()
	time.Sleep(30 * time.Millisecond)

	// Touch while proxies slice is empty: must NOT consume unserved demand and must NOT spin.
	hc.touch()
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, int32(0), p.calls.Load())

	// Restoring proxies via setProxies() must wake process() and execute the pending check!
	hc.setProxies([]C.Proxy{p})
	require.Eventually(t, func() bool {
		return p.calls.Load() == 1
	}, 2*time.Second, 10*time.Millisecond, "restoring proxies must trigger preserved pending demand")
}

func TestHealthCheckLazy_SuppressedStartupStaysDormantWithoutTouch(t *testing.T) {
	p := &countingURLTestProxy{name: "p-suppressed-start"}
	hc := NewHealthCheck([]C.Proxy{p}, "http://example.invalid", 1000, 1, true, nil)
	hc.interval = 60 * time.Millisecond
	hc.singleDo = singledo.NewSingle[struct{}](80 * time.Millisecond)
	defer hc.close()

	// Pre-trigger check() so startup process() hits singleDo suppression with 0 touches.
	hc.check()
	require.Equal(t, int32(1), p.calls.Load())

	go hc.process()
	// Even after both singleDo (80ms) and interval (60ms) pass, untouched hc must stay dormant (still 1 call).
	time.Sleep(220 * time.Millisecond)
	require.Equal(t, int32(1), p.calls.Load(), "suppressed startup with 0 touches must not arm a retry timer")
}
