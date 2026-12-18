package magicsock

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/tailscale-wireguard-go/conn"
	"github.com/metacubex/tailscale/health"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/util/eventbus"
	"github.com/metacubex/tailscale/util/usermetric"
)

func newTestConn(t *testing.T, opts Options) *Conn {
	t.Helper()
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	nm, err := netmon.New(bus, t.Logf)
	if err != nil {
		t.Fatalf("netmon.New: %v", err)
	}
	t.Cleanup(func() { nm.Close() })
	opts.EventBus = bus
	opts.Logf = t.Logf
	opts.NetMon = nm
	opts.HealthTracker = health.NewTracker(bus)
	opts.Metrics = new(usermetric.Registry)
	c, err := NewConn(opts)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestConnBindCloseNoDeadlock(t *testing.T) {
	c := newTestConn(t, Options{})
	b := c.Bind()
	recvFns, _, err := b.Open(0)
	if err != nil {
		t.Fatalf("Bind.Open: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, len(recvFns))
	batchSize := b.BatchSize()
	if batchSize < 64 {
		batchSize = 64
	}
	for _, fn := range recvFns {
		wg.Add(1)
		go func(rf conn.ReceiveFunc) {
			defer wg.Done()
			slab := make([]byte, 65535*batchSize)
			pkts := make([]conn.ReceivedPacket, batchSize)
			for {
				_, err := rf(slab, pkts)
				if err != nil {
					errs <- err
					return
				}
			}
		}(fn)
	}

	// Give receive goroutines a moment to park inside ReadBatch / receiveDERP.
	time.Sleep(25 * time.Millisecond)

	if err := b.Close(); err != nil {
		t.Fatalf("Bind.Close: %v", err)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock: ReceiveFuncs did not exit promptly after connBind.Close()")
	}

	close(errs)
	for err := range errs {
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("ReceiveFunc returned %v; want net.ErrClosed", err)
		}
	}

	if !c.UDP4Unbound() {
		t.Errorf("UDP4Unbound() = false after connBind.Close(); want true")
	}
}

func TestDerpOnlyRebindClosesOldPlaceholders(t *testing.T) {
	c := newTestConn(t, Options{DerpOnly: true})
	if !c.UDP4Unbound() {
		t.Fatalf("UDP4Unbound() = false in DerpOnly mode; want true")
	}

	b := c.Bind()
	recvFns, _, err := b.Open(0)
	if err != nil {
		t.Fatalf("Bind.Open: %v", err)
	}

	// Capture initial placeholder conn to verify Rebind closes it.
	oldConn := c.pconn4.connAt(0)

	var wg sync.WaitGroup
	batchSize := b.BatchSize()
	if batchSize < 64 {
		batchSize = 64
	}
	for _, fn := range recvFns {
		wg.Add(1)
		go func(rf conn.ReceiveFunc) {
			defer wg.Done()
			slab := make([]byte, 65535*batchSize)
			pkts := make([]conn.ReceivedPacket, batchSize)
			for {
				if _, err := rf(slab, pkts); err != nil {
					return
				}
			}
		}(fn)
	}

	time.Sleep(20 * time.Millisecond)
	c.Rebind()
	c.Rebind()

	// Verify old placeholder was closed (ReadFromUDPAddrPort returns immediately with net.ErrClosed).
	if _, _, err := oldConn.ReadFromUDPAddrPort(make([]byte, 64)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("old blockForeverConn not closed on DerpOnly Rebind: err=%v", err)
	}

	if err := b.Close(); err != nil {
		t.Fatalf("Bind.Close: %v", err)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock: DerpOnly ReceiveFuncs did not exit after Rebind + Bind.Close")
	}
}

func TestReSTUNOpportunisticUDP4Recovery(t *testing.T) {
	var failBind atomic.Bool
	var listenCalls atomic.Int32
	c := newTestConn(t, Options{
		PacketListener: func(ctx context.Context, network, address string) (net.PacketConn, error) {
			if failBind.Load() {
				return nil, errors.New("injected bind failure")
			}
			listenCalls.Add(1)
			return net.ListenPacket(network, "127.0.0.1:0")
		},
	})

	// Force UDP4 into unbound state via Rebind while listener fails.
	failBind.Store(true)
	c.Rebind()
	if !c.UDP4Unbound() {
		t.Fatalf("expected UDP4Unbound() == true after failing Rebind")
	}

	// Allow binding again and trigger concurrent ReSTUN calls.
	beforeCalls := listenCalls.Load()
	failBind.Store(false)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.ReSTUN("test-recovery")
		}()
	}
	wg.Wait()

	if c.UDP4Unbound() {
		t.Fatalf("expected UDP4Unbound() == false after ReSTUN recovery")
	}
	if delta := listenCalls.Load() - beforeCalls; delta != 1 {
		t.Fatalf("expected exactly 1 UDP4 recovery bind across concurrent ReSTUNs, got %d", delta)
	}
	if c.LocalPort() == 0 {
		t.Fatalf("expected non-zero LocalPort() after UDP4 recovery")
	}
}

func TestConnBindCloseConcurrentRebindAndFullDERPChan(t *testing.T) {
	c := newTestConn(t, Options{})
	b := c.Bind()
	recvFns, _, err := b.Open(0)
	if err != nil {
		t.Fatalf("Bind.Open: %v", err)
	}

	// Fill derpRecvCh completely before closing connBind to verify no AB-BA deadlock.
	for len(c.derpRecvCh) < cap(c.derpRecvCh) {
		select {
		case c.derpRecvCh <- derpReadResult{}:
		default:
			break
		}
	}

	batchSize := b.BatchSize()
	if batchSize < 64 {
		batchSize = 64
	}
	var recvWG sync.WaitGroup
	for _, fn := range recvFns {
		recvWG.Add(1)
		go func(rf conn.ReceiveFunc) {
			defer recvWG.Done()
			slab := make([]byte, 65535*batchSize)
			pkts := make([]conn.ReceivedPacket, batchSize)
			for {
				if _, err := rf(slab, pkts); err != nil {
					return
				}
			}
		}(fn)
	}

	// Race Rebind/ReSTUN against connBind.Close().
	stopRebind := make(chan struct{})
	var rebindWG sync.WaitGroup
	rebindWG.Add(1)
	go func() {
		defer rebindWG.Done()
		for {
			select {
			case <-stopRebind:
				return
			default:
				c.Rebind()
				c.ReSTUN("race-close")
			}
		}
	}()

	time.Sleep(15 * time.Millisecond)
	if err := b.Close(); err != nil {
		t.Fatalf("Bind.Close: %v", err)
	}
	close(stopRebind)
	rebindWG.Wait()

	done := make(chan struct{})
	go func() {
		recvWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock: ReceiveFuncs did not exit when connBind.Close raced with Rebind/ReSTUN and full derpRecvCh")
	}
}
