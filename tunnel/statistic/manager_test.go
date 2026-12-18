package statistic

import (
	"encoding/json"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/metacubex/mihomo/common/buf"
	C "github.com/metacubex/mihomo/constant"
)

type stubConn struct{}

func (stubConn) Read(b []byte) (int, error)         { return len(b), nil }
func (stubConn) Write(b []byte) (int, error)        { return len(b), nil }
func (stubConn) Close() error                       { return nil }
func (stubConn) LocalAddr() net.Addr                { return nil }
func (stubConn) RemoteAddr() net.Addr               { return nil }
func (stubConn) SetDeadline(t time.Time) error      { return nil }
func (stubConn) SetReadDeadline(t time.Time) error  { return nil }
func (stubConn) SetWriteDeadline(t time.Time) error { return nil }
func (stubConn) Chains() C.Chain                    { return C.Chain{"DIRECT"} }
func (stubConn) ProviderChains() C.Chain            { return nil }
func (stubConn) AppendToChains(C.ProxyAdapter)      {}
func (stubConn) RemoteDestination() string          { return "1.1.1.1" }
func (stubConn) ReadBuffer(*buf.Buffer) error       { return nil }
func (stubConn) WriteBuffer(*buf.Buffer) error      { return nil }

func newTestManager() *Manager {
	return &Manager{
		pid: int32(os.Getpid()),
	}
}

func TestManagerSnapshotMemoryAndTrackerRace(t *testing.T) {
	m := newTestManager()

	// Empty snapshot must serialize Connections as null (nil slice).
	empty := m.Snapshot()
	if empty.Connections != nil {
		t.Fatalf("expected nil Connections on empty manager, got %v", empty.Connections)
	}

	var wg sync.WaitGroup
	// Concurrent memory updates and snapshots must be race-free.
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = m.Memory()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			snap := m.Snapshot()
			if _, err := json.Marshal(snap); err != nil {
				t.Errorf("marshal snapshot failed: %v", err)
			}
		}
	}()

	// Concurrent tracker lifecycles + accounting + unwrap.
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				meta := &C.Metadata{Host: "example.com", DstPort: 443}
				tr := NewTCPTracker(stubConn{}, m, meta, nil, 10, 20, true)
				if tr.ID() != tr.UUID.String() {
					t.Errorf("cached ID mismatch: %q != %q", tr.ID(), tr.UUID.String())
				}
				_, rCounts := tr.UnwrapReader()
				_, wCounts := tr.UnwrapWriter()
				for _, fn := range rCounts {
					fn(100)
					fn(0)
				}
				for _, fn := range wCounts {
					fn(50)
					fn(0)
				}
				if tr.DownloadTotal.Load() != 120 || tr.UploadTotal.Load() != 60 {
					t.Errorf("unexpected tracker totals: up=%d down=%d", tr.UploadTotal.Load(), tr.DownloadTotal.Load())
				}
				_ = tr.Close()
			}
		}()
	}
	wg.Wait()

	up, down := m.Total()
	if up != 8*50*60 || down != 8*50*120 {
		t.Fatalf("unexpected manager totals: up=%d down=%d", up, down)
	}
	if snap := m.Snapshot(); snap.Connections != nil {
		t.Fatalf("expected nil Connections after all closed, got %d", len(snap.Connections))
	}
}

func TestSnapshotDoesNotPinClosedTracker(t *testing.T) {
	m := newTestManager()

	var (
		snap *Snapshot
		wp   weak.Pointer[tcpTracker]
	)
	func() {
		tr := NewTCPTracker(stubConn{}, m, &C.Metadata{Host: "gc.example", DstPort: 443}, nil, 10, 20, true)
		wp = weak.Make(tr)
		snap = m.Snapshot()
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	collected := false
	for i := 0; i < 20; i++ {
		runtime.GC()
		if wp.Value() == nil {
			collected = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	runtime.KeepAlive(snap)

	if !collected {
		t.Fatal("expected closed tcpTracker to be garbage collected while Snapshot is still held")
	}
	if len(snap.Connections) != 1 || snap.Connections[0].Metadata.Host != "gc.example" {
		t.Fatalf("unexpected snapshot contents: %+v", snap.Connections)
	}
}

func TestManagerDemandDrivenIdleTicker(t *testing.T) {
	m := newManager(20 * time.Millisecond)
	m.stopCh = make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.handle()
	}()
	defer func() {
		close(m.stopCh)
		<-done
	}()

	// Fresh manager starts parked (zero active timers when idle).
	if m.active.Load() {
		t.Fatal("expected fresh manager sampler to start parked")
	}

	// Pushing traffic wakes the sampler and publishes non-zero speed on tick 1.
	m.PushUploaded(1024)
	m.PushDownloaded(2048)

	waitUntil := func(cond func() bool, desc string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", desc)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	waitUntil(func() bool {
		up, down := m.Now()
		return up == 1024 && down == 2048
	}, "initial non-zero Now() sample")

	// Once traffic stops, next tick publishes (0, 0) and parks the sampler.
	waitUntil(func() bool {
		up, down := m.Now()
		return up == 0 && down == 0 && !m.active.Load()
	}, "final zero sample and parked state")

	// A second burst re-arms cleanly; concurrent pushes under -race must not lose wakeups.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				m.PushUploaded(10)
				m.PushDownloaded(20)
			}
		}()
	}
	wg.Wait()

	waitUntil(func() bool {
		up, down := m.Now()
		return up == 0 && down == 0 && !m.active.Load()
	}, "post-burst drain to zero and re-park")

	upTotal, downTotal := m.Total()
	if upTotal != 1024+8*100*10 || downTotal != 2048+8*100*20 {
		t.Fatalf("unexpected totals: up=%d down=%d", upTotal, downTotal)
	}
}

func BenchmarkManagerSnapshot1000(b *testing.B) {
	m := newTestManager()
	trackers := make([]*tcpTracker, 1000)
	for i := range trackers {
		trackers[i] = NewTCPTracker(stubConn{}, m, &C.Metadata{Host: "example.com", DstPort: 443}, nil, int64(i), int64(i*2), true)
	}
	defer func() {
		for _, tr := range trackers {
			_ = tr.Close()
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap := m.Snapshot()
		if len(snap.Connections) != 1000 {
			b.Fatalf("expected 1000 connections, got %d", len(snap.Connections))
		}
	}
}

func BenchmarkTCPTrackerUnwrap(b *testing.B) {
	m := newTestManager()
	tr := NewTCPTracker(stubConn{}, m, &C.Metadata{Host: "example.com", DstPort: 443}, nil, 0, 0, true)
	defer tr.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, r := tr.UnwrapReader()
		_, w := tr.UnwrapWriter()
		r[0](128)
		w[0](64)
	}
}
