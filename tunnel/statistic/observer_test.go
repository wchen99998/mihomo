package statistic

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestObserveFlows(t *testing.T) {
	m := newTestManager()
	var snapshots []FlowSnapshot
	watch := func(f FlowSnapshot, opened bool) {
		if opened != (m.Get(f.ID) != nil) {
			t.Errorf("observer did not see the map transition")
		}
		snapshots = append(snapshots, f)
	}
	stop := m.ObserveFlows(watch)
	if stop == nil || m.ObserveFlows(watch) != nil || m.ObserveFlows(nil) != nil {
		t.Fatal("observer slot is not exclusive")
	}
	meta := &C.Metadata{NetWork: C.TCP, Host: "fixture.test", DstPort: 443, DstIP: netip.MustParseAddr("192.0.2.1")}
	tr := NewTCPTracker(stubConn{}, m, meta, nil, 5, 7, false)
	tr.countUpload(10)
	tr.countDownload(20)
	tr.Close()
	tr.Close()
	if len(snapshots) != 2 {
		t.Fatalf("expected one open and one close, got %d", len(snapshots))
	}
	a, b := snapshots[0], snapshots[1]
	if a.ID != tr.ID() || a.ID != b.ID || a.Start.IsZero() || a.Network != "tcp" ||
		a.Destination != meta.DstIP || a.Host != meta.Host || a.Port != 443 || a.Proxy != "DIRECT" ||
		a.Upload != 5 || a.Download != 7 || b.Upload != 15 || b.Download != 27 {
		t.Fatalf("unexpected snapshots: %+v", snapshots)
	}
	stop()
	next := m.ObserveFlows(watch)
	if next == nil {
		t.Fatal("could not resubscribe")
	}
	stop()
	NewTCPTracker(stubConn{}, m, meta, nil, 0, 0, false).Close()
	next()
	NewTCPTracker(stubConn{}, m, meta, nil, 0, 0, false).Close()
	if len(snapshots) != 4 {
		t.Fatal("stop affected another observer")
	}
}

func TestObserveFlowsConcurrent(t *testing.T) {
	m := newTestManager()
	var opens, closes atomic.Int64
	stop := m.ObserveFlows(func(f FlowSnapshot, opened bool) {
		if opened {
			opens.Add(1)
		} else {
			closes.Add(1)
		}
	})
	defer stop()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				tr := NewTCPTracker(stubConn{}, m, &C.Metadata{}, nil, 0, 0, false)
				tr.Close()
				tr.Close()
			}
		})
	}
	wg.Wait()
	if opens.Load() != 800 || closes.Load() != 800 {
		t.Fatalf("opens=%d closes=%d", opens.Load(), closes.Load())
	}
}
