package tunnel

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

type countingPacketConn struct {
	C.PacketConn
	setDLCount atomic.Int64
	lastDL     atomic.Int64
}

func (c *countingPacketConn) SetReadDeadline(t time.Time) error {
	c.setDLCount.Add(1)
	c.lastDL.Store(t.UnixNano())
	return nil
}

func TestUDPDeadlineTrackerCoalescing(t *testing.T) {
	pc := &countingPacketConn{}
	var tracker udpDeadlineTracker

	// Initial call sets deadline synchronously.
	tracker.init(pc)
	require.Equal(t, int64(1), pc.setDLCount.Load())

	// Rapid refreshes within 1s are coalesced with 0 extra SetReadDeadline calls and 0 allocs.
	allocs := testing.AllocsPerRun(100, func() {
		tracker.refresh(pc)
	})
	require.Equal(t, float64(0), allocs)
	require.Equal(t, int64(1), pc.setDLCount.Load())

	// Simulate elapsed time > 1s -> next refresh calls SetReadDeadline once.
	tracker.lastRefresh.Store(tracker.lastRefresh.Load() - int64(2*time.Second))
	tracker.refresh(pc)
	require.Equal(t, int64(2), pc.setDLCount.Load())

	// Simulate future/skewed lastRefresh (nowMono < last) -> defensive refresh still fires.
	tracker.lastRefresh.Store(tracker.lastRefresh.Load() + int64(10*time.Second))
	tracker.refresh(pc)
	require.Equal(t, int64(3), pc.setDLCount.Load())
}

func TestFixAndPreCheckMetadataEmptyHostZeroAllocs(t *testing.T) {
	md := &C.Metadata{
		NetWork: C.UDP,
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		DstPort: 53,
	}
	allocs := testing.AllocsPerRun(100, func() {
		fixMetadata(md)
		if err := preCheckMetadata(md); err != nil {
			t.Fatal(err)
		}
	})
	require.Equal(t, float64(0), allocs)
}

func TestPacketSenderDNATRestore(t *testing.T) {
	s := newPacketSender()
	defer s.Close()

	orig := &C.Metadata{DstIP: netip.MustParseAddr("198.18.0.10"), DstPort: 53}
	mapped := &C.Metadata{DstIP: netip.MustParseAddr("1.1.1.1"), DstPort: 53}
	s.AddMapping(orig, mapped)

	require.Equal(t, netip.MustParseAddr("198.18.0.10"), s.RestoreReadFrom(netip.MustParseAddr("1.1.1.1")))
	require.Equal(t, netip.MustParseAddr("8.8.8.8"), s.RestoreReadFrom(netip.MustParseAddr("8.8.8.8")))
}
