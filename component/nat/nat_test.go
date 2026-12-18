package nat

import (
	"net"
	"net/netip"
	"sync"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

type stubSender struct{}

func (stubSender) Send(C.PacketAdapter)                       {}
func (stubSender) Process(C.PacketConn, C.WriteBackProxy)     {}
func (stubSender) Close()                                     {}
func (stubSender) DoSniff(*C.Metadata) error                  { return nil }
func (stubSender) AddMapping(*C.Metadata, *C.Metadata)        {}
func (stubSender) RestoreReadFrom(addr netip.Addr) netip.Addr { return addr }

type stubWriteBack struct {
	id int
}

func (s *stubWriteBack) WriteBack(b []byte, addr net.Addr) (int, error) {
	return len(b), nil
}

func TestTableLazyLocalStateAndConcurrency(t *testing.T) {
	tbl := New()

	// Ordinary non-TProxy NAT lifecycle never initializes entry.local.
	s, loaded := tbl.GetOrCreate("127.0.0.1:1000", func() C.PacketSender { return stubSender{} })
	require.False(t, loaded)
	require.NotNil(t, s)

	e, ok := tbl.getEntry("127.0.0.1:1000")
	require.True(t, ok)
	require.Nil(t, e.local.Load(), "localState must stay nil until TProxy local helpers are used")

	// Read/range/delete on nil localState are safe no-ops and do NOT allocate localState.
	require.Nil(t, tbl.GetForLocalConn("127.0.0.1:1000", "1.1.1.1:53"))
	tbl.RangeForLocalConn("127.0.0.1:1000", func(string, *net.UDPConn) bool {
		t.Fatal("range callback should not be invoked on empty localState")
		return true
	})
	tbl.DeleteForLocalConn("127.0.0.1:1000", "1.1.1.1:53")
	tbl.DeleteLockForLocalConn("127.0.0.1:1000", "1.1.1.1:53")
	require.Nil(t, e.local.Load(), "read/range/delete must not initialize localState")

	// Concurrent TProxy local conn + lock operations under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.True(t, tbl.AddForLocalConn("127.0.0.1:1000", "8.8.8.8:53", nil))
			_ = tbl.GetForLocalConn("127.0.0.1:1000", "8.8.8.8:53")
			cond, _ := tbl.GetOrCreateLockForLocalConn("127.0.0.1:1000", "8.8.8.8:53")
			require.NotNil(t, cond)
			tbl.RangeForLocalConn("127.0.0.1:1000", func(string, *net.UDPConn) bool { return true })
		}()
	}
	wg.Wait()
	require.NotNil(t, e.local.Load())

	tbl.DeleteForLocalConn("127.0.0.1:1000", "8.8.8.8:53")
	tbl.DeleteLockForLocalConn("127.0.0.1:1000", "8.8.8.8:53")
	tbl.Delete("127.0.0.1:1000")
}

func TestWriteBackProxyZeroAllocsAndRace(t *testing.T) {
	wb1 := &stubWriteBack{id: 1}
	wb2 := &stubWriteBack{id: 2}
	proxy := NewWriteBackProxy(wb1)

	allocs := testing.AllocsPerRun(100, func() {
		proxy.UpdateWriteBack(wb2)
	})
	require.Equal(t, float64(0), allocs, "UpdateWriteBack must not allocate")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			if i%2 == 0 {
				proxy.UpdateWriteBack(wb1)
			} else {
				proxy.UpdateWriteBack(wb2)
			}
		}
	}()
	go func() {
		defer wg.Done()
		payload := []byte("ping")
		for i := 0; i < 1000; i++ {
			n, err := proxy.WriteBack(payload, nil)
			require.NoError(t, err)
			require.Equal(t, 4, n)
		}
	}()
	wg.Wait()
}
