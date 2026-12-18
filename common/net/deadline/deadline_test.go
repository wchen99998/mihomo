package deadline

import (
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func TestPipeDeadlineReuseAndRace(t *testing.T) {
	d := MakePipeDeadline()

	// Initial set creates timer; subsequent future refreshes should reuse timer with 0 allocs.
	d.Set(time.Now().Add(time.Minute))
	defer d.Set(time.Time{})

	allocs := testing.AllocsPerRun(100, func() {
		d.Set(time.Now().Add(time.Minute))
	})
	require.Equal(t, float64(0), allocs, "refreshing active future PipeDeadline must not allocate")

	// Wait channel stays open while deadline is in the future.
	select {
	case <-d.Wait():
		t.Fatal("deadline fired prematurely")
	default:
	}

	// Past deadline closes Wait immediately.
	d.Set(time.Now().Add(-time.Second))
	select {
	case <-d.Wait():
	default:
		t.Fatal("past deadline did not close Wait channel")
	}

	// Clearing after past deadline resets Wait to an open channel.
	d.Set(time.Time{})
	select {
	case <-d.Wait():
		t.Fatal("cleared deadline should have open Wait channel")
	default:
	}

	// Short future deadline fires and closes Wait.
	d.Set(time.Now().Add(15 * time.Millisecond))
	select {
	case <-d.Wait():
	case <-time.After(time.Second):
		t.Fatal("short future deadline did not fire")
	}

	// Reset after firing re-arms a fresh open Wait channel.
	d.Set(time.Now().Add(time.Minute))
	select {
	case <-d.Wait():
		t.Fatal("re-armed deadline fired prematurely")
	default:
	}

	// Concurrent Set + Wait stress under -race.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				switch (i + id) % 4 {
				case 0:
					d.Set(time.Now().Add(time.Minute))
				case 1:
					d.Set(time.Time{})
				case 2:
					d.Set(time.Now().Add(-time.Millisecond))
				case 3:
					d.Set(time.Now().Add(5 * time.Millisecond))
				}
				_ = d.Wait()
			}
		}(g)
	}
	wg.Wait()
	d.Set(time.Time{})
}

type mockSingPacketConn struct {
	net.PacketConn
	ch chan struct {
		data []byte
		dest M.Socksaddr
		err  error
	}
}

func (m *mockSingPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	pkt := <-m.ch
	if pkt.err != nil {
		return M.Socksaddr{}, pkt.err
	}
	_, _ = buffer.Write(pkt.data)
	return pkt.dest, nil
}

func (m *mockSingPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	buffer.Release()
	return nil
}

func (m *mockSingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, os.ErrInvalid }
func (m *mockSingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return len(p), nil
}
func (m *mockSingPacketConn) Close() error                       { return nil }
func (m *mockSingPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (m *mockSingPacketConn) SetDeadline(t time.Time) error      { return nil }
func (m *mockSingPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockSingPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestSingPacketConnPipeReadPacketNoPanic(t *testing.T) {
	mock := &mockSingPacketConn{
		ch: make(chan struct {
			data []byte
			dest M.Socksaddr
			err  error
		}, 1),
	}
	spc := NewSingPacketConn(mock)
	require.NoError(t, spc.SetReadDeadline(time.Now().Add(2*time.Second)))

	wantDest := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 5353)
	mock.ch <- struct {
		data []byte
		dest M.Socksaddr
		err  error
	}{data: []byte("hello-sing-pipe"), dest: wantDest}

	b := buf.NewSize(64)
	defer b.Release()

	dest, err := spc.ReadPacket(b)
	require.NoError(t, err)
	require.Equal(t, wantDest, dest)
	require.Equal(t, "hello-sing-pipe", string(b.Bytes()))

	// Verify a timed-out larger cached datagram into a smaller destination buffer returns io.ErrShortBuffer.
	require.NoError(t, spc.SetReadDeadline(time.Now().Add(15*time.Millisecond)))
	b2 := buf.NewSize(64)
	defer b2.Release()
	_, err = spc.ReadPacket(b2)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	// Deliver a 16-byte datagram into the background pipeReadPacket goroutine, then read into a 4-byte buffer.
	mock.ch <- struct {
		data []byte
		dest M.Socksaddr
		err  error
	}{data: []byte("0123456789abcdef"), dest: wantDest}

	require.NoError(t, spc.SetReadDeadline(time.Now().Add(2*time.Second)))
	small := buf.NewSize(4)
	defer small.Release()
	_, err = spc.ReadPacket(small)
	require.ErrorIs(t, err, io.ErrShortBuffer)
}

func TestNetPacketConnSetReadDeadlineZeroAllocs(t *testing.T) {
	mock := &mockSingPacketConn{}
	npc := NewNetPacketConn(mock)
	require.NoError(t, npc.SetReadDeadline(time.Now().Add(time.Minute)))
	defer npc.SetReadDeadline(time.Time{})

	allocs := testing.AllocsPerRun(100, func() {
		_ = npc.SetReadDeadline(time.Now().Add(time.Minute))
	})
	require.Equal(t, float64(0), allocs, "NetPacketConn.SetReadDeadline refresh must not allocate")
}

type mockEnhancePacketConn struct {
	ch       chan []byte
	closed   chan struct{}
	once     sync.Once
	putCount atomic.Int64
}

func newMockEnhancePacketConn(bufSize int) *mockEnhancePacketConn {
	return &mockEnhancePacketConn{
		ch:     make(chan []byte, bufSize),
		closed: make(chan struct{}),
	}
}

func (m *mockEnhancePacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	select {
	case b := <-m.ch:
		return b, func() { m.putCount.Add(1) }, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}, nil
	case <-m.closed:
		return nil, nil, nil, net.ErrClosed
	}
}

func (m *mockEnhancePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	b, put, addr, err := m.WaitReadFrom()
	if err != nil {
		return 0, nil, err
	}
	n := copy(p, b)
	if put != nil {
		put()
	}
	return n, addr, nil
}

func (m *mockEnhancePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) { return len(p), nil }
func (m *mockEnhancePacketConn) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}
func (m *mockEnhancePacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (m *mockEnhancePacketConn) SetDeadline(t time.Time) error      { return nil }
func (m *mockEnhancePacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockEnhancePacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestEnhancePacketConnPersistentReader(t *testing.T) {
	// 1. Never armed => 0 reader goroutines spawned; Close works cleanly.
	mockUnarmed := newMockEnhancePacketConn(1)
	epcUnarmed := NewEnhancePacketConn(mockUnarmed)
	mockUnarmed.ch <- []byte("unarmed")
	data, put, _, err := epcUnarmed.WaitReadFrom()
	require.NoError(t, err)
	require.Equal(t, "unarmed", string(data))
	put()
	require.Nil(t, epcUnarmed.(*EnhancePacketConn).reqCh, "unarmed EnhancePacketConn must not spawn reader goroutine")
	require.NoError(t, epcUnarmed.Close())

	// 2. Armed steady-state + timeout recovery + clean exit on Close().
	gBefore := runtime.NumGoroutine()
	mock := newMockEnhancePacketConn(1)
	epc := NewEnhancePacketConn(mock)
	require.NoError(t, epc.SetReadDeadline(time.Now().Add(2*time.Second)))

	for i := 0; i < 100; i++ {
		mock.ch <- []byte("pkt")
		d, p, _, err := epc.WaitReadFrom()
		require.NoError(t, err)
		require.Equal(t, "pkt", string(d))
		p()
	}
	require.Equal(t, int64(100), mock.putCount.Load())

	// Timeout recovery: deadline expires while reader is waiting, then packet arrives and is recovered on next read.
	require.NoError(t, epc.SetReadDeadline(time.Now().Add(15*time.Millisecond)))
	_, _, _, err = epc.WaitReadFrom()
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	mock.ch <- []byte("late-pkt")
	require.NoError(t, epc.SetReadDeadline(time.Now().Add(2*time.Second)))
	d, p, _, err := epc.WaitReadFrom()
	require.NoError(t, err)
	require.Equal(t, "late-pkt", string(d))
	p()

	// Close unblocks a concurrent blocked WaitReadFrom and exits the persistent reader cleanly.
	require.NoError(t, epc.SetReadDeadline(time.Now().Add(time.Minute)))
	errCh := make(chan error, 1)
	go func() {
		_, _, _, err := epc.WaitReadFrom()
		errCh <- err
	}()
	time.Sleep(15 * time.Millisecond)
	require.NoError(t, epc.Close())
	select {
	case err := <-errCh:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock WaitReadFrom")
	}

	require.Eventually(t, func() bool {
		return runtime.NumGoroutine() <= gBefore+1
	}, time.Second, 10*time.Millisecond, "persistent reader goroutine did not exit after Close")

	// Calling WaitReadFrom on an already-closed conn returns net.ErrClosed and never spawns a reader.
	mockClosed := newMockEnhancePacketConn(1)
	epcClosed := NewEnhancePacketConn(mockClosed)
	require.NoError(t, epcClosed.SetReadDeadline(time.Now().Add(time.Minute)))
	require.NoError(t, epcClosed.Close())
	_, _, _, err = epcClosed.WaitReadFrom()
	require.ErrorIs(t, err, net.ErrClosed)
	require.Nil(t, epcClosed.(*EnhancePacketConn).reqCh)
}

func TestEnhancePacketConnUnreadBufferReleasedOnClose(t *testing.T) {
	// Case 1: Packet arrives after WaitReadFrom times out and sits unread in resultCh when Close() runs.
	mock := newMockEnhancePacketConn(1)
	epc := NewEnhancePacketConn(mock)
	require.NoError(t, epc.SetReadDeadline(time.Now().Add(15*time.Millisecond)))
	_, _, _, err := epc.WaitReadFrom()
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	mock.ch <- []byte("unread-cached")
	// Give worker time to publish into resultCh before Close().
	time.Sleep(25 * time.Millisecond)
	require.NoError(t, epc.Close())
	require.Equal(t, int64(1), mock.putCount.Load(), "unread cached buffer must be released exactly once on Close")
	// Second Close() must not double-release.
	require.NoError(t, epc.Close())
	require.Equal(t, int64(1), mock.putCount.Load())

	// Case 2: Repeated concurrent publish vs Close() stress under -race (always released at most/exact once).
	for i := 0; i < 50; i++ {
		m := newMockEnhancePacketConn(1)
		c := NewEnhancePacketConn(m)
		require.NoError(t, c.SetReadDeadline(time.Now().Add(time.Millisecond)))
		_, _, _, _ = c.WaitReadFrom()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			m.ch <- []byte("race-pkt")
		}()
		go func() {
			defer wg.Done()
			_ = c.Close()
		}()
		wg.Wait()
		require.LessOrEqual(t, m.putCount.Load(), int64(1), "put must never be called twice")
	}
}

func TestEnhancePacketConnMixedWaitReadFromTimeoutThenReadFrom(t *testing.T) {
	mock := newMockEnhancePacketConn(1)
	epc := NewEnhancePacketConn(mock)
	defer epc.Close()

	require.NoError(t, epc.SetReadDeadline(time.Now().Add(15*time.Millisecond)))
	_, _, _, err := epc.WaitReadFrom()
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	// Packet arrives after timeout; clear deadline and switch to ReadFrom().
	mock.ch <- []byte("mixed-read")
	require.NoError(t, epc.SetReadDeadline(time.Time{}))

	buf := make([]byte, 64)
	type readOutcome struct {
		n   int
		err error
	}
	done := make(chan readOutcome, 1)
	go func() {
		n, _, err := epc.ReadFrom(buf)
		done <- readOutcome{n: n, err: err}
	}()

	select {
	case out := <-done:
		require.NoError(t, out.err)
		require.Equal(t, "mixed-read", string(buf[:out.n]))
		require.Equal(t, int64(1), mock.putCount.Load(), "ReadFrom consuming enhanceReadResult must invoke put()")
	case <-time.After(time.Second):
		t.Fatal("ReadFrom spun or deadlocked on cached enhanceReadResult")
	}
}

func TestReadFromUnblocksOnCloseWhileEnhancedWorkerRunning(t *testing.T) {
	mock := newMockEnhancePacketConn(1)
	epc := NewEnhancePacketConn(mock)

	require.NoError(t, epc.SetReadDeadline(time.Now().Add(15*time.Millisecond)))
	_, _, _, err := epc.WaitReadFrom()
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	// Clear deadline so ReadFrom waits for the token while enhanced worker is still blocked.
	require.NoError(t, epc.SetReadDeadline(time.Time{}))
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, _, err := epc.ReadFrom(buf)
		errCh <- err
	}()

	time.Sleep(15 * time.Millisecond)
	require.NoError(t, epc.Close())

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(time.Second):
		t.Fatal("ReadFrom hung after Close while enhanced worker exited")
	}
}

func BenchmarkEnhancePacketConnArmedWaitReadFrom(b *testing.B) {
	mock := newMockEnhancePacketConn(1)
	epc := NewEnhancePacketConn(mock)
	defer epc.Close()
	if err := epc.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
		b.Fatal(err)
	}
	payload := []byte("benchmark-datagram")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mock.ch <- payload
		_, put, _, err := epc.WaitReadFrom()
		if err != nil {
			b.Fatal(err)
		}
		if put != nil {
			put()
		}
	}
}
