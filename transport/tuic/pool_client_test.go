package tuic

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/quic-go"
)

func TestPoolClientCloseAndRejectAfterClose(t *testing.T) {
	var dials atomic.Int32
	p := NewPoolClientV5(&ClientOptionV5{MaxOpenStreams: 10}, func(ctx context.Context) (*quic.Conn, error) {
		dials.Add(1)
		return nil, errors.New("dial disabled")
	})

	// Race Close() against concurrent getClient / DialContext calls
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = p.DialContext(context.Background(), &C.Metadata{})
		}()
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	wg.Wait()

	dialsAfterClose := dials.Load()
	// Second Close is idempotent
	if err := p.Close(); err != nil {
		t.Fatalf("second Close error: %v", err)
	}
	if _, err := p.DialContext(context.Background(), &C.Metadata{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("DialContext after Close: got %v, want net.ErrClosed", err)
	}
	if _, err := p.ListenPacket(context.Background(), &C.Metadata{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ListenPacket after Close: got %v, want net.ErrClosed", err)
	}
	if dials.Load() != dialsAfterClose {
		t.Fatalf("expected 0 new dials after Close, got +%d", dials.Load()-dialsAfterClose)
	}

	// Direct v5 client must also reject DialContext/ListenPacket after Close without dialing
	var directDials atomic.Int32
	c5 := NewClientV5(&ClientOptionV5{MaxOpenStreams: 10}, false, func(ctx context.Context) (*quic.Conn, error) {
		directDials.Add(1)
		return nil, errors.New("should not dial")
	})
	c5.Close()
	if _, err := c5.DialContext(context.Background(), &C.Metadata{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("v5 DialContext after Close: got %v, want net.ErrClosed", err)
	}
	if _, err := c5.ListenPacket(context.Background(), &C.Metadata{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("v5 ListenPacket after Close: got %v, want net.ErrClosed", err)
	}
	if directDials.Load() != 0 {
		t.Fatalf("expected 0 dials on closed v5 client, got %d", directDials.Load())
	}
}
