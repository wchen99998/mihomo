package v4

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/quic-go"
)

func TestTUICv4Domain255AndCloseRace(t *testing.T) {
	for _, n := range []byte{254, 255} {
		addr := Address{TYPE: AtypDomainName, ADDR: append([]byte{n}, bytes.Repeat([]byte("z"), int(n))...), PORT: 443}
		pkt := NewPacket(0x11223344, 4, addr, []byte("test"))
		var buf bytes.Buffer
		if err := pkt.WriteTo(&buf); err != nil {
			t.Fatalf("WriteTo(len=%d) error: %v", n, err)
		}
		raw := buf.Bytes()
		if assoc, ok := ParsePacketAssocID(raw); !ok || assoc != 0x11223344 {
			t.Fatalf("ParsePacketAssocID(len=%d)=(%#x, %v)", n, assoc, ok)
		}
		decoded, err := ReadPacket(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadPacket(len=%d) error: %v", n, err)
		}
		if len(decoded.ADDR.ADDR) != int(n)+1 {
			t.Fatalf("decoded addr len=%d, want %d", len(decoded.ADDR.ADDR), int(n)+1)
		}
	}

	var dials atomic.Int32
	c := NewClient(&ClientOption{MaxOpenStreams: 10}, false, func(ctx context.Context) (*quic.Conn, error) {
		dials.Add(1)
		return nil, errors.New("should not dial after close")
	})
	c.Close()
	if _, err := c.DialContext(context.Background(), &C.Metadata{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("DialContext after Close: got %v, want net.ErrClosed", err)
	}
	if _, err := c.ListenPacket(context.Background(), &C.Metadata{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ListenPacket after Close: got %v, want net.ErrClosed", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("expected 0 dials on closed v4 client, got %d", dials.Load())
	}
}
