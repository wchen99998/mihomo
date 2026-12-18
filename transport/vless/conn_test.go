package vless

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
)

type captureConn struct {
	writes [][]byte
	read   bytes.Buffer
}

func (c *captureConn) Read(p []byte) (int, error) {
	if c.read.Len() == 0 {
		return 0, io.EOF
	}
	return c.read.Read(p)
}
func (c *captureConn) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	c.writes = append(c.writes, cp)
	return len(p), nil
}
func (c *captureConn) Close() error                       { return nil }
func (c *captureConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(t time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(t time.Time) error { return nil }

func TestVLESSWriteBufferReleasesFirstBuffer(t *testing.T) {
	client, err := NewClient("00000000-0000-0000-0000-000000000001", &Addons{Flow: ""})
	if err != nil {
		t.Fatalf("NewClient error: %v", err)
	}
	raw := &captureConn{}
	c, err := client.StreamConn(raw, &DstAddr{
		AddrType: AtypIPv4,
		Addr:     []byte{1, 2, 3, 4},
		Port:     443,
	})
	if err != nil {
		t.Fatalf("StreamConn error: %v", err)
	}
	ec := c.(N.ExtendedConn)

	b := buf.NewPacket()
	_, _ = b.Write([]byte("payload"))
	if err := ec.WriteBuffer(b); err != nil {
		t.Fatalf("WriteBuffer error: %v", err)
	}
	if b.Cap() != 0 {
		t.Fatalf("expected first-write buffer to be released (Cap==0), got Cap=%d Len=%d", b.Cap(), b.Len())
	}
	if len(raw.writes) != 1 || !bytes.HasSuffix(raw.writes[0], []byte("payload")) {
		t.Fatalf("unexpected wire payload: %v", raw.writes)
	}

	// Verify front-headroom zero-copy prepend matches wire format and releases buffer
	rawHeadroom := &captureConn{}
	c2, err := client.StreamConn(rawHeadroom, &DstAddr{
		AddrType: AtypIPv4,
		Addr:     []byte{1, 2, 3, 4},
		Port:     443,
	})
	if err != nil {
		t.Fatalf("StreamConn error: %v", err)
	}
	ec2 := c2.(N.ExtendedConn)
	b2 := buf.NewPacket()
	b2.Resize(64, 0)
	_, _ = b2.Write([]byte("payload"))
	if err := ec2.WriteBuffer(b2); err != nil {
		t.Fatalf("WriteBuffer headroom error: %v", err)
	}
	if b2.Cap() != 0 {
		t.Fatalf("expected headroom buffer to be released (Cap==0), got Cap=%d", b2.Cap())
	}
	if len(rawHeadroom.writes) != 1 || !bytes.Equal(rawHeadroom.writes[0], raw.writes[0]) {
		t.Fatalf("headroom wire bytes differ from fallback")
	}

	// Verify recvResponse propagates truncated addon io.CopyN error
	rawTrunc := &captureConn{}
	rawTrunc.read.Write([]byte{Version, 10, 1, 2}) // claims 10 addon bytes, only 2 present
	c3, err := client.StreamConn(rawTrunc, &DstAddr{AddrType: AtypIPv4, Addr: []byte{1, 2, 3, 4}, Port: 443})
	if err != nil {
		t.Fatalf("StreamConn error: %v", err)
	}
	if _, err := c3.Read(make([]byte, 8)); err == nil {
		t.Fatalf("expected error on truncated VLESS response addons, got nil")
	}
}

type headroomCaptureConn struct {
	captureConn
	headroom int
	usedWB   int
}

func (c *headroomCaptureConn) FrontHeadroom() int { return c.headroom }
func (c *headroomCaptureConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	hdr := buffer.ExtendHeader(c.headroom) // will panic if Start() < c.headroom (like gun.Conn / ws)
	for i := range hdr {
		hdr[i] = 0x55
	}
	c.usedWB++
	_, err := c.Write(buffer.Bytes())
	return err
}

func TestVLESSWriteBufferOverDownstreamHeadroomAndConcurrentRace(t *testing.T) {
	client, err := NewClient("00000000-0000-0000-0000-000000000001", nil)
	if err != nil {
		t.Fatalf("NewClient error: %v", err)
	}
	dst := &DstAddr{AddrType: AtypIPv4, Addr: []byte{1, 2, 3, 4}, Port: 443} // headerLen == 26

	// Start() == 26 (enough for VLESS alone, NOT enough for VLESS + downstream 16B headroom): must not panic!
	down1 := &headroomCaptureConn{headroom: 16}
	c1, err := client.StreamConn(down1, dst)
	if err != nil {
		t.Fatalf("StreamConn error: %v", err)
	}
	b1 := buf.NewPacket()
	b1.Resize(26, 0)
	_, _ = b1.Write([]byte("hello"))
	if err := c1.(N.ExtendedConn).WriteBuffer(b1); err != nil {
		t.Fatalf("WriteBuffer with insufficient downstream headroom failed: %v", err)
	}
	if b1.Cap() != 0 {
		t.Fatalf("expected fallback buffer released, got Cap=%d", b1.Cap())
	}
	if down1.usedWB != 0 || len(down1.writes) != 1 {
		t.Fatalf("expected Write fallback (usedWB=0, writes=1), got usedWB=%d writes=%d", down1.usedWB, len(down1.writes))
	}

	// Start() == 64 (enough for VLESS 26B + downstream 16B): zero-copy WriteBuffer succeeds!
	down2 := &headroomCaptureConn{headroom: 16}
	c2, err := client.StreamConn(down2, dst)
	if err != nil {
		t.Fatalf("StreamConn error: %v", err)
	}
	b2 := buf.NewPacket()
	b2.Resize(64, 0)
	_, _ = b2.Write([]byte("hello"))
	if err := c2.(N.ExtendedConn).WriteBuffer(b2); err != nil {
		t.Fatalf("WriteBuffer with full headroom failed: %v", err)
	}
	if b2.Cap() != 0 {
		t.Fatalf("expected buffer released, got Cap=%d", b2.Cap())
	}
	if down2.usedWB != 1 || len(down2.writes) != 1 {
		t.Fatalf("expected zero-copy WriteBuffer (usedWB=1, writes=1), got usedWB=%d writes=%d", down2.usedWB, len(down2.writes))
	}

	// Concurrent first writes must not race on vc.sent
	rawRace := &captureConn{}
	var writeMu sync.Mutex
	safeRaw := &syncCaptureConn{captureConn: rawRace, mu: &writeMu}
	c3, err := client.StreamConn(safeRaw, dst)
	if err != nil {
		t.Fatalf("StreamConn error: %v", err)
	}
	ec3 := c3.(N.ExtendedConn)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_, _ = ec3.Write([]byte("data"))
			} else {
				bb := buf.NewPacket()
				_, _ = bb.Write([]byte("data"))
				_ = ec3.WriteBuffer(bb)
			}
		}(i)
	}
	wg.Wait()
}

type syncCaptureConn struct {
	*captureConn
	mu *sync.Mutex
}

func (s *syncCaptureConn) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.captureConn.Write(p)
}

func TestVLESSPacketConnCoalescedWriteAndWaitRead(t *testing.T) {
	raw := &captureConn{}
	rAddr := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	pc := &PacketConn{Conn: raw, rAddr: rAddr}

	payload := []byte("vless-udp-packet")
	n, err := pc.WriteTo(payload, rAddr)
	if err != nil {
		t.Fatalf("WriteTo error: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("WriteTo n=%d, want %d", n, len(payload))
	}
	if len(raw.writes) != 1 {
		t.Fatalf("expected 1 coalesced Write call, got %d", len(raw.writes))
	}

	// Feed back and verify WaitReadFrom + ReadFrom
	raw.read.Write(raw.writes[0])
	raw.read.Write(raw.writes[0])

	data, put, addr, err := pc.WaitReadFrom()
	if err != nil {
		t.Fatalf("WaitReadFrom error: %v", err)
	}
	if !bytes.Equal(data, payload) || addr != rAddr {
		t.Fatalf("WaitReadFrom got (%q, %v), want (%q, %v)", data, addr, payload, rAddr)
	}
	if put != nil {
		put()
	}

	out := make([]byte, 64)
	rn, addr2, err := pc.ReadFrom(out)
	if err != nil {
		t.Fatalf("ReadFrom error: %v", err)
	}
	if !bytes.Equal(out[:rn], payload) || addr2 != rAddr {
		t.Fatalf("ReadFrom got (%q, %v), want (%q, %v)", out[:rn], addr2, payload, rAddr)
	}
}
