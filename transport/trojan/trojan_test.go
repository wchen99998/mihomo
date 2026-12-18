package trojan

import (
	"bytes"
	"net"
	"testing"
	"time"
)

type pipeBufConn struct {
	bytes.Buffer
}

func (*pipeBufConn) Close() error                       { return nil }
func (*pipeBufConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (*pipeBufConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (*pipeBufConn) SetDeadline(t time.Time) error      { return nil }
func (*pipeBufConn) SetReadDeadline(t time.Time) error  { return nil }
func (*pipeBufConn) SetWriteDeadline(t time.Time) error { return nil }

func TestTrojanPacketConnRightSizedWaitReadFrom(t *testing.T) {
	bufConn := &pipeBufConn{}
	pc := NewPacketConn(bufConn)
	dst := &net.UDPAddr{IP: net.IPv4(9, 9, 9, 9), Port: 53}
	payload := []byte("small-trojan-udp-payload")

	n, err := pc.WriteTo(payload, dst)
	if err != nil || n != len(payload) {
		t.Fatalf("WriteTo=(%d, %v), want (%d, nil)", n, err, len(payload))
	}

	data, put, addr, err := pc.WaitReadFrom()
	if err != nil {
		t.Fatalf("WaitReadFrom error: %v", err)
	}
	if !bytes.Equal(data, payload) || addr.String() != dst.String() {
		t.Fatalf("WaitReadFrom=(%q, %v), want (%q, %v)", data, addr, payload, dst)
	}
	if cap(data) >= 16384 {
		t.Fatalf("expected right-sized pool buffer (<16 KiB), got cap=%d", cap(data))
	}
	if put != nil {
		put()
	}
}
