package socks

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/socks5"
)

type capturePacketConn struct {
	lastBuf  []byte
	lastAddr net.Addr
}

func (c *capturePacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, nil }
func (c *capturePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.lastBuf = append(c.lastBuf[:0], p...)
	c.lastAddr = addr
	return len(p), nil
}
func (c *capturePacketConn) Close() error { return nil }
func (c *capturePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}
}
func (c *capturePacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *capturePacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *capturePacketConn) SetWriteDeadline(t time.Time) error { return nil }

type discardPacketConn struct{}

func (discardPacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, nil }
func (discardPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return len(p), nil
}
func (discardPacketConn) Close() error                       { return nil }
func (discardPacketConn) LocalAddr() net.Addr                { return nil }
func (discardPacketConn) SetDeadline(t time.Time) error      { return nil }
func (discardPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (discardPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestPacketWriteBack(t *testing.T) {
	clientAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
	payload := []byte("hello-socks5-udp-payload")

	t.Run("ipv4", func(t *testing.T) {
		pc := &capturePacketConn{}
		pkt := &packet{pc: pc, rAddr: clientAddr}
		src := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 443}
		n, err := pkt.WriteBack(payload, src)
		if err != nil {
			t.Fatalf("WriteBack ipv4 failed: %v", err)
		}
		want, err := socks5.EncodeUDPPacket(socks5.ParseAddrToSocksAddr(src), payload)
		if err != nil {
			t.Fatalf("EncodeUDPPacket failed: %v", err)
		}
		if n != len(want) || !bytes.Equal(pc.lastBuf, want) {
			t.Fatalf("mismatch: n=%d got=%x want=%x", n, pc.lastBuf, want)
		}
		if pc.lastAddr != clientAddr {
			t.Fatalf("wrong dst addr: %v", pc.lastAddr)
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		pc := &capturePacketConn{}
		pkt := &packet{pc: pc, rAddr: clientAddr}
		src := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 8443}
		n, err := pkt.WriteBack(payload, src)
		if err != nil {
			t.Fatalf("WriteBack ipv6 failed: %v", err)
		}
		want, err := socks5.EncodeUDPPacket(socks5.ParseAddrToSocksAddr(src), payload)
		if err != nil {
			t.Fatalf("EncodeUDPPacket failed: %v", err)
		}
		if n != len(want) || !bytes.Equal(pc.lastBuf, want) {
			t.Fatalf("mismatch: n=%d got=%x want=%x", n, pc.lastBuf, want)
		}
	})

	t.Run("nil_addr_error", func(t *testing.T) {
		pc := &capturePacketConn{}
		pkt := &packet{pc: pc, rAddr: clientAddr}
		_, err := pkt.WriteBack(payload, nil)
		_, wantErr := socks5.EncodeUDPPacket(nil, payload)
		if err == nil || err.Error() != wantErr.Error() {
			t.Fatalf("err=%v want=%v", err, wantErr)
		}
	})
}

func BenchmarkPacketWriteBack(b *testing.B) {
	pkt := &packet{
		pc:    discardPacketConn{},
		rAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321},
	}
	src := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	payload := make([]byte, 1200)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := pkt.WriteBack(payload, src); err != nil {
			b.Fatal(err)
		}
	}
}
