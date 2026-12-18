package tproxy

import (
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

type stubLocalPC struct{}

func (stubLocalPC) ReadFrom(p []byte) (int, net.Addr, error)     { return 0, nil, nil }
func (stubLocalPC) WriteTo(p []byte, addr net.Addr) (int, error) { return len(p), nil }
func (stubLocalPC) Close() error                                 { return nil }
func (stubLocalPC) LocalAddr() net.Addr                          { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7893} }
func (stubLocalPC) SetDeadline(t time.Time) error                { return nil }
func (stubLocalPC) SetReadDeadline(t time.Time) error            { return nil }
func (stubLocalPC) SetWriteDeadline(t time.Time) error           { return nil }

type captureTProxyTunnel struct {
	pkt  C.UDPPacket
	meta *C.Metadata
}

func (c *captureTProxyTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {}
func (c *captureTProxyTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	c.pkt = packet
	c.meta = metadata
}
func (c *captureTProxyTunnel) NatTable() C.NatTable { return nil }

func TestPacketLocalAddrCached(t *testing.T) {
	tun := &captureTProxyTunnel{}
	lAddr := netip.MustParseAddrPort("192.168.1.10:54321")
	rAddr := netip.MustParseAddrPort("8.8.8.8:53")
	handlePacketConn(stubLocalPC{}, tun, []byte("abc"), lAddr, rAddr)

	if tun.pkt == nil || tun.meta == nil {
		t.Fatal("expected packet and metadata")
	}
	a1 := tun.pkt.LocalAddr()
	a2 := tun.pkt.LocalAddr()
	if a1 != a2 {
		t.Fatalf("expected cached pointer identity, got %p vs %p", a1, a2)
	}
	if tun.meta.SrcIP != lAddr.Addr() || tun.meta.SrcPort != lAddr.Port() {
		t.Fatalf("unexpected src metadata: %+v", tun.meta)
	}
	if tun.meta.DstIP != rAddr.Addr() || tun.meta.DstPort != rAddr.Port() {
		t.Fatalf("unexpected dst metadata: %+v", tun.meta)
	}
}

func BenchmarkPacketLocalAddrCached(b *testing.B) {
	lAddr := netip.MustParseAddrPort("192.168.1.10:54321")
	pkt := &packet{lAddr: lAddr, lUDPAddr: net.UDPAddrFromAddrPort(lAddr)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pkt.LocalAddr()
	}
}
