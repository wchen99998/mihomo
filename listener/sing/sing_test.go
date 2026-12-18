package sing

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/sing/common/auth"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
)

type captureTunnel struct {
	mu       sync.Mutex
	packets  []C.UDPPacket
	metadata []*C.Metadata
}

func (c *captureTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {}
func (c *captureTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	c.mu.Lock()
	c.packets = append(c.packets, packet)
	c.metadata = append(c.metadata, metadata)
	c.mu.Unlock()
}
func (c *captureTunnel) NatTable() C.NatTable { return nil }

type noopUDPTunnel struct{}

func (noopUDPTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {}
func (noopUDPTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	packet.Drop()
}
func (noopUDPTunnel) NatTable() C.NatTable { return nil }

type stubPacketWriter struct {
	mu      sync.Mutex
	writes  int
	inAddr  net.Addr
	lastDst M.Socksaddr
}

func (w *stubPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	w.mu.Lock()
	w.writes++
	w.lastDst = destination
	w.mu.Unlock()
	buffer.Release()
	return nil
}

func (w *stubPacketWriter) LocalAddr() net.Addr { return w.inAddr }

type stubPacketConn struct {
	stubPacketWriter
	pkts []struct {
		data []byte
		dst  M.Socksaddr
	}
	idx int
}

func (c *stubPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if c.idx >= len(c.pkts) {
		return M.Socksaddr{}, io.EOF
	}
	p := c.pkts[c.idx]
	c.idx++
	_, _ = buffer.Write(p.data)
	return p.dst, nil
}
func (c *stubPacketConn) Close() error                       { return nil }
func (c *stubPacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *stubPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *stubPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestNewPacketMetadataAndWriteBack(t *testing.T) {
	tun := &captureTunnel{}
	h, err := NewListenerHandler(ListenerConfig{
		Tunnel:    tun,
		Type:      C.TUN,
		Additions: []inbound.Addition{inbound.WithInName("TEST-TUN")},
	})
	if err != nil {
		t.Fatal(err)
	}

	writer := &stubPacketWriter{inAddr: &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 1234}}
	src := M.SocksaddrFrom(netip.MustParseAddr("198.18.0.2"), 45678)
	dst := M.SocksaddrFrom(netip.MustParseAddr("8.8.8.8"), 53)
	b := buf.NewPacket()
	_, _ = b.Write([]byte("ping"))

	ctx := WithAdditions(context.Background(), inbound.WithSpecialProxy("DIRECT"))
	h.NewPacket(ctx, src.AddrPort(), b, M.Metadata{Source: src, Destination: dst}, func(network.PacketConn) network.PacketWriter {
		return writer
	})

	if len(tun.metadata) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(tun.metadata))
	}
	m := tun.metadata[0]
	if m.SrcIP != src.Addr || m.SrcPort != 45678 || m.DstIP != dst.Addr || m.DstPort != 53 {
		t.Fatalf("unexpected src/dst metadata: %+v", m)
	}
	if m.InIP != netip.MustParseAddr("198.18.0.1") || m.InPort != 1234 {
		t.Fatalf("unexpected in metadata: %+v", m)
	}
	if m.InName != "TEST-TUN" || m.SpecialProxy != "DIRECT" {
		t.Fatalf("unexpected additions: %+v", m)
	}
	if m.RawSrcAddr == nil || m.RawDstAddr == nil {
		t.Fatalf("expected RawSrcAddr and RawDstAddr to be set")
	}

	pkt := tun.packets[0]
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := pkt.WriteBack([]byte("pong"), &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}); err != nil {
				t.Errorf("WriteBack failed: %v", err)
			}
		}()
	}
	wg.Wait()
	pkt.Drop()

	if writer.writes != 4 {
		t.Fatalf("expected 4 writes, got %d", writer.writes)
	}
}

func TestNewPacketConnectionHoistedMetadata(t *testing.T) {
	tun := &captureTunnel{}
	h, err := NewListenerHandler(ListenerConfig{
		Tunnel:    tun,
		Type:      C.VMESS,
		Additions: []inbound.Addition{inbound.WithInName("TEST-VMESS")},
	})
	if err != nil {
		t.Fatal(err)
	}

	pc := &stubPacketConn{
		stubPacketWriter: stubPacketWriter{inAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10000}},
		pkts: []struct {
			data []byte
			dst  M.Socksaddr
		}{
			{data: []byte("one"), dst: M.SocksaddrFrom(netip.MustParseAddr("1.1.1.1"), 53)},
			{data: []byte("two"), dst: M.ParseSocksaddrHostPort("example.com", 443)},
		},
	}
	src := M.SocksaddrFrom(netip.MustParseAddr("10.0.0.2"), 33333)
	inOverride := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000}
	ctx := WithInAddr(auth.ContextWithUser(context.Background(), "alice"), inOverride)

	if err := h.NewPacketConnection(ctx, pc, M.Metadata{Source: src}); err != nil && err != io.EOF {
		t.Fatalf("NewPacketConnection failed: %v", err)
	}
	if len(tun.metadata) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(tun.metadata))
	}

	m0, m1 := tun.metadata[0], tun.metadata[1]
	if m0.SrcIP != src.Addr || m0.SrcPort != 33333 || m0.DstIP != netip.MustParseAddr("1.1.1.1") || m0.DstPort != 53 {
		t.Fatalf("unexpected m0: %+v", m0)
	}
	if m0.InIP != netip.MustParseAddr("127.0.0.1") || m0.InPort != 20000 || m0.InUser != "alice" || m0.InName != "TEST-VMESS" {
		t.Fatalf("unexpected m0 inbound fields: %+v", m0)
	}
	if m1.Host != "example.com" || m1.DstPort != 443 || m1.InUser != "alice" {
		t.Fatalf("unexpected m1: %+v", m1)
	}
	for _, p := range tun.packets {
		p.Drop()
	}
}

type badAddr struct{}

func (badAddr) Network() string { return "udp" }
func (badAddr) String() string  { return "not-an-addr" }

type rawFallbackAddr struct {
	raw   net.Addr
	outer netip.AddrPort
}

func (r rawFallbackAddr) Network() string          { return "udp" }
func (r rawFallbackAddr) String() string           { return r.outer.String() }
func (r rawFallbackAddr) RawAddr() net.Addr        { return r.raw }
func (r rawFallbackAddr) AddrPort() netip.AddrPort { return r.outer }

type invalidIPPortAddr struct {
	port uint16
}

func (a invalidIPPortAddr) Network() string          { return "udp" }
func (a invalidIPPortAddr) String() string           { return "invalid" }
func (a invalidIPPortAddr) AddrPort() netip.AddrPort { return netip.AddrPortFrom(netip.Addr{}, a.port) }

func TestParseInAddrRawAddrFallback(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  net.Addr
	}{
		{name: "unparseable_string", raw: badAddr{}},
		{name: "invalid_ip_nonzero_port", raw: invalidIPPortAddr{port: 80}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := rawFallbackAddr{
				raw:   tc.raw,
				outer: netip.MustParseAddrPort("127.0.0.1:7890"),
			}
			ip, port := parseInAddr(addr)
			if ip != netip.MustParseAddr("127.0.0.1") || port != 7890 {
				t.Fatalf("parseInAddr fallback got=(%v, %d) want=(127.0.0.1, 7890)", ip, port)
			}
		})
	}
}

func BenchmarkNewPacket(b *testing.B) {
	h, err := NewListenerHandler(ListenerConfig{
		Tunnel:    noopUDPTunnel{},
		Type:      C.TUN,
		Additions: []inbound.Addition{inbound.WithInName("BENCH-TUN")},
	})
	if err != nil {
		b.Fatal(err)
	}
	writer := &stubPacketWriter{}
	src := M.SocksaddrFrom(netip.MustParseAddr("198.18.0.2"), 45678)
	dst := M.SocksaddrFrom(netip.MustParseAddr("8.8.8.8"), 53)
	meta := M.Metadata{Source: src, Destination: dst}
	key := src.AddrPort()
	ctx := context.Background()
	initFn := func(network.PacketConn) network.PacketWriter { return writer }

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pktBuf := buf.NewPacket()
		h.NewPacket(ctx, key, pktBuf, meta, initFn)
	}
}
