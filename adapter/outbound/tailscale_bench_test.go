//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/tailscale/client/local"
	"github.com/metacubex/tailscale/control/controlclient"
	"github.com/metacubex/tailscale/derp/derpserver"
	"github.com/metacubex/tailscale/ipn/ipnauth"
	"github.com/metacubex/tailscale/ipn/ipnlocal"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/ipn/localapi"
	"github.com/metacubex/tailscale/ipn/store/mem"
	tsdns "github.com/metacubex/tailscale/net/dns"
	"github.com/metacubex/tailscale/net/memnet"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/net/tsdial"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsd"
	"github.com/metacubex/tailscale/tsnet"
	"github.com/metacubex/tailscale/tstest/integration/testcontrol"
	"github.com/metacubex/tailscale/types/dnstype"
	"github.com/metacubex/tailscale/types/key"
	"github.com/metacubex/tailscale/types/logger"
	"github.com/metacubex/tailscale/types/logid"
	"github.com/metacubex/tailscale/types/netmap"
	"github.com/metacubex/tailscale/util/dnsname"
	"github.com/metacubex/tailscale/util/eventbus"
	"github.com/metacubex/tailscale/wgengine"
	"github.com/metacubex/tailscale/wgengine/filter"
	"github.com/metacubex/tailscale/wgengine/netstack"
	"github.com/metacubex/tailscale/wgengine/router"
	"github.com/metacubex/tailscale/wgengine/wgcfg"
	D "github.com/miekg/dns"
)

// ---------------------------------------------------------------------------
// Tier-2: In-Process 2-Engine Loopback Harness (apples-to-apples data-plane)
// ---------------------------------------------------------------------------

type benchDummyProxy struct {
	*Base
}

func newBenchDummyProxy() ProxyAdapter {
	return &benchDummyProxy{
		Base: NewBase(BaseOption{
			Name: "ts-bench",
			Addr: "tailscale",
			Type: C.Tailscale,
			UDP:  true,
		}),
	}
}

func (b *benchDummyProxy) DialOptions() []dialer.Option { return nil }
func (b *benchDummyProxy) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	return nil
}

type benchLoopbackNode struct {
	sys     *tsd.System
	bus     *eventbus.Bus
	netMon  *netmon.Monitor
	dialer  *tsdial.Dialer
	eng     wgengine.Engine
	ns      *netstack.Impl
	privKey key.NodePrivate
	ip      netip.Addr
}

func newBenchLoopbackNode(tb testing.TB, ip netip.Addr) *benchLoopbackNode {
	tb.Helper()
	logf := logger.Discard
	bus := eventbus.NewWithOptions(eventbus.BusOptions{Logf: logf})
	sys := tsd.NewSystemWithBus(bus)
	nm, err := netmon.New(bus, logf)
	if err != nil {
		tb.Fatalf("netmon.New: %v", err)
	}
	sys.Set(nm)
	d := &tsdial.Dialer{Logf: logf}
	d.SystemPacketListener = func(ctx context.Context, network, address string) (net.PacketConn, error) {
		return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
	}
	d.SetBus(bus)
	sys.Set(d)

	eng, err := wgengine.NewUserspaceEngine(logf, wgengine.Config{
		EventBus:      bus,
		NetMon:        nm,
		Dialer:        d,
		SetSubsystem:  sys.Set,
		ControlKnobs:  sys.ControlKnobs(),
		HealthTracker: sys.HealthTracker.Get(),
		Metrics:       sys.UserMetricsRegistry(),
	})
	if err != nil {
		tb.Fatalf("NewUserspaceEngine: %v", err)
	}
	sys.Set(eng)

	ns, err := netstack.Create(logf, sys.Tun.Get(), eng, sys.MagicSock.Get(), d, nil, sys.ProxyMapper())
	if err != nil {
		eng.Close()
		tb.Fatalf("netstack.Create: %v", err)
	}
	sys.Tun.Get().Start()
	sys.Set(ns)
	ns.ProcessLocalIPs = true
	ns.ProcessSubnets = true
	if err := ns.Start(nil); err != nil {
		ns.Close()
		eng.Close()
		tb.Fatalf("ns.Start: %v", err)
	}

	return &benchLoopbackNode{
		sys:     sys,
		bus:     bus,
		netMon:  nm,
		dialer:  d,
		eng:     eng,
		ns:      ns,
		privKey: key.NewNode(),
		ip:      ip,
	}
}

func (n *benchLoopbackNode) close() {
	n.ns.Close()
	n.eng.Close()
	n.dialer.Close()
	n.netMon.Close()
	n.bus.Close()
}

type benchLoopbackPair struct {
	a *benchLoopbackNode
	b *benchLoopbackNode
}

func newBenchLoopbackPair(tb testing.TB) *benchLoopbackPair {
	tb.Helper()
	a := newBenchLoopbackNode(tb, netip.MustParseAddr("100.64.0.1"))
	b := newBenchLoopbackNode(tb, netip.MustParseAddr("100.64.0.2"))

	wireNode := func(self, peer *benchLoopbackNode, selfID, peerID tailcfg.NodeID) {
		selfPrefix := netip.PrefixFrom(self.ip, 32)
		peerPrefix := netip.PrefixFrom(peer.ip, 32)
		peerPub := peer.privKey.Public()
		selfPub := self.privKey.Public()

		selfNode := (&tailcfg.Node{
			ID:         selfID,
			StableID:   tailcfg.StableNodeID(fmt.Sprintf("n%d", selfID)),
			Name:       fmt.Sprintf("node%d.tailnet.ts.net.", selfID),
			Hostinfo:   (&tailcfg.Hostinfo{Hostname: fmt.Sprintf("node%d", selfID)}).View(),
			Key:        selfPub,
			DiscoKey:   self.sys.MagicSock.Get().DiscoPublicKey(),
			Addresses:  []netip.Prefix{selfPrefix},
			AllowedIPs: []netip.Prefix{selfPrefix},
			Endpoints:  []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), self.sys.MagicSock.Get().LocalPort())},
		}).View()

		peerNode := (&tailcfg.Node{
			ID:         peerID,
			StableID:   tailcfg.StableNodeID(fmt.Sprintf("n%d", peerID)),
			Name:       fmt.Sprintf("node%d.tailnet.ts.net.", peerID),
			Hostinfo:   (&tailcfg.Hostinfo{Hostname: fmt.Sprintf("node%d", peerID)}).View(),
			Key:        peerPub,
			DiscoKey:   peer.sys.MagicSock.Get().DiscoPublicKey(),
			Addresses:  []netip.Prefix{peerPrefix},
			AllowedIPs: []netip.Prefix{peerPrefix},
			Endpoints:  []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), peer.sys.MagicSock.Get().LocalPort())},
		}).View()

		self.eng.SetFilter(filter.NewAllowAllForTest(logger.Discard))
		self.eng.SetSelfNode(selfNode)
		self.eng.SetPeerForIPFunc(func(dst netip.Addr) (wgengine.PeerForIP, bool) {
			if dst == peer.ip {
				return wgengine.PeerForIP{Node: peerNode, Route: peerPrefix}, true
			}
			if dst == self.ip {
				return wgengine.PeerForIP{Node: selfNode, Route: selfPrefix, IsSelf: true}, true
			}
			return wgengine.PeerForIP{}, false
		})
		self.eng.SetPeerByIPPacketFunc(func(dst netip.Addr) (key.NodePublic, bool) {
			if dst == peer.ip {
				return peerPub, true
			}
			return key.NodePublic{}, false
		})
		self.eng.SetPeerConfigFunc(func(pk key.NodePublic) (wgcfg.PeerConfig, bool) {
			if pk == peerPub {
				return wgcfg.PeerConfig{AllowedIPs: []netip.Prefix{peerPrefix}}, true
			}
			return wgcfg.PeerConfig{}, false
		})

		err := self.eng.Reconfig(
			&wgcfg.Config{
				PrivateKey: self.privKey,
				Addresses:  []netip.Prefix{selfPrefix},
			},
			&router.Config{
				LocalAddrs: []netip.Prefix{selfPrefix},
			},
			&tsdns.Config{},
		)
		if err != nil && !errors.Is(err, wgengine.ErrNoChanges) {
			tb.Fatalf("eng.Reconfig: %v", err)
		}
		self.sys.MagicSock.Get().SetNetworkMap(selfNode, []tailcfg.NodeView{peerNode})
		self.eng.SyncDevicePeer(peerPub)

		self.ns.UpdateNetstackIPs(&netmap.NetworkMap{
			SelfNode: selfNode,
			Peers:    []tailcfg.NodeView{peerNode},
		})
	}

	wireNode(a, b, 1, 2)
	wireNode(b, a, 2, 1)

	discoDone := make(chan *ipnstate.PingResult, 2)
	a.eng.Ping(b.ip, tailcfg.PingDisco, 0, func(r *ipnstate.PingResult) { discoDone <- r })
	b.eng.Ping(a.ip, tailcfg.PingDisco, 0, func(r *ipnstate.PingResult) { discoDone <- r })
	for i := 0; i < 2; i++ {
		select {
		case r := <-discoDone:
			if r.Err != "" {
				tb.Fatalf("disco ping warmup err: %s", r.Err)
			}
		case <-time.After(5 * time.Second):
			tb.Fatalf("disco ping warmup timed out")
		}
	}

	ln, err := b.ns.ListenTCP("tcp4", net.JoinHostPort(b.ip.String(), "0"))
	if err != nil {
		a.close()
		b.close()
		tb.Fatalf("warmup ListenTCP: %v", err)
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var buf [4]byte
		if _, err := io.ReadFull(c, buf[:]); err == nil {
			_, _ = c.Write(buf[:])
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dstAP := netip.MustParseAddrPort(ln.Addr().String())
	c, err := a.ns.DialContextTCPWithBind(ctx, a.ip, dstAP)
	if err != nil {
		ln.Close()
		a.close()
		b.close()
		tb.Fatalf("warmup DialContextTCPWithBind: %v", err)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		tb.Fatalf("warmup write: %v", err)
	}
	var pong [4]byte
	if _, err := io.ReadFull(c, pong[:]); err != nil {
		tb.Fatalf("warmup read: %v", err)
	}
	c.Close()
	ln.Close()

	return &benchLoopbackPair{a: a, b: b}
}

func (p *benchLoopbackPair) close() {
	p.a.close()
	p.b.close()
}

func wrapTailscalePacketConnForBench(raw net.PacketConn, proxy ProxyAdapter) C.PacketConn {
	var pc net.PacketConn = raw
	if gpc, ok := pc.(gonetPacketConn); ok {
		pc = &deadlineCoalescingPacketConn{gonetPacketConn: gpc}
	}
	return NewPacketConn(pc, proxy)
}

func BenchmarkTailscale_Loopback_TCP_Throughput_SingleStream_32K(b *testing.B) {
	pair := newBenchLoopbackPair(b)
	defer pair.close()
	proxy := newBenchDummyProxy()

	ln, err := pair.b.ns.ListenTCP("tcp4", net.JoinHostPort(pair.b.ip.String(), "0"))
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	const chunkSize = 32 * 1024
	chunk := make([]byte, chunkSize)
	for i := range chunk {
		chunk[i] = byte(i)
	}

	b.Run("Write", func(b *testing.B) {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}()

		raw, err := pair.a.ns.DialContextTCPWithBind(context.Background(), pair.a.ip, netip.MustParseAddrPort(ln.Addr().String()))
		if err != nil {
			b.Fatal(err)
		}
		conn := NewConn(raw, proxy)
		b.SetBytes(chunkSize)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := conn.Write(chunk); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		conn.Close()
		wg.Wait()
	})

	b.Run("Read", func(b *testing.B) {
		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			for {
				select {
				case <-done:
					return
				default:
				}
				if _, err := c.Write(chunk); err != nil {
					return
				}
			}
		}()

		raw, err := pair.a.ns.DialContextTCPWithBind(context.Background(), pair.a.ip, netip.MustParseAddrPort(ln.Addr().String()))
		if err != nil {
			b.Fatal(err)
		}
		conn := NewConn(raw, proxy)
		buf := make([]byte, chunkSize)
		b.SetBytes(chunkSize)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := io.ReadFull(conn, buf); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		close(done)
		conn.Close()
		wg.Wait()
	})

	b.Run("Relay_Bidirectional", func(b *testing.B) {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}()

		raw, err := pair.a.ns.DialContextTCPWithBind(context.Background(), pair.a.ip, netip.MustParseAddrPort(ln.Addr().String()))
		if err != nil {
			b.Fatal(err)
		}
		outConn := NewConn(raw, proxy)
		inLeft, inRight := N.Pipe()
		go N.Relay(inRight, outConn)

		b.SetBytes(chunkSize)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := inLeft.Write(chunk); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		inLeft.Close()
		outConn.Close()
		wg.Wait()
	})
}

func BenchmarkTailscale_Loopback_TCP_Throughput_8Streams_32K(b *testing.B) {
	pair := newBenchLoopbackPair(b)
	defer pair.close()
	proxy := newBenchDummyProxy()

	ln, err := pair.b.ns.ListenTCP("tcp4", net.JoinHostPort(pair.b.ip.String(), "0"))
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	const (
		streams   = 8
		chunkSize = 32 * 1024
	)
	chunk := make([]byte, chunkSize)

	var (
		srvWG    sync.WaitGroup
		srvMu    sync.Mutex
		srvConns []net.Conn
	)
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvMu.Lock()
			srvConns = append(srvConns, c)
			srvMu.Unlock()
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()

	conns := make([]C.Conn, streams)
	dst := netip.MustParseAddrPort(ln.Addr().String())
	for i := 0; i < streams; i++ {
		raw, err := pair.a.ns.DialContextTCPWithBind(context.Background(), pair.a.ip, dst)
		if err != nil {
			b.Fatal(err)
		}
		conns[i] = NewConn(raw, proxy)
	}

	b.SetBytes(chunkSize * streams)
	b.ReportAllocs()
	b.ResetTimer()
	var wg sync.WaitGroup
	wg.Add(streams)
	for s := 0; s < streams; s++ {
		c := conns[s]
		go func() {
			defer wg.Done()
			for i := 0; i < b.N; i++ {
				if _, err := c.Write(chunk); err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	b.StopTimer()
	for _, c := range conns {
		c.Close()
	}
	ln.Close()
	<-acceptDone
	srvMu.Lock()
	for _, c := range srvConns {
		_ = c.Close()
	}
	srvMu.Unlock()
	srvWG.Wait()
}

func BenchmarkTailscale_Loopback_TCP_PingPong_RTT(b *testing.B) {
	pair := newBenchLoopbackPair(b)
	defer pair.close()
	proxy := newBenchDummyProxy()

	ln, err := pair.b.ns.ListenTCP("tcp4", net.JoinHostPort(pair.b.ip.String(), "0"))
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var buf [64]byte
		for {
			n, err := c.Read(buf[:])
			if err != nil {
				return
			}
			if _, err := c.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	raw, err := pair.a.ns.DialContextTCPWithBind(context.Background(), pair.a.ip, netip.MustParseAddrPort(ln.Addr().String()))
	if err != nil {
		b.Fatal(err)
	}
	conn := NewConn(raw, proxy)
	defer conn.Close()

	var msg [64]byte
	var resp [64]byte
	samples := make([]time.Duration, 0, b.N)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		if _, err := conn.Write(msg[:]); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			b.Fatal(err)
		}
		samples = append(samples, time.Since(t0))
	}
	b.StopTimer()

	if len(samples) > 0 {
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		b.ReportMetric(float64(samples[len(samples)*50/100].Microseconds()), "p50_us")
		b.ReportMetric(float64(samples[len(samples)*95/100].Microseconds()), "p95_us")
		b.ReportMetric(float64(samples[len(samples)*99/100].Microseconds()), "p99_us")
	}
}

func benchmarkLoopbackUDPEchoAfter(b *testing.B, payloadSize int) {
	pair := newBenchLoopbackPair(b)
	defer pair.close()
	proxy := newBenchDummyProxy()

	srvPC, err := pair.b.ns.ListenPacket("udp4", net.JoinHostPort(pair.b.ip.String(), "0"))
	if err != nil {
		b.Fatal(err)
	}
	defer srvPC.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := srvPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = srvPC.WriteTo(buf[:n], from)
		}
	}()

	rawPC, err := pair.a.ns.ListenPacket("udp4", net.JoinHostPort(pair.a.ip.String(), "0"))
	if err != nil {
		b.Fatal(err)
	}
	pc := wrapTailscalePacketConnForBench(rawPC, proxy)
	defer pc.Close()

	dst := srvPC.LocalAddr().(*net.UDPAddr)
	payload := make([]byte, payloadSize)

	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := pc.WriteTo(payload, dst); err != nil {
		b.Fatal(err)
	}
	_, put, _, err := pc.WaitReadFrom()
	if err != nil {
		b.Fatal(err)
	}
	if put != nil {
		put()
	}

	const udpTimeout = 60 * time.Second
	b.SetBytes(int64(payloadSize * 2))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := pc.WriteTo(payload, dst); err != nil {
			b.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))
		_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))
		_, put, _, err := pc.WaitReadFrom()
		if err != nil {
			b.Fatal(err)
		}
		if put != nil {
			put()
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "rtt_pkts/s")
}

func BenchmarkTailscale_Loopback_UDP_Throughput_1200B(b *testing.B) {
	benchmarkLoopbackUDPEchoAfter(b, 1200)
}

func BenchmarkTailscale_Loopback_UDP_PPS_64B(b *testing.B) {
	benchmarkLoopbackUDPEchoAfter(b, 64)
}

func BenchmarkTailscale_Loopback_UDP_OneWay_1200B(b *testing.B) {
	pair := newBenchLoopbackPair(b)
	defer pair.close()
	proxy := newBenchDummyProxy()

	rawRecv, err := pair.b.ns.ListenPacket("udp4", net.JoinHostPort(pair.b.ip.String(), "0"))
	if err != nil {
		b.Fatal(err)
	}
	recvPC := wrapTailscalePacketConnForBench(rawRecv, proxy)
	defer recvPC.Close()

	sendPC, err := pair.a.ns.ListenPacket("udp4", net.JoinHostPort(pair.a.ip.String(), "0"))
	if err != nil {
		b.Fatal(err)
	}
	defer sendPC.Close()

	dst := rawRecv.LocalAddr().(*net.UDPAddr)
	payload := make([]byte, 1200)
	const udpTimeout = 60 * time.Second

	var received atomic.Int64
	done := make(chan struct{})
	var rxWG sync.WaitGroup
	rxWG.Add(1)
	go func() {
		defer rxWG.Done()
		for {
			_ = recvPC.SetReadDeadline(time.Now().Add(udpTimeout))
			_, put, _, err := recvPC.WaitReadFrom()
			if err != nil {
				return
			}
			if put != nil {
				put()
			}
			received.Add(1)
			select {
			case <-done:
				return
			default:
			}
		}
	}()

	b.SetBytes(1200)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sendPC.WriteTo(payload, dst); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	time.Sleep(20 * time.Millisecond)
	close(done)
	recvPC.Close()
	rxWG.Wait()

	rx := received.Load()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "tx_pps")
	b.ReportMetric(float64(rx)/b.Elapsed().Seconds(), "rx_pps")
	dropPct := 0.0
	if b.N > 0 {
		dropPct = 100.0 * float64(int64(b.N)-rx) / float64(b.N)
	}
	b.ReportMetric(dropPct, "drop_%")
}

func TestTailscale_Bench_UDP_BurstDropRate(t *testing.T) {
	pair := newBenchLoopbackPair(t)
	defer pair.close()

	recvPC, err := pair.b.ns.ListenPacket("udp4", net.JoinHostPort(pair.b.ip.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer recvPC.Close()

	sendPC, err := pair.a.ns.ListenPacket("udp4", net.JoinHostPort(pair.a.ip.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer sendPC.Close()

	dst := recvPC.LocalAddr().(*net.UDPAddr)
	const burstCount = 200
	const pktSize = 1200
	pkt := make([]byte, pktSize)

	for i := 0; i < burstCount; i++ {
		binary.BigEndian.PutUint32(pkt[:4], uint32(i))
		if _, err := sendPC.WriteTo(pkt, dst); err != nil {
			t.Fatalf("WriteTo %d: %v", i, err)
		}
	}

	time.Sleep(100 * time.Millisecond)

	buf := make([]byte, 2048)
	received := 0
	for {
		_ = recvPC.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _, err := recvPC.ReadFrom(buf)
		if err != nil {
			break
		}
		received++
	}
	dropped := burstCount - received
	dropPct := 100.0 * float64(dropped) / float64(burstCount)
	t.Logf("AFTER UDP burst (%d x %dB = %d KiB): received=%d dropped=%d (%.1f%% loss)",
		burstCount, pktSize, burstCount*pktSize/1024, received, dropped, dropPct)
	if received < burstCount {
		t.Logf("note: %d/%d dropped (may reflect unprivileged OS loopback rmem_default if < 234 KiB)", dropped, burstCount)
	}
}

func TestTailscale_Bench_UDP_IdleSessions_Footprint(t *testing.T) {
	pair := newBenchLoopbackPair(t)
	defer pair.close()
	proxy := newBenchDummyProxy()

	const numSessions = 500
	runtime.GC()
	runtime.GC()
	var mBefore runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	gBefore := runtime.NumGoroutine()

	pcs := make([]C.PacketConn, numSessions)
	var wg sync.WaitGroup
	for i := 0; i < numSessions; i++ {
		raw, err := pair.a.ns.ListenPacket("udp4", net.JoinHostPort(pair.a.ip.String(), "0"))
		if err != nil {
			t.Fatalf("ListenPacket %d: %v", i, err)
		}
		pc := wrapTailscalePacketConnForBench(raw, proxy)
		pcs[i] = pc
		wg.Add(1)
		go func(pc C.PacketConn) {
			defer wg.Done()
			_ = pc.SetReadDeadline(time.Now().Add(60 * time.Second))
			_, put, _, _ := pc.WaitReadFrom()
			if put != nil {
				put()
			}
		}(pc)
	}

	time.Sleep(150 * time.Millisecond)
	runtime.GC()
	runtime.GC()
	var mAfter runtime.MemStats
	runtime.ReadMemStats(&mAfter)
	gAfter := runtime.NumGoroutine()

	heapDeltaKB := int64(mAfter.HeapAlloc-mBefore.HeapAlloc) / 1024
	if mAfter.HeapAlloc < mBefore.HeapAlloc {
		heapDeltaKB = -int64(mBefore.HeapAlloc-mAfter.HeapAlloc) / 1024
	}
	t.Logf("AFTER FOOTPRINT (%d idle UDP sessions): goroutines=%+d (%d->%d), HeapAlloc=%+d KiB (%.1f KiB/session)",
		numSessions, gAfter-gBefore, gBefore, gAfter, heapDeltaKB, float64(heapDeltaKB)/float64(numSessions))

	for _, pc := range pcs {
		_ = pc.Close()
	}
	wg.Wait()
	if gAfter-gBefore > numSessions+32 {
		t.Fatalf("expected ~1 goroutine/session (got %+d for %d sessions); deadline emulation wrapper may still be active", gAfter-gBefore, numSessions)
	}
}

func BenchmarkTailscale_Logf_InfoLevel(b *testing.B) {
	prev := log.Level()
	log.SetLevel(log.INFO)
	defer log.SetLevel(prev)

	name := "ts-prod"
	// Exact closure from adapter/outbound/tailscale.go:815-820
	logf := func(format string, args ...any) {
		if !log.IsDebugEnabled() {
			return
		}
		log.Debugln("[Tailscale](%s) %s", name, fmt.Sprintf(format, args...))
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		logf("magicsock: disco: node %s d:%s sent ping tx=%x to %s", "[abcde]", "123456", uint64(i), "198.51.100.1:41641")
	}
}

func BenchmarkTailscale_Loopback_DNS_QueryDNSRaw(b *testing.B) {
	logf := logger.Discard
	bus := eventbus.NewWithOptions(eventbus.BusOptions{Logf: logf})
	defer bus.Close()
	sys := tsd.NewSystemWithBus(bus)
	nm, err := netmon.New(bus, logf)
	if err != nil {
		b.Fatal(err)
	}
	defer nm.Close()
	sys.Set(nm)
	d := &tsdial.Dialer{Logf: logf}
	d.SystemPacketListener = func(ctx context.Context, network, address string) (net.PacketConn, error) {
		return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
	}
	d.SetBus(bus)
	sys.Set(d)
	defer d.Close()

	eng, err := wgengine.NewUserspaceEngine(logf, wgengine.Config{
		EventBus:      bus,
		NetMon:        nm,
		Dialer:        d,
		SetSubsystem:  sys.Set,
		ControlKnobs:  sys.ControlKnobs(),
		HealthTracker: sys.HealthTracker.Get(),
		Metrics:       sys.UserMetricsRegistry(),
	})
	if err != nil {
		b.Fatal(err)
	}
	defer eng.Close()
	sys.Set(eng)
	sys.Set(new(mem.Store))

	lb, err := ipnlocal.NewLocalBackend(logf, logid.PublicID{}, sys, controlclient.LoginDefault)
	if err != nil {
		b.Fatal(err)
	}
	defer lb.Shutdown()

	dm := sys.DNSManager.Get()
	err = dm.Set(tsdns.Config{
		AcceptDNS: true,
		Routes: map[dnsname.FQDN][]*dnstype.Resolver{
			dnsname.FQDN("tailnet.ts.net."): nil,
		},
		Hosts: map[dnsname.FQDN][]netip.Addr{
			dnsname.FQDN("bench.tailnet.ts.net."): {netip.MustParseAddr("100.64.0.2")},
		},
	})
	if err != nil {
		b.Fatalf("dm.Set: %v", err)
	}

	lah := localapi.NewHandler(localapi.HandlerConfig{
		Actor:    ipnauth.Self,
		Backend:  lb,
		Logf:     logf,
		EventBus: bus,
	})
	lah.PermitWrite = true
	lah.PermitRead = true
	lal := memnet.Listen("local-tailscaled.sock:80")
	defer lal.Close()
	srv := &http.Server{Handler: lah}
	go func() { _ = srv.Serve(lal) }()
	defer srv.Close()
	lc := &local.Client{Dial: lal.Dial}

	queryMsg := new(D.Msg)
	queryMsg.SetQuestion("bench.tailnet.ts.net.", D.TypeA)
	from := netip.MustParseAddrPort("127.0.0.1:0")

	b.Run("LocalAPI_HTTP_JSON_Base64", func(b *testing.B) {
		ctx := context.Background()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			q := queryMsg.Question[0]
			resp, _, err := lc.QueryDNS(ctx, q.Name, D.TypeToString[q.Qtype])
			if err != nil {
				b.Fatal(err)
			}
			var out D.Msg
			if err := out.Unpack(resp); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "qps")
	})

	b.Run("Direct_QueryDNSRaw", func(b *testing.B) {
		ctx := context.Background()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			wire, err := queryMsg.Pack()
			if err != nil {
				b.Fatal(err)
			}
			resp, err := dm.Query(ctx, wire, "udp", from)
			if err != nil {
				b.Fatal(err)
			}
			var out D.Msg
			if err := out.Unpack(resp); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "qps")
	})
}

// ---------------------------------------------------------------------------
// Tier-1: Permanent Hermetic E2E outbound.Tailscale Benchmarks
// (testcontrol + derpserver + real outbound.NewTailscale, zero internet)
// ---------------------------------------------------------------------------

type benchLocalTailnet struct {
	control      *testcontrol.Server
	controlSrv   *httptest.Server
	derpSrv      *derpserver.Server
	derpHTTP     *httptest.Server
	peer         *tsnet.Server
	peerIP4      netip.Addr
	tcpEchoPorts []uint16
	tcpEcho      uint16
	tcpSink      uint16
	tcpSrc       uint16
	udpEcho      uint16
	tsOut        *Tailscale
}

func startBenchLocalTailnet(tb testing.TB) *benchLocalTailnet {
	tb.Helper()
	tb.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")

	prevLevel := log.Level()
	log.SetLevel(log.ERROR)
	tb.Cleanup(func() { log.SetLevel(prevLevel) })

	ds := derpserver.New(key.NewNode(), func(string, ...any) {})
	tb.Cleanup(func() { _ = ds.Close() })

	derpHTTP := httptest.NewTLSServer(derpserver.Handler(ds))
	tb.Cleanup(derpHTTP.Close)
	_, portStr, err := net.SplitHostPort(derpHTTP.Listener.Addr().String())
	if err != nil {
		tb.Fatal(err)
	}
	derpPort, err := strconv.Atoi(portStr)
	if err != nil {
		tb.Fatal(err)
	}

	ctrl := &testcontrol.Server{
		Logf:             func(string, ...any) {},
		AllOnline:        true,
		AllNodesSameUser: true,
		MagicDNSDomain:   "bench.ts.net",
		DNSConfig: &tailcfg.DNSConfig{
			Proxied: true,
			Domains: []string{"bench.ts.net"},
		},
		DERPMap: &tailcfg.DERPMap{
			Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
				1: {
					RegionID:   1,
					RegionCode: "bench",
					RegionName: "Bench Region",
					Nodes: []*tailcfg.DERPNode{{
						Name:             "1a",
						RegionID:         1,
						HostName:         "127.0.0.1",
						IPv4:             "127.0.0.1",
						DERPPort:         derpPort,
						STUNPort:         -1,
						InsecureForTests: true,
					}},
				},
			},
		},
	}
	ctrlSrv := httptest.NewServer(ctrl)
	tb.Cleanup(ctrlSrv.Close)

	peer := &tsnet.Server{
		Hostname:   "bench-peer",
		ControlURL: ctrlSrv.URL,
		Ephemeral:  true,
		Store:      new(mem.Store),
		Logf:       func(string, ...any) {},
		UserLogf:   func(string, ...any) {},
	}
	tb.Cleanup(func() { _ = peer.Close() })

	upCtx, upCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer upCancel()
	st, err := peer.Up(upCtx)
	if err != nil {
		tb.Fatalf("peer.Up: %v", err)
	}
	var peerIP4 netip.Addr
	for _, ip := range st.TailscaleIPs {
		if ip.Is4() {
			peerIP4 = ip
			break
		}
	}
	if !peerIP4.IsValid() {
		tb.Fatal("peer missing IPv4 address")
	}

	ctrl.AddDNSRecords(tailcfg.DNSRecord{
		Name:  "bench-peer.bench.ts.net.",
		Type:  "A",
		Value: peerIP4.String(),
	})

	listenTCP := func(handler func(net.Conn)) uint16 {
		ln, err := peer.Listen("tcp4", ":0")
		if err != nil {
			tb.Fatal(err)
		}
		tb.Cleanup(func() { _ = ln.Close() })
		_, ps, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			tb.Fatal(err)
		}
		p, err := strconv.Atoi(ps)
		if err != nil {
			tb.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					handler(conn)
				}(c)
			}
		}()
		return uint16(p)
	}

	tcpEchoPorts := make([]uint16, 8)
	for i := range tcpEchoPorts {
		tcpEchoPorts[i] = listenTCP(func(c net.Conn) { _, _ = io.Copy(c, c) })
	}
	tcpEcho := tcpEchoPorts[0]
	tcpSink := listenTCP(func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	srcChunk := make([]byte, 32*1024)
	tcpSrc := listenTCP(func(c net.Conn) {
		for {
			if _, err := c.Write(srcChunk); err != nil {
				return
			}
		}
	})

	udpPC, err := peer.ListenPacket("udp4", netip.AddrPortFrom(peerIP4, 0).String())
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = udpPC.Close() })
	_, udpPortStr, err := net.SplitHostPort(udpPC.LocalAddr().String())
	if err != nil {
		tb.Fatal(err)
	}
	udpPort, err := strconv.Atoi(udpPortStr)
	if err != nil {
		tb.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpPC.WriteTo(buf[:n], addr)
		}
	}()

	memStore := true
	tsOut, err := NewTailscale(TailscaleOption{
		Name:       "ts-bench-e2e",
		Hostname:   "mihomo-bench",
		ControlURL: ctrlSrv.URL,
		Ephemeral:  true,
		MemStore:   &memStore,
		UDP:        true,
	})
	if err != nil {
		tb.Fatalf("NewTailscale: %v", err)
	}
	tsOut.Activate()
	tb.Cleanup(func() { _ = tsOut.Close() })

	// Warm up control plane + WireGuard handshake.
	warmCtx, warmCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer warmCancel()
	c, err := tsOut.DialContext(warmCtx, &C.Metadata{
		NetWork: C.TCP,
		DstIP:   peerIP4,
		DstPort: tcpEcho,
	})
	if err != nil {
		tb.Fatalf("warmup DialContext: %v", err)
	}
	if _, err := c.Write([]byte("warm")); err != nil {
		tb.Fatalf("warmup write: %v", err)
	}
	var resp [4]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		tb.Fatalf("warmup read: %v", err)
	}
	_ = c.Close()

	return &benchLocalTailnet{
		control:      ctrl,
		controlSrv:   ctrlSrv,
		derpSrv:      ds,
		derpHTTP:     derpHTTP,
		peer:         peer,
		peerIP4:      peerIP4,
		tcpEchoPorts: tcpEchoPorts,
		tcpEcho:      tcpEcho,
		tcpSink:      tcpSink,
		tcpSrc:       tcpSrc,
		udpEcho:      uint16(udpPort),
		tsOut:        tsOut,
	}
}

func BenchmarkTailscaleE2E_TCP_Throughput_32K(b *testing.B) {
	tn := startBenchLocalTailnet(b)
	const chunkSize = 32 * 1024
	chunk := make([]byte, chunkSize)

	b.Run("Write", func(b *testing.B) {
		conn, err := tn.tsOut.DialContext(context.Background(), &C.Metadata{
			NetWork: C.TCP,
			DstIP:   tn.peerIP4,
			DstPort: tn.tcpSink,
		})
		if err != nil {
			b.Fatal(err)
		}
		defer conn.Close()
		b.SetBytes(chunkSize)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := conn.Write(chunk); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Read", func(b *testing.B) {
		conn, err := tn.tsOut.DialContext(context.Background(), &C.Metadata{
			NetWork: C.TCP,
			DstIP:   tn.peerIP4,
			DstPort: tn.tcpSrc,
		})
		if err != nil {
			b.Fatal(err)
		}
		defer conn.Close()
		buf := make([]byte, chunkSize)
		b.SetBytes(chunkSize)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := io.ReadFull(conn, buf); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Relay", func(b *testing.B) {
		outConn, err := tn.tsOut.DialContext(context.Background(), &C.Metadata{
			NetWork: C.TCP,
			DstIP:   tn.peerIP4,
			DstPort: tn.tcpSink,
		})
		if err != nil {
			b.Fatal(err)
		}
		inLeft, inRight := N.Pipe()
		go N.Relay(inRight, outConn)
		defer inLeft.Close()
		defer outConn.Close()

		b.SetBytes(chunkSize)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := inLeft.Write(chunk); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkTailscaleE2E_TCP_PingPong_RTT(b *testing.B) {
	tn := startBenchLocalTailnet(b)
	conn, err := tn.tsOut.DialContext(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		DstIP:   tn.peerIP4,
		DstPort: tn.tcpEcho,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()

	var msg, resp [64]byte
	samples := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		if _, err := conn.Write(msg[:]); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			b.Fatal(err)
		}
		samples = append(samples, time.Since(t0))
	}
	b.StopTimer()
	if len(samples) > 0 {
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		b.ReportMetric(float64(samples[len(samples)*50/100].Microseconds()), "p50_us")
		b.ReportMetric(float64(samples[len(samples)*95/100].Microseconds()), "p95_us")
		b.ReportMetric(float64(samples[len(samples)*99/100].Microseconds()), "p99_us")
	}
}

func BenchmarkTailscaleE2E_TCP_Dial(b *testing.B) {
	tn := startBenchLocalTailnet(b)

	b.Run("IP", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			meta := &C.Metadata{NetWork: C.TCP, DstIP: tn.peerIP4, DstPort: tn.tcpEchoPorts[i%len(tn.tcpEchoPorts)]}
			c, err := tn.tsOut.DialContext(context.Background(), meta)
			if err != nil {
				b.Fatal(err)
			}
			_ = c.Close()
		}
	})

	b.Run("MagicDNS", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			meta := &C.Metadata{NetWork: C.TCP, Host: "bench-peer.bench.ts.net", DstPort: tn.tcpEchoPorts[i%len(tn.tcpEchoPorts)]}
			c, err := tn.tsOut.DialContext(context.Background(), meta)
			if err != nil {
				b.Fatal(err)
			}
			_ = c.Close()
		}
	})
}

func benchmarkE2EUDPEcho(b *testing.B, payloadSize int) {
	tn := startBenchLocalTailnet(b)
	pc, err := tn.tsOut.ListenPacketContext(context.Background(), &C.Metadata{
		NetWork: C.UDP,
		DstIP:   tn.peerIP4,
		DstPort: tn.udpEcho,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()

	dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(tn.peerIP4, tn.udpEcho))
	payload := make([]byte, payloadSize)
	const udpTimeout = 60 * time.Second

	b.SetBytes(int64(payloadSize * 2))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := pc.WriteTo(payload, dst); err != nil {
			b.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))
		_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))
		_, put, _, err := pc.WaitReadFrom()
		if err != nil {
			b.Fatal(err)
		}
		if put != nil {
			put()
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "rtt_pkts/s")
}

func BenchmarkTailscaleE2E_UDP_Echo_1200B(b *testing.B) {
	benchmarkE2EUDPEcho(b, 1200)
}

func BenchmarkTailscaleE2E_UDP_Echo_64B(b *testing.B) {
	benchmarkE2EUDPEcho(b, 64)
}

func BenchmarkTailscaleE2E_DNS_ExchangeContext(b *testing.B) {
	tn := startBenchLocalTailnet(b)
	transport := tailscaleDNSTransport{tailscale: tn.tsOut}
	q := new(D.Msg)
	q.SetQuestion("bench-peer.bench.ts.net.", D.TypeA)

	// Sanity verify.
	resp, err := transport.ExchangeContext(context.Background(), q)
	if err != nil {
		b.Fatalf("DNS sanity failed: %v", err)
	}
	if resp == nil || len(resp.Answer) == 0 {
		b.Fatalf("DNS sanity returned empty response: %v", resp)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q.Id = uint16(i)
		resp, err := transport.ExchangeContext(context.Background(), q)
		if err != nil {
			b.Fatal(err)
		}
		if resp.Id != q.Id {
			b.Fatalf("txid mismatch: got %d want %d", resp.Id, q.Id)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "qps")
}

func BenchmarkTailscaleE2E_StartupToFirstByte(b *testing.B) {
	tn := startBenchLocalTailnet(b)
	memStore := true
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := NewTailscale(TailscaleOption{
			Name:       fmt.Sprintf("ts-cold-%d", i),
			Hostname:   fmt.Sprintf("cold-%d", i),
			ControlURL: tn.controlSrv.URL,
			Ephemeral:  true,
			MemStore:   &memStore,
			UDP:        true,
		})
		if err != nil {
			b.Fatal(err)
		}
		out.Activate()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		c, err := out.DialContext(ctx, &C.Metadata{
			NetWork: C.TCP,
			DstIP:   tn.peerIP4,
			DstPort: tn.tcpEcho,
		})
		cancel()
		if err != nil {
			_ = out.Close()
			b.Fatal(err)
		}
		if _, err := c.Write([]byte("hi")); err != nil {
			_ = c.Close()
			_ = out.Close()
			b.Fatal(err)
		}
		var buf [2]byte
		if _, err := io.ReadFull(c, buf[:]); err != nil {
			_ = c.Close()
			_ = out.Close()
			b.Fatal(err)
		}
		_ = c.Close()
		_ = out.Close()
	}
}
