package outbound

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
)

type testNativeDeadlinePacketConn struct {
	net.PacketConn
}

func (*testNativeDeadlinePacketConn) NeedAdditionalReadDeadline() bool { return false }

type testOpaquePacketConn struct {
	mu      sync.Mutex
	written [][]byte
	rx      [][]byte
	rAddr   net.Addr
}

func (c *testOpaquePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.rx) == 0 {
		return 0, nil, io.EOF
	}
	pkt := c.rx[0]
	c.rx = c.rx[1:]
	return copy(p, pkt), c.rAddr, nil
}

func (c *testOpaquePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]byte, len(p))
	copy(cp, p)
	c.written = append(c.written, cp)
	return len(p), nil
}

func (c *testOpaquePacketConn) Close() error { return nil }
func (c *testOpaquePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (c *testOpaquePacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *testOpaquePacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *testOpaquePacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestSocks5PacketConnBoundedDecodeAndPooledWriteTo(t *testing.T) {
	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}
	dst4 := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	dst6 := &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 443}
	payload := []byte("hello-socks5-udp")

	raw := &testOpaquePacketConn{rAddr: relayAddr}
	tcpClient, tcpServer := net.Pipe()
	defer tcpClient.Close()
	defer tcpServer.Close()

	spc := &socksPacketConn{
		EnhancePacketConn:  N.NewEnhancePacketConn(raw),
		rAddr:              relayAddr,
		tcpConn:            tcpClient,
		nativeReadDeadline: false,
	}

	if !spc.NeedAdditionalReadDeadline() {
		t.Fatalf("expected opaque socksPacketConn to require additional read deadline")
	}

	// Verify pooled WriteTo encodes valid SOCKS5 UDP frames for IPv4 and IPv6
	for _, dst := range []*net.UDPAddr{dst4, dst6} {
		n, err := spc.WriteTo(payload, dst)
		if err != nil {
			t.Fatalf("WriteTo(%v) error: %v", dst, err)
		}
		if n != len(payload) {
			t.Fatalf("WriteTo(%v) wrote %d, want %d", dst, n, len(payload))
		}
	}

	if len(raw.written) != 2 {
		t.Fatalf("expected 2 written packets, got %d", len(raw.written))
	}

	// Feed encoded packets back into rx and test ReadFrom with dirty 16 KiB buffer
	raw.rx = append(raw.rx, raw.written...)
	buf16k := make([]byte, pool.UDPBufferSize)
	for i := range buf16k {
		buf16k[i] = 0xAA // poison trailing bytes
	}

	n, from, err := spc.ReadFrom(buf16k)
	if err != nil {
		t.Fatalf("ReadFrom IPv4 error: %v", err)
	}
	if !bytes.Equal(buf16k[:n], payload) {
		t.Fatalf("ReadFrom IPv4 payload=%q, want %q", buf16k[:n], payload)
	}
	if from.String() != dst4.String() {
		t.Fatalf("ReadFrom IPv4 addr=%v, want %v", from, dst4)
	}
	// Trailing bytes past original frame must remain untouched (proves bounded copy!)
	if buf16k[len(raw.written[0])+100] != 0xAA {
		t.Fatalf("ReadFrom copied past received packet length")
	}

	// Verify WaitReadFrom decodes zero-copy for IPv6
	data, put, from6, err := spc.WaitReadFrom()
	if err != nil {
		t.Fatalf("WaitReadFrom IPv6 error: %v", err)
	}
	if !bytes.Equal(data, payload) {
		t.Fatalf("WaitReadFrom IPv6 payload=%q, want %q", data, payload)
	}
	if from6.String() != dst6.String() {
		t.Fatalf("WaitReadFrom IPv6 addr=%v, want %v", from6, dst6)
	}
	if put != nil {
		put()
	}

	// Verify truncated packet fails cleanly instead of reading stale tail bytes
	truncated := raw.written[0][:6] // ATYP IPv4 + only 2 bytes of IP
	raw.rx = append(raw.rx, truncated)
	if _, _, err := spc.ReadFrom(buf16k); err == nil {
		t.Fatalf("expected error on truncated SOCKS5 UDP packet, got nil")
	}

	// Verify native UDP socket opts into native read deadlines
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket error: %v", err)
	}
	defer udpPC.Close()
	if !hasNativeReadDeadline(udpPC) {
		t.Fatalf("expected *net.UDPConn to have native read deadline")
	}
	nativeSPC := &socksPacketConn{
		EnhancePacketConn:  N.NewEnhancePacketConn(udpPC),
		rAddr:              relayAddr,
		tcpConn:            tcpClient,
		nativeReadDeadline: hasNativeReadDeadline(udpPC),
	}
	if nativeSPC.NeedAdditionalReadDeadline() {
		t.Fatalf("expected *net.UDPConn-backed socksPacketConn to bypass deadline emulation")
	}

	// Verify WaitReadFrom calls rawPut even when underlying WaitReadFrom returns err != nil
	putCalled := false
	errPC := &errWithPutEnhancePacketConn{
		putFn: func() { putCalled = true },
	}
	errSPC := &socksPacketConn{
		EnhancePacketConn: errPC,
		rAddr:             relayAddr,
		tcpConn:           tcpClient,
	}
	if _, _, _, err := errSPC.WaitReadFrom(); err == nil {
		t.Fatalf("expected error from errWithPutEnhancePacketConn")
	}
	if !putCalled {
		t.Fatalf("expected WaitReadFrom to invoke rawPut on error")
	}
	_ = socks5.AtypIPv4
}

type errWithPutEnhancePacketConn struct {
	testOpaquePacketConn
	putFn func()
}

func (c *errWithPutEnhancePacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	return []byte{0, 0, 0}, c.putFn, nil, io.ErrUnexpectedEOF
}

func TestBaseDialOptionsImmutableAndLazyPacketConnID(t *testing.T) {
	base := NewBase(BaseOption{
		Name:        "test-base",
		Addr:        "127.0.0.1:8080",
		Interface:   "lo",
		RoutingMark: 42,
		TFO:         true,
		MPTCP:       true,
	})
	opts1 := base.DialOptions()
	if len(opts1) != 4 {
		t.Fatalf("expected 4 dial options, got %d", len(opts1))
	}
	if cap(opts1) != len(opts1) {
		t.Fatalf("expected cap(opts) == len(opts) (%d), got %d", len(opts1), cap(opts1))
	}
	// Appending to returned slice must not affect subsequent calls
	_ = append(opts1, dialer.WithTFO(false))
	opts2 := base.DialOptions()
	if len(opts2) != 4 {
		t.Fatalf("expected cached slice unchanged, got len %d", len(opts2))
	}

	// Verify lazy connID is race-safe and stable across concurrent LocalAddr calls
	raw := &testNativeDeadlinePacketConn{PacketConn: &testOpaquePacketConn{}}
	cpc := NewPacketConn(raw, base)
	// Confirm native deadline opt-in skipped deadline wrapper
	if cpc.(*packetConn).EnhancePacketConn != N.NewEnhancePacketConn(raw) {
		// EnhancePacketConn wraps raw; ensure it is NOT wrapped in deadline.EnhancePacketConn
		if _, isWrapped := cpc.(*packetConn).EnhancePacketConn.(interface{ NeedAdditionalReadDeadline() bool }); isWrapped {
			// deadline.NetPacketConn implements NeedAdditionalReadDeadline, whereas plain enhancePacketConn does not
			t.Fatalf("expected NewPacketConn to skip deadline wrapper for native-deadline PacketConn")
		}
	}

	var wg sync.WaitGroup
	addrs := make([]string, 16)
	for i := range addrs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			addrs[idx] = cpc.LocalAddr().String()
		}(i)
	}
	wg.Wait()
	for i := 1; i < len(addrs); i++ {
		if addrs[i] == "" || addrs[i] != addrs[0] {
			t.Fatalf("expected stable LocalAddr across goroutines, got %q vs %q", addrs[i], addrs[0])
		}
	}
}

func TestHttpConnectHandshakePrecomputedHeaders(t *testing.T) {
	proxy, err := NewHttp(HttpOption{
		Name:     "http-test",
		Server:   "127.0.0.1",
		Port:     8080,
		UserName: "alice",
		Password: "secret",
		Headers: map[string]string{
			"X-Custom":            "val1",
			"User-Agent":          "CustomUA/1.0",
			"Proxy-Authorization": "should-be-overridden",
		},
	})
	if err != nil {
		t.Fatalf("NewHttp error: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	var reqBuf bytes.Buffer
	done := make(chan error, 1)
	go func() {
		br := bufio.NewReader(serverConn)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				done <- err
				return
			}
			reqBuf.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		// Write 200 OK plus immediate target trailing bytes
		_, err := serverConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nTRAILING"))
		done <- err
	}()

	md := &C.Metadata{
		Host:    "example.com",
		DstPort: 443,
		DstIP:   netip.MustParseAddr("93.184.216.34"),
	}
	conn, err := proxy.StreamConnContext(context.Background(), clientConn, md)
	if err != nil {
		t.Fatalf("StreamConnContext error: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("server error: %v", err)
	}

	reqStr := reqBuf.String()
	wantAuth := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	for _, want := range []string{
		"CONNECT example.com:443 HTTP/1.1\r\n",
		"Host: example.com:443\r\n",
		"User-Agent: CustomUA/1.0\r\n",
		"X-Custom: val1\r\n",
		wantAuth + "\r\n",
	} {
		if !strings.Contains(reqStr, want) {
			t.Fatalf("CONNECT request missing %q:\n%s", want, reqStr)
		}
	}

	got := make([]byte, 8)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read trailing bytes error: %v", err)
	}
	if string(got) != "TRAILING" {
		t.Fatalf("got trailing %q, want TRAILING", string(got))
	}
}
