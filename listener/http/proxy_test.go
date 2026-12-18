package http

import (
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
)

type stubTunnel struct {
	mu    sync.Mutex
	conns []*C.Metadata
}

func (s *stubTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	s.mu.Lock()
	s.conns = append(s.conns, metadata)
	s.mu.Unlock()
	_ = conn.Close()
}

func (s *stubTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {}
func (s *stubTunnel) NatTable() C.NatTable                                     { return nil }

func TestHandleConnConnectVersionsAndNoAdditionsRace(t *testing.T) {
	cases := []struct {
		name string
		req  string
		want string
	}{
		{
			name: "http11",
			req:  "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			want: "HTTP/1.1 200 Connection established\r\n\r\n",
		},
		{
			name: "http10",
			req:  "CONNECT example.com:443 HTTP/1.0\r\nHost: example.com:443\r\n\r\n",
			want: "HTTP/1.0 200 Connection established\r\n\r\n",
		},
	}

	// Deliberately provide spare capacity on shared additions to catch races under -race.
	sharedAdditions := make([]inbound.Addition, 1, 4)
	sharedAdditions[0] = inbound.WithInName("TEST-HTTP")

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tun := &stubTunnel{}
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					clientConn, serverConn := net.Pipe()
					done := make(chan struct{})
					go func() {
						defer close(done)
						HandleConn(serverConn, tun, authStore.Nil, sharedAdditions...)
					}()
					if _, err := io.WriteString(clientConn, tc.req); err != nil {
						t.Errorf("write req failed: %v", err)
						_ = clientConn.Close()
						return
					}
					resp, err := io.ReadAll(clientConn)
					_ = clientConn.Close()
					if err != nil {
						t.Errorf("read resp failed: %v", err)
						return
					}
					if string(resp) != tc.want {
						t.Errorf("got %q want %q", string(resp), tc.want)
					}
					<-done
				}()
			}
			wg.Wait()
			if len(tun.conns) != 8 {
				t.Fatalf("expected 8 handled connections, got %d", len(tun.conns))
			}
			for _, m := range tun.conns {
				if m.Host != "example.com" || m.DstPort != 443 || m.InName != "TEST-HTTP" {
					t.Fatalf("unexpected metadata: %+v", m)
				}
			}
		})
	}
}

type noopTunnel struct{}

func (noopTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata)        { _ = conn.Close() }
func (noopTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {}
func (noopTunnel) NatTable() C.NatTable                                     { return nil }

type memConn struct {
	net.Conn
	r *strings.Reader
}

func (m *memConn) Read(p []byte) (int, error)  { return m.r.Read(p) }
func (m *memConn) Write(p []byte) (int, error) { return len(p), nil }
func (m *memConn) Close() error                { return nil }
func (m *memConn) LocalAddr() net.Addr         { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7890} }
func (m *memConn) RemoteAddr() net.Addr        { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000} }

func BenchmarkHandleConnConnect(b *testing.B) {
	req := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
	additions := []inbound.Addition{inbound.WithInName("BENCH-HTTP")}
	var tun noopTunnel

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := &memConn{r: strings.NewReader(req)}
		HandleConn(c, tun, authStore.Nil, additions...)
	}
}
