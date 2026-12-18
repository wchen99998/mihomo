package anytls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/anytls/padding"
	"github.com/metacubex/mihomo/transport/vmess"

	M "github.com/metacubex/sing/common/metadata"
)

type pipeSingDialer struct {
	dialFn func() (net.Conn, error)
}

func (d pipeSingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.dialFn()
}
func (d pipeSingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func selfSignedTLSServer(t *testing.T, raw net.Conn) *tls.Conn {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
}

func TestAnyTLSHandshakePaddingBounds(t *testing.T) {
	t.Run("checkmark_clamps_to_zero", func(t *testing.T) {
		var closed atomic.Bool
		srvDone := make(chan []byte, 1)
		c := NewClient(context.Background(), ClientConfig{
			Password:     "pw",
			DisableReuse: true,
			Server:       M.ParseSocksaddrHostPort("localhost", 443),
			TLSConfig:    &vmess.TLSConfig{Host: "localhost", SkipCertVerify: true},
			Dialer: pipeSingDialer{dialFn: func() (net.Conn, error) {
				c1, c2 := net.Pipe()
				srv := selfSignedTLSServer(t, c2)
				go func() {
					defer srv.Close()
					defer closed.Store(true)
					if err := srv.Handshake(); err != nil {
						return
					}
					buf := make([]byte, 34)
					_, _ = io.ReadFull(srv, buf)
					srvDone <- buf
				}()
				return c1, nil
			}},
		})
		defer c.Close()

		// Scheme with 0=c produces padding.CheckMark (-1) for packet 0.
		if !padding.UpdatePaddingScheme([]byte("stop=2\n0=c"), &c.padding) {
			t.Fatal("failed to install checkmark scheme")
		}
		conn, err := c.createOutboundTLSConnection(context.Background())
		if err != nil {
			t.Fatalf("createOutboundTLSConnection error: %v", err)
		}
		_ = conn.Close()
		hdr := <-srvDone
		if got := binary.BigEndian.Uint16(hdr[32:34]); got != 0 {
			t.Fatalf("expected clamped padding length 0, got %d", got)
		}
	})

	t.Run("oversized_padding_rejected", func(t *testing.T) {
		c := NewClient(context.Background(), ClientConfig{
			Password:     "pw",
			DisableReuse: true,
			Server:       M.ParseSocksaddrHostPort("localhost", 443),
			TLSConfig:    &vmess.TLSConfig{Host: "localhost", SkipCertVerify: true},
			Dialer: pipeSingDialer{dialFn: func() (net.Conn, error) {
				c1, c2 := net.Pipe()
				srv := selfSignedTLSServer(t, c2)
				go func() {
					defer srv.Close()
					_ = srv.Handshake()
					_, _ = io.Copy(io.Discard, srv)
				}()
				return c1, nil
			}},
		})
		defer c.Close()

		if !padding.UpdatePaddingScheme([]byte("stop=2\n0=70000-70000"), &c.padding) {
			t.Fatal("failed to install oversized scheme")
		}
		conn, err := c.createOutboundTLSConnection(context.Background())
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected error for paddingLen > math.MaxUint16, got nil")
		}
	})
}
