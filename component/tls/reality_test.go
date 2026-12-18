package tls

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/ntp"
	utls "github.com/metacubex/utls"
)

func TestBuildRemovedX25519MLKEM768HandshakeState(t *testing.T) {
	for _, name := range []string{"chrome", "firefox", "safari", "chrome120", "randomized"} {
		t.Run(name, func(t *testing.T) {
			fp, ok := GetFingerprint(name)
			if !ok {
				t.Fatalf("fingerprint %s not found", name)
			}
			uConn := utls.UClient(nil, &utls.Config{
				Time:                   ntp.Now,
				ServerName:             "www.example.com",
				InsecureSkipVerify:     true,
				SessionTicketsDisabled: true,
			}, fp)
			if err := BuildRemovedX25519MLKEM768HandshakeState(uConn); err != nil {
				t.Fatalf("BuildRemovedX25519MLKEM768HandshakeState(%s): %v", name, err)
			}
			for _, ext := range uConn.Extensions {
				if ce, ok := ext.(*utls.SupportedCurvesExtension); ok {
					for _, c := range ce.Curves {
						if c == utls.X25519MLKEM768 {
							t.Fatalf("%s: X25519MLKEM768 still present in SupportedCurves", name)
						}
					}
				}
				if ks, ok := ext.(*utls.KeyShareExtension); ok {
					for _, s := range ks.KeyShares {
						if s.Group == utls.X25519MLKEM768 {
							t.Fatalf("%s: X25519MLKEM768 still present in KeyShares", name)
						}
					}
				}
			}
			if uConn.HandshakeState.State13.KeyShareKeys == nil {
				t.Fatalf("%s: nil KeyShareKeys", name)
			}
			if name == "chrome" {
				if uConn.HandshakeState.State13.KeyShareKeys.Mlkem != nil {
					t.Fatalf("chrome fast-path should not generate unused ML-KEM keypair")
				}
				if uConn.HandshakeState.State13.KeyShareKeys.Ecdhe == nil {
					t.Fatalf("chrome fast-path missing X25519 Ecdhe key")
				}
			}
			if len(uConn.HandshakeState.Hello.Raw) < 71 {
				t.Fatalf("%s: short marshaled ClientHello (%d bytes)", name, len(uConn.HandshakeState.Hello.Raw))
			}
		})
	}
}

func TestBuildRemovedX25519MLKEM768HandshakeState_HelloCustomApplyPreset(t *testing.T) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_120)
	if err != nil {
		t.Fatal(err)
	}
	uConn := utls.UClient(nil, &utls.Config{
		Time:                   ntp.Now,
		ServerName:             "www.example.com",
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
	}, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if err := BuildRemovedX25519MLKEM768HandshakeState(uConn); err != nil {
		t.Fatalf("BuildRemovedX25519MLKEM768HandshakeState(HelloCustom+ApplyPreset): %v", err)
	}
	if len(uConn.HandshakeState.Hello.Raw) < 71 {
		t.Fatalf("expected marshaled ClientHello.Raw >= 71 bytes, got %d", len(uConn.HandshakeState.Hello.Raw))
	}
}

func TestRealityVerifier_EmptyCertsNoPanic(t *testing.T) {
	uConn := utls.UClient(nil, &utls.Config{ServerName: "www.example.com"}, utls.HelloChrome_120)
	v := &realityVerifier{UConn: uConn, serverName: "www.example.com"}
	if err := v.VerifyConnection(utls.ConnectionState{}); err == nil {
		t.Fatalf("expected error on empty PeerCertificates")
	}
}

func startTestTLS13Dest(tb testing.TB) (string, func()) {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "www.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"www.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	cfg := &gotls.Config{
		Certificates: []gotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   gotls.VersionTLS13,
		MaxVersion:   gotls.VersionTLS13,
	}
	ln, err := gotls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		tb.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*gotls.Conn).Handshake()
				var tmp [16]byte
				_, _ = c.Read(tmp[:])
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func TestReality_LoopbackHandshake(t *testing.T) {
	destAddr, stopDest := startTestTLS13Dest(t)
	defer stopDest()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var shortID [RealityMaxShortIDLen]byte
	copy(shortID[:], []byte{0x12, 0x34, 0x56, 0x78})

	srvCfg := &utls.RealityConfig{
		SessionTicketsDisabled: true,
		Type:                   "tcp",
		Dest:                   destAddr,
		Time:                   ntp.Now,
		ServerNames:            map[string]bool{"www.example.com": true},
		PrivateKey:             priv.Bytes(),
		ShortIds:               map[[8]byte]bool{shortID: true},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", destAddr)
		},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				rc, err := utls.RealityServer(context.Background(), c, srvCfg)
				if err != nil {
					c.Close()
					return
				}
				var buf [4]byte
				if _, err := rc.Read(buf[:]); err == nil {
					_, _ = rc.Write(buf[:])
				}
				rc.Close()
			}(c)
		}
	}()

	for _, mlkem := range []bool{false, true} {
		name := "noMLKEM"
		if mlkem {
			name = "withMLKEM"
		}
		t.Run(name, func(t *testing.T) {
			fp, _ := GetFingerprint("chrome")
			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			rc, err := GetRealityConn(context.Background(), raw, fp, "www.example.com", &RealityConfig{
				PublicKey:             priv.PublicKey(),
				ShortID:               shortID,
				SupportX25519MLKEM768: mlkem,
			})
			if err != nil {
				raw.Close()
				t.Fatalf("GetRealityConn(mlkem=%v): %v", mlkem, err)
			}
			defer rc.Close()
			if _, err := rc.Write([]byte("PING")); err != nil {
				t.Fatal(err)
			}
			var got [4]byte
			if _, err := rc.Read(got[:]); err != nil {
				t.Fatal(err)
			}
			if string(got[:]) != "PING" {
				t.Fatalf("echo mismatch: got %q", got[:])
			}
		})
	}
}
