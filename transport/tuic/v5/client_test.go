package v5

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

func loopbackQuicPair(t *testing.T) (*quic.Conn, func()) {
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
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"tuic-test"},
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", srvTLS, nil)
	if err != nil {
		t.Fatal(err)
	}
	srvConnCh := make(chan *quic.Conn, 1)
	go func() {
		conn, err := ln.Accept(context.Background())
		if err == nil {
			srvConnCh <- conn
		}
	}()
	cliConn, err := quic.DialAddr(context.Background(), ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"tuic-test"},
	}, nil)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	srvConn := <-srvConnCh
	cleanup := func() {
		_ = cliConn.CloseWithError(0, "")
		_ = srvConn.CloseWithError(0, "")
		_ = ln.Close()
	}
	return cliConn, cleanup
}

func TestTUICv5DialCallingCloseNoDeadlock(t *testing.T) {
	var c *Client
	c = NewClient(&ClientOption{MaxOpenStreams: 10}, false, func(ctx context.Context) (*quic.Conn, error) {
		c.Close()
		return nil, errors.New("dial aborted")
	})

	done := make(chan error, 1)
	go func() {
		_, err := c.DialContext(context.Background(), &C.Metadata{})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected error when dialFn closes client")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("deadlock when dialFn synchronously calls Close()")
	}
}

func TestTUICv5StaleReleaseAndForceClosePreserveCurrentConn(t *testing.T) {
	oldConn, cleanupOld := loopbackQuicPair(t)
	defer cleanupOld()
	curConn, cleanupCur := loopbackQuicPair(t)
	defer cleanupCur()

	c := NewClient(&ClientOption{MaxOpenStreams: 10}, true, func(ctx context.Context) (*quic.Conn, error) {
		return nil, errors.New("unused")
	})
	c.clientImpl.quicConn = curConn
	c.clientImpl.openStreams.Store(2)

	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	c.clientImpl.udpInputMap.Store(42, p1)

	// Stale releaseStream(oldConn) must not decrement curConn's openStreams
	c.clientImpl.releaseStream(oldConn)
	if got := c.clientImpl.openStreams.Load(); got != 2 {
		t.Fatalf("stale releaseStream corrupted openStreams: got %d, want 2", got)
	}

	// Stale forceClose(oldConn) must close oldConn WITHOUT wiping curConn's udpInputMap
	c.clientImpl.forceClose(oldConn, nil)
	if _, ok := c.clientImpl.udpInputMap.Load(42); !ok {
		t.Fatalf("stale forceClose wiped active conn's udpInputMap")
	}
	if c.clientImpl.quicConn != curConn {
		t.Fatalf("stale forceClose cleared active quicConn")
	}
	c.clientImpl.forceClose(curConn, nil)
	if got := c.clientImpl.openStreams.Load(); got != 0 {
		t.Fatalf("expected openStreams reset to 0 after detaching curConn, got %d", got)
	}
}

func TestTUICv5AcquireWaiterWakesOnClose(t *testing.T) {
	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	c := NewClient(&ClientOption{MaxOpenStreams: 10}, false, func(ctx context.Context) (*quic.Conn, error) {
		select {
		case <-dialStarted:
		default:
			close(dialStarted)
		}
		<-releaseDial
		return nil, errors.New("aborted")
	})

	// First caller blocks in dialFn
	go func() {
		_, _ = c.DialContext(context.Background(), &C.Metadata{})
	}()
	<-dialStarted

	// Second caller waits on t.dialing; must wake immediately on Close()
	waiterErr := make(chan error, 1)
	go func() {
		_, err := c.DialContext(context.Background(), &C.Metadata{})
		waiterErr <- err
	}()
	time.Sleep(10 * time.Millisecond)
	c.Close()

	select {
	case err := <-waiterErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected waiter to wake with net.ErrClosed, got %v", err)
		}
	case <-time.After(time.Second):
		close(releaseDial)
		t.Fatalf("acquireQuicConn waiter stayed blocked after Close()")
	}
	close(releaseDial)
}
