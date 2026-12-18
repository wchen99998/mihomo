package kcptun

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/metacubex/smux"
	"github.com/stretchr/testify/require"
)

func newTestSmuxSession(t *testing.T) (*smux.Session, func()) {
	t.Helper()
	c1, c2 := net.Pipe()
	cfg := smux.DefaultConfig()
	cfg.KeepAliveDisabled = true
	sess, err := smux.Client(c1, cfg)
	require.NoError(t, err)
	return sess, func() {
		_ = sess.Close()
		_ = c1.Close()
		_ = c2.Close()
	}
}

func TestScavenger_DisarmsWhenEmptyAndRearmsOnInsert(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := make(chan timedSession, 4)
	cfg := &Config{ScavengeTTL: 0}

	done := make(chan struct{})
	go func() {
		defer close(done)
		scavengerWithPeriod(ctx, ch, cfg, 15*time.Millisecond)
	}()

	// 1. Feed first expiring session while scavenger ticker is disarmed.
	s1, clean1 := newTestSmuxSession(t)
	defer clean1()
	ch <- timedSession{session: s1, expiryDate: time.Now().Add(25 * time.Millisecond)}
	require.Eventually(t, func() bool {
		return s1.IsClosed()
	}, 2*time.Second, 10*time.Millisecond, "first session should be closed by scavenger")

	// Allow scavenger to disarm ticker once sessionList is empty.
	time.Sleep(50 * time.Millisecond)

	// 2. Feed second expiring session; verify scavenger rearms ticker and closes it.
	s2, clean2 := newTestSmuxSession(t)
	defer clean2()
	ch <- timedSession{session: s2, expiryDate: time.Now().Add(25 * time.Millisecond)}
	require.Eventually(t, func() bool {
		return s2.IsClosed()
	}, 2*time.Second, 10*time.Millisecond, "second session should be closed after scavenger rearm")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scavenger goroutine did not exit on cancel")
	}
}

func TestClientOpenStreamAfterCloseReturnsCanceled(t *testing.T) {
	c := NewClient(Config{AutoExpire: 10})
	require.NoError(t, c.Close())

	_, err := c.OpenStream(context.Background(), func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		t.Fatal("dial should not be called on closed client")
		return nil, nil, nil
	})
	require.ErrorIs(t, err, context.Canceled)
}

func TestClientOpenStreamCanceledDuringDialNeverReturnsStream(t *testing.T) {
	for i := 0; i < 20; i++ {
		c := NewClient(Config{AutoExpire: 10, Crypt: "none", NoComp: true})
		_, err := c.OpenStream(context.Background(), func(ctx context.Context) (net.PacketConn, net.Addr, error) {
			pc, lErr := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, lErr)
			t.Cleanup(func() { _ = pc.Close() })
			// Close client while createConn is returning (with buffered chScavenger ready!).
			require.NoError(t, c.Close())
			return pc, pc.LocalAddr(), nil
		})
		require.ErrorIs(t, err, context.Canceled, "iteration %d must not return open stream when closed during dial", i)
	}
}

func TestClientCloseInterruptsBlockedDial(t *testing.T) {
	c := NewClient(Config{AutoExpire: 10, Crypt: "none", NoComp: true})
	dialStarted := make(chan struct{})
	errCh := make(chan error, 1)

	go func() {
		_, err := c.OpenStream(context.Background(), func(ctx context.Context) (net.PacketConn, net.Addr, error) {
			close(dialStarted)
			<-ctx.Done()
			return nil, nil, ctx.Err()
		})
		errCh <- err
	}()

	<-dialStarted
	require.NoError(t, c.Close())

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("Client.Close() did not interrupt blocked createConn() dial")
	}
}
