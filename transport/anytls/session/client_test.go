package session

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/anytls/padding"
	"github.com/metacubex/mihomo/transport/anytls/skiplist"
	"github.com/metacubex/mihomo/transport/anytls/util"
)

func TestAnyTLSLazyIdleAndCleanClose(t *testing.T) {
	var pf atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pf)

	baseG := runtime.NumGoroutine()
	clients := make([]*Client, 32)
	for i := range clients {
		clients[i] = NewClient(context.Background(), func(ctx context.Context) (net.Conn, error) {
			return nil, errors.New("unused")
		}, &pf, "test", 30*time.Second, 30*time.Second, 0, false)
		if clients[i].idleSession != nil {
			t.Fatalf("expected lazy idleSession == nil on unused client")
		}
		if clients[i].idleTimer != nil {
			t.Fatalf("expected lazy idleTimer == nil on unused client")
		}
	}
	afterG := runtime.NumGoroutine()
	if afterG > baseG+2 {
		t.Fatalf("unused AnyTLS clients spawned goroutines: before=%d after=%d", baseG, afterG)
	}
	for _, c := range clients {
		_ = c.Close()
	}

	// Verify NewDeadlineWatcher cancels cleanly and fires on timeout
	var fired atomic.Bool
	cancel := util.NewDeadlineWatcher(50*time.Millisecond, func() { fired.Store(true) })
	cancel()
	time.Sleep(80 * time.Millisecond)
	if fired.Load() {
		t.Fatalf("canceled deadline watcher should not fire")
	}

	firedCh := make(chan struct{}, 1)
	cancel2 := util.NewDeadlineWatcher(10*time.Millisecond, func() { firedCh <- struct{}{} })
	defer cancel2()
	select {
	case <-firedCh:
	case <-time.After(time.Second):
		t.Fatalf("deadline watcher did not fire")
	}

	// Verify Stream native read deadline works and reports NeedAdditionalReadDeadline() == false
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sess := NewClientSession(c1, &pf, "test")
	st := newStream(1, sess)
	defer st.closeLocally()
	if st.NeedAdditionalReadDeadline() {
		t.Fatalf("expected AnyTLS Stream.NeedAdditionalReadDeadline() == false")
	}
	_ = st.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	var b [8]byte
	if _, err := st.Read(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}
}

func TestAnyTLSIdleTimerDisarmsWhenEmpty(t *testing.T) {
	var pf atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pf)

	client := NewClient(context.Background(), func(ctx context.Context) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			_, _ = c2.Read(make([]byte, 128))
			<-ctx.Done()
			_ = c2.Close()
		}()
		return c1, nil
	}, &pf, "test", 30*time.Second, 30*time.Second, 0, false)
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Insert idle session via stream close, verify timer arms, then pop and verify timer disarms.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sess := NewClientSession(c1, &pf, "test")
	sess.seq = 1
	st := newStream(1, sess)

	// Simulate CreateStream's dieHook insertion
	client.idleSessionLock.Lock()
	client.idleSession = nil
	client.idleSessionLock.Unlock()
	st.dieHook = func() {
		client.idleSessionLock.Lock()
		if !sess.IsClosed() && client.die.Err() == nil {
			if client.idleSession == nil {
				client.idleSession = client.ensureIdleSkiplistLocked()
			}
			sess.idleSince = time.Now()
			client.idleSession.Insert(^uint64(0)-sess.seq, sess)
			if client.idleTimer == nil {
				client.armIdleTimerLocked()
			}
		}
		client.idleSessionLock.Unlock()
	}
	st.closeLocally()

	client.idleSessionLock.Lock()
	armed := client.idleTimer != nil
	client.idleSessionLock.Unlock()
	if !armed {
		t.Fatalf("expected idleTimer armed after inserting idle session")
	}

	got := client.getIdleSession()
	if got != sess {
		t.Fatalf("expected to pop idle session")
	}
	client.idleSessionLock.Lock()
	disarmed := client.idleTimer == nil
	client.idleSessionLock.Unlock()
	if !disarmed {
		t.Fatalf("expected idleTimer disarmed once idleSession became empty")
	}
	_ = ctx
}

func TestAnyTLSStaleTimerGenDoesNotOrphanNewTimer(t *testing.T) {
	var pf atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pf)

	client := NewClient(context.Background(), func(ctx context.Context) (net.Conn, error) {
		return nil, errors.New("unused")
	}, &pf, "test", time.Hour, time.Hour, 0, false)
	defer client.Close()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sess := NewClientSession(c1, &pf, "test")
	sess.seq = 1

	client.idleSessionLock.Lock()
	client.idleSession = skiplist.NewSkipList[uint64, *Session]()
	sess.idleSince = time.Now()
	client.idleSession.Insert(^uint64(0)-sess.seq, sess)
	client.armIdleTimerLocked()
	oldGen := client.idleTimerGen
	// Replace timer (bumps generation)
	client.disarmIdleTimerLocked()
	client.armIdleTimerLocked()
	newTimer := client.idleTimer
	client.idleSessionLock.Unlock()

	// Stale callback from oldGen must NOT clobber newTimer
	client.idleCleanupTimer(oldGen)

	client.idleSessionLock.Lock()
	gotTimer := client.idleTimer
	client.idleSessionLock.Unlock()
	if gotTimer != newTimer {
		t.Fatalf("stale idleCleanupTimer callback clobbered newer timer")
	}
}

func TestAnyTLSCreateSessionCloseRace(t *testing.T) {
	var pf atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pf)

	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	client := NewClient(context.Background(), func(ctx context.Context) (net.Conn, error) {
		close(dialStarted)
		<-releaseDial
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}, &pf, "test", 30*time.Second, 30*time.Second, 0, false)

	errCh := make(chan error, 1)
	go func() {
		_, err := client.CreateStream(context.Background())
		errCh <- err
	}()
	<-dialStarted
	_ = client.Close()
	close(releaseDial)
	if err := <-errCh; err == nil {
		t.Fatalf("expected CreateStream to fail after Close during dialOut")
	}
	client.sessionsLock.Lock()
	remaining := len(client.sessions)
	client.sessionsLock.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 registered sessions after Close, got %d", remaining)
	}
}

func (c *Client) ensureIdleSkiplistLocked() *skiplist.SkipList[uint64, *Session] {
	return skiplist.NewSkipList[uint64, *Session]()
}

func TestAnyTLSStreamDieErrNativeDeadlineRace(t *testing.T) {
	var pf atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pf)

	for i := 0; i < 20; i++ {
		c1, c2 := net.Pipe()
		sess := NewClientSession(c1, &pf, "test")
		st := newStream(uint32(i+1), sess)
		_ = st.SetReadDeadline(time.Now().Add(time.Millisecond))

		done := make(chan struct{})
		go func() {
			defer close(done)
			var buf [16]byte
			_, _ = st.Read(buf[:])
		}()
		st.closeLocally()
		<-done
		_ = c1.Close()
		_ = c2.Close()
	}
}
