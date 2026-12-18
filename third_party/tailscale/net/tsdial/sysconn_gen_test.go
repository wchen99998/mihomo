package tsdial

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/tailscale/net/netmon"
)

type trackCloseConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackCloseConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestCloseAllSystemConnsInFlightGenerationRace(t *testing.T) {
	dialStarted := make(chan struct{})
	unblockDial := make(chan struct{})
	c1, c2 := net.Pipe()
	defer c2.Close()
	tracked := &trackCloseConn{Conn: c1}

	d := &Dialer{
		Logf: t.Logf,
		SystemDialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			close(dialStarted)
			<-unblockDial
			return tracked, nil
		},
	}

	type dialRes struct {
		c   net.Conn
		err error
	}
	resCh := make(chan dialRes, 1)
	go func() {
		c, err := d.SystemDial(context.Background(), "tcp", "198.51.100.1:443")
		resCh <- dialRes{c, err}
	}()

	<-dialStarted
	// Reset system conns while SystemDial is in flight.
	d.CloseAllSystemConns()
	close(unblockDial)

	res := <-resCh
	if !errors.Is(res.err, net.ErrClosed) {
		t.Fatalf("in-flight SystemDial err = %v; want net.ErrClosed", res.err)
	}
	if res.c != nil {
		t.Fatalf("expected nil conn on stale-generation dial")
	}
	if !tracked.closed.Load() {
		t.Fatalf("expected stale-generation conn to be closed immediately")
	}

	d.mu.Lock()
	active := len(d.activeSysConns)
	d.mu.Unlock()
	if active != 0 {
		t.Fatalf("activeSysConns = %d; want 0", active)
	}
}

func TestChangeAffectsConnDarkWakeVsMajorSleep(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Brief macOS DarkWake jump (1m < 10m): should NOT kill healthy conns.
	shortJump := &netmon.ChangeDelta{
		DefaultRouteInterface: "en0",
		JumpDuration:          1 * time.Minute,
	}
	if changeAffectsConn(shortJump, c1) {
		t.Fatalf("changeAffectsConn returned true for brief 1m DarkWake jump; want false")
	}

	// Real sleep jump (15m >= 10m): MUST close stale conns.
	majorJump := &netmon.ChangeDelta{
		DefaultRouteInterface: "en0",
		JumpDuration:          15 * time.Minute,
	}
	if !changeAffectsConn(majorJump, c1) {
		t.Fatalf("changeAffectsConn returned false for 15m major sleep jump; want true")
	}
}
