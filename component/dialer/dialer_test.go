package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAddControlChainingOrder(t *testing.T) {
	var order []string
	d := &net.Dialer{
		Control: func(network, address string, c syscall.RawConn) error {
			order = append(order, "origControl")
			return nil
		},
	}
	addControlToDialer(d, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		order = append(order, "fn1")
		return nil
	})
	addControlToDialer(d, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		order = append(order, "fn2")
		return nil
	})
	require.NoError(t, d.ControlContext(context.Background(), "tcp", "127.0.0.1:80", nil))
	require.Equal(t, []string{"origControl", "fn1", "fn2"}, order)

	// Direct assignment when neither Control nor ControlContext is set.
	d2 := &net.Dialer{}
	var called bool
	addControlToDialer(d2, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		called = true
		return nil
	})
	require.NoError(t, d2.ControlContext(context.Background(), "tcp", "127.0.0.1:80", nil))
	require.True(t, called)

	// ListenConfig chaining & error propagation.
	lcOrder := []string{}
	wantErr := errors.New("stop")
	lc := &net.ListenConfig{}
	addControlToListenConfig(lc, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		lcOrder = append(lcOrder, "lc1")
		return wantErr
	})
	addControlToListenConfig(lc, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		lcOrder = append(lcOrder, "lc2")
		return nil
	})
	require.ErrorIs(t, lc.Control("udp", "127.0.0.1:0", nil), wantErr)
	require.Equal(t, []string{"lc1"}, lcOrder)
}

type trackCloseConn struct {
	net.Conn
	id     string
	closed atomic.Bool
}

func (c *trackCloseConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestDualStackDialContext(t *testing.T) {
	ips := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::1"),
	}

	t.Run("no_prefer_faster_wins_and_loser_closed", func(t *testing.T) {
		v4Conn := &trackCloseConn{id: "v4"}
		v6Conn := &trackCloseConn{id: "v6"}
		releaseV6 := make(chan struct{})
		dialFn := func(ctx context.Context, network string, ips []netip.Addr, port string, opt option) (net.Conn, error) {
			if ips[0].Is4() {
				return v4Conn, nil
			}
			<-releaseV6
			return v6Conn, nil
		}
		conn, err := dualStackDialContext(context.Background(), dialFn, "tcp", ips, "443", option{})
		require.NoError(t, err)
		require.Same(t, v4Conn, conn)
		close(releaseV6)
		require.Eventually(t, func() bool { return v6Conn.closed.Load() }, time.Second, 5*time.Millisecond)
	})

	t.Run("prefer_v4_primary_beats_faster_fallback", func(t *testing.T) {
		v4Conn := &trackCloseConn{id: "v4"}
		v6Conn := &trackCloseConn{id: "v6"}
		dialFn := func(ctx context.Context, network string, ips []netip.Addr, port string, opt option) (net.Conn, error) {
			if ips[0].Is4() {
				time.Sleep(30 * time.Millisecond)
				return v4Conn, nil
			}
			return v6Conn, nil
		}
		conn, err := dualStackDialContext(context.Background(), dialFn, "tcp", ips, "443", option{prefer: 4})
		require.NoError(t, err)
		require.Same(t, v4Conn, conn)
		require.Eventually(t, func() bool { return v6Conn.closed.Load() }, time.Second, 5*time.Millisecond)
	})

	t.Run("prefer_v4_primary_fails_returns_fallback_immediately", func(t *testing.T) {
		v6Conn := &trackCloseConn{id: "v6"}
		dialFn := func(ctx context.Context, network string, ips []netip.Addr, port string, opt option) (net.Conn, error) {
			if ips[0].Is4() {
				time.Sleep(15 * time.Millisecond)
				return nil, errors.New("v4 failed")
			}
			return v6Conn, nil
		}
		start := time.Now()
		conn, err := dualStackDialContext(context.Background(), dialFn, "tcp", ips, "443", option{prefer: 4})
		require.NoError(t, err)
		require.Same(t, v6Conn, conn)
		require.Less(t, time.Since(start), 200*time.Millisecond)
	})
}
