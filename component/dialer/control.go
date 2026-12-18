package dialer

import (
	"context"
	"net"
	"syscall"
)

type controlFn = func(ctx context.Context, network, address string, c syscall.RawConn) error

func addControlToListenConfig(lc *net.ListenConfig, fn controlFn) {
	prev := lc.Control
	lc.Control = func(network, address string, c syscall.RawConn) error {
		if prev != nil {
			if err := prev(network, address, c); err != nil {
				return err
			}
		}
		return fn(context.Background(), network, address, c)
	}
}

func addControlToDialer(d *net.Dialer, fn controlFn) {
	prevCtx := d.ControlContext
	prev := d.Control
	if prevCtx == nil && prev == nil {
		d.ControlContext = fn
		return
	}
	d.ControlContext = func(ctx context.Context, network, address string, c syscall.RawConn) error {
		if prevCtx != nil {
			if err := prevCtx(ctx, network, address, c); err != nil {
				return err
			}
		} else if prev != nil {
			if err := prev(network, address, c); err != nil {
				return err
			}
		}
		return fn(ctx, network, address, c)
	}
}
