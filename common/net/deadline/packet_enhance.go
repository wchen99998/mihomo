package deadline

import (
	"net"
	"os"
	"runtime"
	"sync"

	"github.com/metacubex/mihomo/common/net/packet"
)

type EnhancePacketConn struct {
	*NetPacketConn
	enhancePacketConn
}

var _ packet.EnhancePacketConn = (*EnhancePacketConn)(nil)

func NewEnhancePacketConn(pc packet.EnhancePacketConn) packet.EnhancePacketConn {
	return NewNetPacketConn(pc).(packet.EnhancePacketConn)
}

type enhanceReadResult struct {
	data []byte
	put  func()
	addr net.Addr
	err  error
}

type enhancePacketConn struct {
	netPacketConn     *NetPacketConn
	enhancePacketConn packet.EnhancePacketConn

	// Lazy single persistent demand-driven reader goroutine:
	// 0 goroutines spawned when never armed with a read deadline;
	// 0 goroutine spawns and 0 result struct allocations per steady-state packet once armed.
	readerOnce sync.Once
	reqCh      chan struct{}
}

func (c *enhancePacketConn) startPipeReader() {
	c.reqCh = make(chan struct{}, 1)
	go c.runPipeReader()
}

func (c *enhancePacketConn) runPipeReader() {
	var res enhanceReadResult
	for {
		select {
		case <-c.reqCh:
		case <-c.netPacketConn.closed:
			return
		}
		data, put, addr, err := c.enhancePacketConn.WaitReadFrom()
		res = enhanceReadResult{
			data: data,
			put:  put,
			addr: addr,
			err:  err,
		}
		if !c.netPacketConn.publishResult(&res) {
			return
		}
	}
}

func (c *enhancePacketConn) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
FOR:
	for {
		select {
		case result := <-c.netPacketConn.resultCh:
			if result != nil {
				if result, ok := result.(*enhanceReadResult); ok {
					data = result.data
					put = result.put
					addr = result.addr
					err = result.err
					c.netPacketConn.resultCh <- nil // finish cache read
					return
				}
				if !c.netPacketConn.publishResult(result) {
					return nil, nil, nil, net.ErrClosed
				}
				runtime.Gosched() // allowing other goroutines to run
				continue FOR
			} else {
				c.netPacketConn.resultCh <- nil
				break FOR
			}
		case <-c.netPacketConn.pipeDeadline.Wait():
			return nil, nil, nil, os.ErrDeadlineExceeded
		case <-c.netPacketConn.closed:
			return nil, nil, nil, net.ErrClosed
		}
	}

	if c.netPacketConn.disablePipe.Load() {
		return c.enhancePacketConn.WaitReadFrom()
	} else if !c.netPacketConn.hasDeadline.Load() {
		c.netPacketConn.inRead.Store(true)
		defer c.netPacketConn.inRead.Store(false)
		data, put, addr, err = c.enhancePacketConn.WaitReadFrom()
		return
	}

	select {
	case result := <-c.netPacketConn.resultCh:
		if result != nil {
			// Another concurrent reader raced ahead; put result back and re-enter loop.
			if !c.netPacketConn.publishResult(result) {
				return nil, nil, nil, net.ErrClosed
			}
			return c.WaitReadFrom()
		}
	case <-c.netPacketConn.pipeDeadline.Wait():
		return nil, nil, nil, os.ErrDeadlineExceeded
	case <-c.netPacketConn.closed:
		return nil, nil, nil, net.ErrClosed
	}

	select {
	case <-c.netPacketConn.closed:
		c.netPacketConn.resultCh <- nil
		return nil, nil, nil, net.ErrClosed
	default:
	}

	c.readerOnce.Do(c.startPipeReader)
	select {
	case c.reqCh <- struct{}{}:
	case <-c.netPacketConn.closed:
		c.netPacketConn.resultCh <- nil
		return nil, nil, nil, net.ErrClosed
	}

	return c.WaitReadFrom()
}
