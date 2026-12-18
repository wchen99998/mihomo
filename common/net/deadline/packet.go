package deadline

import (
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/net/packet"
)

type readResult struct {
	data []byte
	addr net.Addr
	err  error
}

type NetPacketConn struct {
	net.PacketConn
	hasDeadline  atomic.Bool
	pipeDeadline PipeDeadline
	disablePipe  atomic.Bool
	inRead       atomic.Bool
	resultCh     chan any
	closeMu      sync.Mutex
	isClosed     bool
	closed       chan struct{}
}

func releaseUnreadResult(res any) {
	switch r := res.(type) {
	case *enhanceReadResult:
		if r.put != nil {
			r.put()
			r.put = nil
		}
	case *singReadResult:
		if r.buffer != nil {
			r.buffer.Release()
			r.buffer = nil
		}
	case *singWaitReadResult:
		if r.buffer != nil {
			r.buffer.Release()
			r.buffer = nil
		}
	}
}

func (c *NetPacketConn) publishResult(res any) bool {
	c.closeMu.Lock()
	if c.isClosed {
		c.closeMu.Unlock()
		releaseUnreadResult(res)
		return false
	}
	c.resultCh <- res
	c.closeMu.Unlock()
	return true
}

func NewNetPacketConn(pc net.PacketConn) net.PacketConn {
	npc := &NetPacketConn{
		PacketConn:   pc,
		pipeDeadline: MakePipeDeadline(),
		resultCh:     make(chan any, 1),
		closed:       make(chan struct{}),
	}
	npc.resultCh <- nil
	if enhancePC, isEnhance := pc.(packet.EnhancePacketConn); isEnhance {
		epc := &EnhancePacketConn{
			NetPacketConn: npc,
			enhancePacketConn: enhancePacketConn{
				netPacketConn:     npc,
				enhancePacketConn: enhancePC,
			},
		}
		if singPC, isSingPC := pc.(packet.SingPacketConn); isSingPC {
			return &EnhanceSingPacketConn{
				EnhancePacketConn: epc,
				singPacketConn: singPacketConn{
					netPacketConn:  npc,
					singPacketConn: singPC,
				},
			}
		}
		return epc
	}
	if singPC, isSingPC := pc.(packet.SingPacketConn); isSingPC {
		return &SingPacketConn{
			NetPacketConn: npc,
			singPacketConn: singPacketConn{
				netPacketConn:  npc,
				singPacketConn: singPC,
			},
		}
	}
	return npc
}

func (c *NetPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
FOR:
	for {
		select {
		case result := <-c.resultCh:
			if result != nil {
				if result, ok := result.(*readResult); ok {
					n = copy(p, result.data)
					addr = result.addr
					err = result.err
					c.resultCh <- nil // finish cache read
					return
				}
				if result, ok := result.(*enhanceReadResult); ok {
					n = copy(p, result.data)
					addr = result.addr
					err = result.err
					if result.put != nil {
						result.put()
					}
					c.resultCh <- nil // finish cache read
					return
				}
				if !c.publishResult(result) {
					return 0, nil, net.ErrClosed
				}
				runtime.Gosched() // allowing other goroutines to run
				continue FOR
			} else {
				c.resultCh <- nil
				break FOR
			}
		case <-c.pipeDeadline.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		case <-c.closed:
			return 0, nil, net.ErrClosed
		}
	}

	if c.disablePipe.Load() {
		return c.PacketConn.ReadFrom(p)
	} else if !c.hasDeadline.Load() {
		c.inRead.Store(true)
		defer c.inRead.Store(false)
		n, addr, err = c.PacketConn.ReadFrom(p)
		return
	}

	select {
	case result := <-c.resultCh:
		if result != nil {
			if !c.publishResult(result) {
				return 0, nil, net.ErrClosed
			}
			return c.ReadFrom(p)
		}
	case <-c.pipeDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}

	go c.pipeReadFrom(len(p))

	return c.ReadFrom(p)
}

func (c *NetPacketConn) pipeReadFrom(size int) {
	buffer := make([]byte, size)
	n, addr, err := c.PacketConn.ReadFrom(buffer)
	buffer = buffer[:n]
	result := &readResult{}
	result.data = buffer
	result.addr = addr
	result.err = err
	c.publishResult(result)
}

func (c *NetPacketConn) SetReadDeadline(t time.Time) error {
	if c.disablePipe.Load() {
		return c.PacketConn.SetReadDeadline(t)
	} else if c.inRead.Load() {
		c.disablePipe.Store(true)
		return c.PacketConn.SetReadDeadline(t)
	}
	c.hasDeadline.Store(!t.IsZero())
	c.pipeDeadline.Set(t)
	return nil
}

func (c *NetPacketConn) ReaderReplaceable() bool {
	select {
	case result := <-c.resultCh:
		if result != nil {
			c.publishResult(result)
			return false // cache reading
		}
		c.resultCh <- nil
	default:
		return false // pipe reading
	}
	return c.disablePipe.Load() || !c.hasDeadline.Load()
}

func (c *NetPacketConn) WriterReplaceable() bool {
	return true
}

func (c *NetPacketConn) Upstream() any {
	return c.PacketConn
}

func (c *NetPacketConn) Close() error {
	var unread any
	c.closeMu.Lock()
	if !c.isClosed {
		c.isClosed = true
		close(c.closed)
		select {
		case res := <-c.resultCh:
			unread = res
		default:
		}
	}
	c.closeMu.Unlock()
	if unread != nil {
		releaseUnreadResult(unread)
	}
	c.pipeDeadline.Set(time.Time{})
	return c.PacketConn.Close()
}

func (c *NetPacketConn) NeedAdditionalReadDeadline() bool {
	return false
}
