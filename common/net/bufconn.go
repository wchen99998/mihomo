package net

import (
	"bufio"
	"net"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/buf"
)

var _ ExtendedConn = (*BufferedConn)(nil)

type BufferedConn struct {
	mu     sync.Mutex
	r      *bufio.Reader
	inUse  int
	peeked atomic.Bool
	ExtendedConn
}

func NewBufferedConn(c net.Conn) *BufferedConn {
	if bc, ok := c.(*BufferedConn); ok {
		return bc
	}
	ext := NewExtendedConn(c)
	return &BufferedConn{
		r:            bufio.NewReader(ext),
		ExtendedConn: ext,
	}
}

func WarpConnWithBioReader(c net.Conn, br *bufio.Reader) net.Conn {
	if br != nil && br.Buffered() > 0 {
		if bc, ok := c.(*BufferedConn); ok {
			bc.mu.Lock()
			same := bc.r == br
			bc.mu.Unlock()
			if same {
				return bc
			}
		}
		bc := &BufferedConn{
			r:            br,
			ExtendedConn: NewExtendedConn(c),
		}
		bc.peeked.Store(true)
		return bc
	}
	return c
}

func (c *BufferedConn) ensureReaderLocked() *bufio.Reader {
	if c.r == nil {
		c.r = bufio.NewReader(c.ExtendedConn)
	}
	return c.r
}

func (c *BufferedConn) acquireReader() *bufio.Reader {
	c.mu.Lock()
	r := c.ensureReaderLocked()
	c.inUse++
	c.mu.Unlock()
	return r
}

func (c *BufferedConn) doneReader(r *bufio.Reader, tryRelease bool) {
	c.mu.Lock()
	c.inUse--
	if tryRelease && c.inUse == 0 && c.r == r && r.Buffered() == 0 && !readerHasPendingErr(r) {
		c.r = nil
	}
	c.mu.Unlock()
}

// Reader returns the internal bufio.Reader.
func (c *BufferedConn) Reader() *bufio.Reader {
	c.mu.Lock()
	r := c.ensureReaderLocked()
	c.mu.Unlock()
	return r
}

func (c *BufferedConn) ResetPeeked() {
	c.peeked.Store(false)
}

func (c *BufferedConn) Peeked() bool {
	return c.peeked.Load()
}

// Peek returns the next n bytes without advancing the reader.
func (c *BufferedConn) Peek(n int) ([]byte, error) {
	c.peeked.Store(true)
	r := c.acquireReader()
	defer c.doneReader(r, false)
	return r.Peek(n)
}

func (c *BufferedConn) Discard(n int) (discarded int, err error) {
	r := c.acquireReader()
	defer c.doneReader(r, false)
	return r.Discard(n)
}

func (c *BufferedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.r == nil {
		c.mu.Unlock()
		return c.ExtendedConn.Read(p)
	}
	if c.inUse == 0 && c.r.Buffered() == 0 && !readerHasPendingErr(c.r) {
		c.r = nil
		c.mu.Unlock()
		return c.ExtendedConn.Read(p)
	}
	r := c.r
	c.inUse++
	c.mu.Unlock()
	defer c.doneReader(r, true)

	return r.Read(p)
}

func (c *BufferedConn) ReadByte() (byte, error) {
	r := c.acquireReader()
	defer c.doneReader(r, false)
	return r.ReadByte()
}

func (c *BufferedConn) UnreadByte() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.r == nil || c.inUse > 0 {
		return bufio.ErrInvalidUnreadByte
	}
	return c.r.UnreadByte()
}

func (c *BufferedConn) Buffered() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.r == nil || c.inUse > 0 {
		return 0
	}
	return c.r.Buffered()
}

func (c *BufferedConn) ReadBuffer(buffer *buf.Buffer) (err error) {
	c.mu.Lock()
	if c.r == nil {
		c.mu.Unlock()
		return c.ExtendedConn.ReadBuffer(buffer)
	}
	if c.inUse == 0 && c.r.Buffered() == 0 && !readerHasPendingErr(c.r) {
		c.r = nil
		c.mu.Unlock()
		return c.ExtendedConn.ReadBuffer(buffer)
	}
	r := c.r
	c.inUse++
	c.mu.Unlock()
	defer c.doneReader(r, true)

	_, err = buffer.ReadOnceFrom(r)
	return err
}

func (c *BufferedConn) ReadCached() *buf.Buffer { // call in sing/common/bufio.Copy
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inUse > 0 || c.r == nil {
		return nil
	}
	if c.r.Buffered() > 0 {
		length := c.r.Buffered()
		buffer := buf.NewSize(length)
		_, err := buffer.ReadFullFrom(c.r, length)
		if !readerHasPendingErr(c.r) {
			c.r = nil
		}
		if err != nil {
			buffer.Release()
			return nil
		}
		return buffer
	}
	if !readerHasPendingErr(c.r) {
		c.r = nil
	}
	return nil
}

func (c *BufferedConn) Upstream() any {
	return c.ExtendedConn
}

func (c *BufferedConn) ReaderReplaceable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inUse > 0 {
		return false
	}
	if c.r != nil && (c.r.Buffered() > 0 || readerHasPendingErr(c.r)) {
		return false
	}
	// sing/common/bufio.Copy checks ReaderReplaceable before ReadCached;
	// drop the empty, error-free bufio.Reader so idle relayed TCP connections
	// do not pin a 4-64 KiB buffer for their entire lifetime.
	c.r = nil
	return true
}

func (c *BufferedConn) WriterReplaceable() bool {
	return true
}
