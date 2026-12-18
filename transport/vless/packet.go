package vless

import (
	"encoding/binary"
	"io"
	"net"

	"github.com/metacubex/mihomo/common/pool"
)

type PacketConn struct {
	net.Conn
	rAddr net.Addr
}

func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	frame := pool.Get(2 + len(b))
	defer pool.Put(frame)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(b)))
	copy(frame[2:], b)
	_, err := c.Conn.Write(frame)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	var lengthBuf [2]byte
	if _, err := io.ReadFull(c.Conn, lengthBuf[:]); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint16(lengthBuf[:]))
	if len(b) < length {
		return 0, nil, io.ErrShortBuffer
	}
	if length == 0 {
		return 0, c.rAddr, nil
	}
	n, err := io.ReadFull(c.Conn, b[:length])
	return n, c.rAddr, err
}

func (c *PacketConn) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	var lengthBuf [2]byte
	if _, err = io.ReadFull(c.Conn, lengthBuf[:]); err != nil {
		return
	}
	length := int(binary.BigEndian.Uint16(lengthBuf[:]))
	if length == 0 {
		return nil, nil, c.rAddr, nil
	}
	readBuf := pool.Get(length)
	put = func() {
		_ = pool.Put(readBuf)
	}
	n, err := io.ReadFull(c.Conn, readBuf)
	if err != nil {
		put()
		put = nil
		return
	}
	data = readBuf[:n]
	addr = c.rAddr
	return
}
