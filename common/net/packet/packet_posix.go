//go:build !windows

package packet

import (
	"net"
	"strconv"
	"sync"
	"syscall"

	"github.com/metacubex/mihomo/common/pool"
)

type enhanceUDPConn struct {
	*net.UDPConn
	rawConnOnce sync.Once
	rawConn     syscall.RawConn
	rawConnErr  error
}

func (c *enhanceUDPConn) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	c.rawConnOnce.Do(func() {
		c.rawConn, c.rawConnErr = c.UDPConn.SyscallConn()
	})
	if c.rawConnErr != nil {
		return nil, nil, nil, c.rawConnErr
	}
	var res struct {
		data    []byte
		put     func()
		addr    net.Addr
		readErr error
	}
	err = c.rawConn.Read(func(fd uintptr) (done bool) {
		readBuf := pool.Get(pool.UDPBufferSize)
		readN, _, _, readFrom, readErr := syscall.Recvmsg(int(fd), readBuf, nil, 0)
		if readN > 0 {
			res.data = readBuf[:readN]
			res.put = func() {
				_ = pool.Put(readBuf)
			}
		} else {
			_ = pool.Put(readBuf)
			res.put = nil
			res.data = nil
		}
		if readErr == syscall.EAGAIN {
			return false
		}
		res.readErr = readErr
		if readFrom != nil {
			switch from := readFrom.(type) {
			case *syscall.SockaddrInet4:
				ip := from.Addr // copy from.Addr; ip escapes, so this line allocates 4 bytes
				res.addr = &net.UDPAddr{IP: ip[:], Port: from.Port}
			case *syscall.SockaddrInet6:
				ip := from.Addr // copy from.Addr; ip escapes, so this line allocates 16 bytes
				zone := ""
				if from.ZoneId != 0 {
					zone = strconv.FormatInt(int64(from.ZoneId), 10)
				}
				res.addr = &net.UDPAddr{IP: ip[:], Port: from.Port, Zone: zone}
			}
		}
		// udp should not convert readN == 0 to io.EOF
		//if readN == 0 {
		//	readErr = io.EOF
		//}
		return true
	})
	if err != nil {
		return nil, nil, nil, err
	}
	if res.readErr != nil {
		return res.data, res.put, res.addr, res.readErr
	}
	return res.data, res.put, res.addr, nil
}
