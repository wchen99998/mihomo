package socks

import (
	"encoding/binary"
	"net"

	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/transport/socks5"
)

type packet struct {
	pc      net.PacketConn
	rAddr   net.Addr
	payload []byte
	put     func()
}

func (c *packet) Data() []byte {
	return c.payload
}

// WriteBack write UDP packet with source(ip, port) = `addr`
func (c *packet) WriteBack(b []byte, addr net.Addr) (n int, err error) {
	var addrBuf [1 + net.IPv6len + 2]byte
	a := encodeSocksAddr(addrBuf[:0], addr)
	if a == nil {
		_, err = socks5.EncodeUDPPacket(nil, b)
		return
	}

	pkt := pool.Get(3 + len(a) + len(b))
	defer func() {
		_ = pool.Put(pkt)
	}()

	clear(pkt[:3])
	copy(pkt[3:], a)
	copy(pkt[3+len(a):], b)
	return c.pc.WriteTo(pkt, c.rAddr)
}

func encodeSocksAddr(dst []byte, addr net.Addr) socks5.Addr {
	var hostip net.IP
	var port int
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return nil
		}
		hostip = a.IP
		port = a.Port
	case *net.TCPAddr:
		if a == nil {
			return nil
		}
		hostip = a.IP
		port = a.Port
	case nil:
		return nil
	}

	if hostip == nil {
		return socks5.ParseAddrToSocksAddr(addr)
	}

	if ip4 := hostip.To4(); ip4.DefaultMask() != nil {
		dst = dst[:1+net.IPv4len+2]
		dst[0] = socks5.AtypIPv4
		copy(dst[1:], ip4)
		binary.BigEndian.PutUint16(dst[1+net.IPv4len:], uint16(port))
		return dst
	}
	if len(hostip) <= net.IPv6len {
		dst = dst[:1+net.IPv6len+2]
		clear(dst[1 : 1+net.IPv6len])
		dst[0] = socks5.AtypIPv6
		copy(dst[1:], hostip)
		binary.BigEndian.PutUint16(dst[1+net.IPv6len:], uint16(port))
		return dst
	}
	return socks5.ParseAddrToSocksAddr(addr)
}

// LocalAddr returns the source IP/Port of UDP Packet
func (c *packet) LocalAddr() net.Addr {
	return c.rAddr
}

func (c *packet) Drop() {
	if c.put != nil {
		c.put()
		c.put = nil
	}
	c.payload = nil
}

func (c *packet) InAddr() net.Addr {
	return c.pc.LocalAddr()
}
