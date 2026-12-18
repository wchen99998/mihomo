package packet

import (
	"net"
	"sync"

	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/bufio"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

type SingPacketConn = N.NetPacketConn

type EnhanceSingPacketConn interface {
	SingPacketConn
	EnhancePacketConn
}

type enhanceSingPacketConn struct {
	SingPacketConn
	packetReadWaiter N.PacketReadWaiter
	readMu           sync.Mutex
}

// freshUDPAddr allocates a freshly owned *net.UDPAddr (with its own private IP backing array)
// in a single allocation, avoiding shared mutable state while halving allocs vs dest.UDPAddr().
func freshUDPAddr(dest M.Socksaddr) *net.UDPAddr {
	if !dest.Addr.IsValid() {
		return dest.UDPAddr()
	}
	if dest.Addr.Is4() {
		a := struct {
			addr net.UDPAddr
			ip   [4]byte
		}{
			ip: dest.Addr.As4(),
		}
		a.addr.IP = a.ip[:]
		a.addr.Port = int(dest.Port)
		return &a.addr
	}
	a := struct {
		addr net.UDPAddr
		ip   [16]byte
	}{
		ip: dest.Addr.As16(),
	}
	a.addr.IP = a.ip[:]
	a.addr.Port = int(dest.Port)
	a.addr.Zone = dest.Addr.Zone()
	return &a.addr
}

func (c *enhanceSingPacketConn) waitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.packetReadWaiter.WaitReadPacket()
}

func (c *enhanceSingPacketConn) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	var buff *buf.Buffer
	var dest M.Socksaddr
	if c.packetReadWaiter != nil {
		buff, dest, err = c.waitReadPacket()
	} else {
		rwOptions := N.ReadWaitOptions{}
		buff = rwOptions.NewPacketBuffer()
		dest, err = c.SingPacketConn.ReadPacket(buff)
		if buff != nil {
			rwOptions.PostReturn(buff)
		}
	}
	if err != nil {
		buff.Release()
		return
	}
	if dest.IsFqdn() {
		addr = dest
	} else {
		addr = freshUDPAddr(dest)
	}
	if buff == nil {
		return
	}
	if buff.IsEmpty() {
		buff.Release()
		return
	}
	data = buff.Bytes()
	put = buff.Release
	return
}

func (c *enhanceSingPacketConn) Upstream() any {
	return c.SingPacketConn
}

func (c *enhanceSingPacketConn) WriterReplaceable() bool {
	return true
}

func (c *enhanceSingPacketConn) ReaderReplaceable() bool {
	return true
}

func newEnhanceSingPacketConn(conn SingPacketConn) *enhanceSingPacketConn {
	epc := &enhanceSingPacketConn{SingPacketConn: conn}
	if readWaiter, isReadWaiter := bufio.CreatePacketReadWaiter(conn); isReadWaiter {
		readWaiter.InitializeReadWaiter(N.ReadWaitOptions{})
		epc.packetReadWaiter = readWaiter
	}
	return epc
}
