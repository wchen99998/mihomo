//go:build linux

package tproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	IPV6_TRANSPARENT     = 0x4b
	IPV6_RECVORIGDSTADDR = 0x4a
)

// dialUDP acts like net.DialUDP for transparent proxy.
// It binds to a non-local address(`lAddr`).
func dialUDP(network string, lAddr, rAddr netip.AddrPort) (uc *net.UDPConn, err error) {
	rSockAddr, err := udpAddrToSockAddr(rAddr)
	if err != nil {
		return nil, err
	}

	lSockAddr, err := udpAddrToSockAddr(lAddr)
	if err != nil {
		return nil, err
	}

	fd, err := syscall.Socket(udpAddrFamily(network, lAddr, rAddr), syscall.SOCK_DGRAM, 0)
	if err != nil {
		return nil, err
	}

	defer func() {
		if err != nil {
			syscall.Close(fd)
		}
	}()

	if err = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return nil, err
	}

	if err = syscall.SetsockoptInt(fd, syscall.SOL_IP, syscall.IP_TRANSPARENT, 1); err != nil {
		return nil, err
	}

	if err = syscall.Bind(fd, lSockAddr); err != nil {
		return nil, err
	}

	if err = syscall.Connect(fd, rSockAddr); err != nil {
		return nil, err
	}

	fdFile := os.NewFile(uintptr(fd), fmt.Sprintf("net-udp-dial-%s", rAddr.String()))
	defer fdFile.Close()

	c, err := net.FileConn(fdFile)
	if err != nil {
		return nil, err
	}

	return c.(*net.UDPConn), nil
}

func udpAddrToSockAddr(addr netip.AddrPort) (syscall.Sockaddr, error) {
	if addr.Addr().Is4() {
		return &syscall.SockaddrInet4{Addr: addr.Addr().As4(), Port: int(addr.Port())}, nil
	}

	zoneID, err := strconv.ParseUint(addr.Addr().Zone(), 10, 32)
	if err != nil {
		zoneID = 0
	}

	return &syscall.SockaddrInet6{Addr: addr.Addr().As16(), Port: int(addr.Port()), ZoneId: uint32(zoneID)}, nil
}

func udpAddrFamily(net string, lAddr, rAddr netip.AddrPort) int {
	switch net[len(net)-1] {
	case '4':
		return syscall.AF_INET
	case '6':
		return syscall.AF_INET6
	}

	if lAddr.Addr().Is4() && rAddr.Addr().Is4() {
		return syscall.AF_INET
	}
	return syscall.AF_INET6
}

func getOrigDstAndDSCP(oob []byte, flags int) (netip.AddrPort, uint8, error) {
	if flags&unix.MSG_CTRUNC != 0 {
		return netip.AddrPort{}, 0, errors.New("control message truncated")
	}

	// oob contains socket control messages which we need to parse once.
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, 0, fmt.Errorf("parse control message: %w", err)
	}

	var (
		rAddr      netip.AddrPort
		hasOrigDst bool
		origDstErr error
		dscp       uint8
		hasDSCP    bool
	)
	for i := range scms {
		m := &scms[i]
		if !hasOrigDst {
			if addr, ok, err := parseOrigDstSCM(m); ok {
				if err != nil {
					origDstErr = err
				} else {
					rAddr = addr
					hasOrigDst = true
				}
				continue
			}
		}
		if !hasDSCP {
			if v, ok := parseDSCPSCM(m); ok {
				dscp = v
				hasDSCP = true
			}
		}
		if hasOrigDst && hasDSCP {
			break
		}
	}

	if !hasOrigDst {
		if origDstErr == nil {
			origDstErr = syscall.EINVAL
		}
		return netip.AddrPort{}, 0, fmt.Errorf("retrieve destination: %w", origDstErr)
	}

	return rAddr, dscp, nil
}

func getOrigDst(oob []byte) (netip.AddrPort, error) {
	rAddr, _, err := getOrigDstAndDSCP(oob, 0)
	return rAddr, err
}

func getDSCP(oob []byte) (uint8, error) {
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, fmt.Errorf("parse control message: %w", err)
	}
	for i := range scms {
		if dscp, ok := parseDSCPSCM(&scms[i]); ok {
			return dscp, nil
		}
	}
	return 0, nil
}

func parseOrigDstSCM(m *unix.SocketControlMessage) (netip.AddrPort, bool, error) {
	switch {
	case m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_ORIGDSTADDR:
		if len(m.Data) < unix.SizeofSockaddrInet4 {
			return netip.AddrPort{}, true, syscall.EINVAL
		}
	case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_ORIGDSTADDR:
		if len(m.Data) < unix.SizeofSockaddrInet6 {
			return netip.AddrPort{}, true, syscall.EINVAL
		}
	default:
		return netip.AddrPort{}, false, nil
	}

	sa, err := unix.ParseOrigDstAddr(m)
	if err != nil {
		return netip.AddrPort{}, true, err
	}

	switch v := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(v.Addr), uint16(v.Port)), true, nil
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(v.Addr), uint16(v.Port)), true, nil
	default:
		return netip.AddrPort{}, true, fmt.Errorf("unsupported address type: %T", v)
	}
}

func parseDSCPSCM(m *unix.SocketControlMessage) (uint8, bool) {
	switch {
	case m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_TOS:
		if len(m.Data) < 1 {
			return 0, false
		}
		return m.Data[0] >> 2, true
	case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_TCLASS:
		if len(m.Data) < 4 {
			return 0, false
		}
		tclass := binary.NativeEndian.Uint32(m.Data[:4])
		return uint8((tclass >> 2) & 0x3f), true
	default:
		return 0, false
	}
}
