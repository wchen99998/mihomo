//go:build !linux

package tproxy

import (
	"errors"
	"net"
	"net/netip"
)

func getOrigDstAndDSCP(oob []byte, flags int) (netip.AddrPort, uint8, error) {
	return netip.AddrPort{}, 0, errors.New("UDP redir not supported on current platform")
}

func getOrigDst(oob []byte) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("UDP redir not supported on current platform")
}

func getDSCP(oob []byte) (uint8, error) {
	return 0, errors.New("UDP redir not supported on current platform")
}

func dialUDP(network string, lAddr, rAddr netip.AddrPort) (*net.UDPConn, error) {
	return nil, errors.New("UDP redir not supported on current platform")
}
