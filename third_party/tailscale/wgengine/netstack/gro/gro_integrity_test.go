package gro

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/tailscale-wireguard-go/tun"
	"github.com/metacubex/tailscale/net/packet"
)

func TestRXChecksumOffloadDoesNotAliasCallerBuffer(t *testing.T) {
	payload := []byte("hello-tailscale-gro-zero-alias-check")
	ipLen := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	buf := make([]byte, ipLen)

	ip := header.IPv4(buf)
	src := netip.MustParseAddr("100.64.0.1").As4()
	dst := netip.MustParseAddr("100.64.0.2").As4()
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(ipLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     header.IPv4(buf).SourceAddress(),
		DstAddr:     header.IPv4(buf).DestinationAddress(),
	})
	copy(buf[12:16], src[:])
	copy(buf[16:20], dst[:])
	ip.SetChecksum(0)
	ip.SetChecksum(^ip.CalculateChecksum())

	udp := header.UDP(buf[header.IPv4MinimumSize:])
	udp.Encode(&header.UDPFields{
		SrcPort: 12345,
		DstPort: 54321,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(buf[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)
	csum := tun.PseudoHeaderChecksum(uint8(header.UDPProtocolNumber), src[:], dst[:], uint16(header.UDPMinimumSize+len(payload)))
	csum = tun.Checksum(buf[header.IPv4MinimumSize:], csum)
	udp.SetChecksum(^csum)

	orig := bytes.Clone(buf)

	var parsed packet.Parsed
	parsed.Decode(buf)

	pb := RXChecksumOffload(&parsed)
	if pb == nil {
		t.Fatal("RXChecksumOffload returned nil for valid UDP/IPv4 packet")
	}
	defer pb.DecRef()

	// Mutate caller's backing slice in-place immediately after RXChecksumOffload.
	for i := range buf {
		buf[i] ^= 0xFF
	}

	// Verify PacketBuffer owns an independent copy of the bytes.
	got := pb.ToView().AsSlice()
	if !bytes.Equal(got, orig) {
		t.Fatalf("PacketBuffer aliased caller slice: got %x, want %x", got, orig)
	}
}
