//go:build linux

package tproxy

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func buildRawCmsg(level, typ int32, data []byte) []byte {
	space := unix.CmsgSpace(len(data))
	buf := make([]byte, space)
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Level = level
	hdr.Type = typ
	hdr.SetLen(unix.CmsgLen(len(data)))
	copy(buf[unix.CmsgLen(0):], data)
	return buf
}

func buildIPv4OrigDstData(dstIP [4]byte, dstPort uint16) []byte {
	data := make([]byte, unix.SizeofSockaddrInet4)
	binary.NativeEndian.PutUint16(data[0:2], unix.AF_INET)
	binary.BigEndian.PutUint16(data[2:4], dstPort)
	copy(data[4:8], dstIP[:])
	return data
}

func buildIPv6OrigDstData(dstIP [16]byte, dstPort uint16) []byte {
	data := make([]byte, unix.SizeofSockaddrInet6)
	binary.NativeEndian.PutUint16(data[0:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(data[2:4], dstPort)
	copy(data[8:24], dstIP[:])
	return data
}

func buildIPv4OrigDstAndTOSOOB(dstIP [4]byte, dstPort uint16, tos byte) []byte {
	c1 := buildRawCmsg(unix.SOL_IP, unix.IP_TOS, []byte{tos})
	c2 := buildRawCmsg(unix.SOL_IP, unix.IP_ORIGDSTADDR, buildIPv4OrigDstData(dstIP, dstPort))
	return append(c1, c2...)
}

func TestGetOrigDstAndDSCP(t *testing.T) {
	t.Run("ipv4_tos_then_origdst", func(t *testing.T) {
		oob := buildIPv4OrigDstAndTOSOOB([4]byte{1, 1, 1, 1}, 443, 0x28) // DSCP = 10
		gotAddr, gotDSCP, err := getOrigDstAndDSCP(oob, 0)
		if err != nil {
			t.Fatalf("getOrigDstAndDSCP failed: %v", err)
		}
		if gotAddr != netip.MustParseAddrPort("1.1.1.1:443") || gotDSCP != 10 {
			t.Fatalf("got=(%v, %d) want=(1.1.1.1:443, 10)", gotAddr, gotDSCP)
		}
	})

	t.Run("ipv4_origdst_then_tos_reversed_order", func(t *testing.T) {
		c1 := buildRawCmsg(unix.SOL_IP, unix.IP_ORIGDSTADDR, buildIPv4OrigDstData([4]byte{8, 8, 8, 8}, 53))
		c2 := buildRawCmsg(unix.SOL_IP, unix.IP_TOS, []byte{0x28}) // DSCP = 10
		oob := append(c1, c2...)
		gotAddr, gotDSCP, err := getOrigDstAndDSCP(oob, 0)
		if err != nil {
			t.Fatalf("getOrigDstAndDSCP reversed failed: %v", err)
		}
		if gotAddr != netip.MustParseAddrPort("8.8.8.8:53") || gotDSCP != 10 {
			t.Fatalf("got=(%v, %d) want=(8.8.8.8:53, 10)", gotAddr, gotDSCP)
		}
	})

	t.Run("ipv6_origdst_then_tclass", func(t *testing.T) {
		ip6 := netip.MustParseAddr("2001:db8::1").As16()
		c1 := buildRawCmsg(unix.SOL_IPV6, unix.IPV6_ORIGDSTADDR, buildIPv6OrigDstData(ip6, 8443))
		var tclass [4]byte
		binary.NativeEndian.PutUint32(tclass[:], 46<<2) // EF DSCP = 46
		c2 := buildRawCmsg(unix.SOL_IPV6, unix.IPV6_TCLASS, tclass[:])
		oob := append(c1, c2...)
		gotAddr, gotDSCP, err := getOrigDstAndDSCP(oob, 0)
		if err != nil {
			t.Fatalf("getOrigDstAndDSCP ipv6 failed: %v", err)
		}
		if gotAddr != netip.MustParseAddrPort("[2001:db8::1]:8443") || gotDSCP != 46 {
			t.Fatalf("got=(%v, %d) want=([2001:db8::1]:8443, 46)", gotAddr, gotDSCP)
		}
	})

	t.Run("short_payloads_and_ctrunc_no_panic", func(t *testing.T) {
		// MSG_CTRUNC rejected immediately.
		oob := buildIPv4OrigDstAndTOSOOB([4]byte{1, 1, 1, 1}, 443, 0x28)
		if _, _, err := getOrigDstAndDSCP(oob, unix.MSG_CTRUNC); err == nil {
			t.Fatal("expected error when MSG_CTRUNC flag is set")
		}

		// Empty oob rejected.
		if _, _, err := getOrigDstAndDSCP(nil, 0); err == nil {
			t.Fatal("expected error on empty oob")
		}

		// Short IP_ORIGDSTADDR rejected without panic.
		shortOrig := buildRawCmsg(unix.SOL_IP, unix.IP_ORIGDSTADDR, []byte{1, 2})
		if _, _, err := getOrigDstAndDSCP(shortOrig, 0); err == nil {
			t.Fatal("expected error on short IP_ORIGDSTADDR")
		}

		// Short IP_TOS (0 bytes) and short IPV6_TCLASS (1 byte) safely ignored without panic.
		validOrig := buildRawCmsg(unix.SOL_IP, unix.IP_ORIGDSTADDR, buildIPv4OrigDstData([4]byte{1, 1, 1, 1}, 53))
		emptyTOS := buildRawCmsg(unix.SOL_IP, unix.IP_TOS, nil)
		shortTClass := buildRawCmsg(unix.SOL_IPV6, unix.IPV6_TCLASS, []byte{0x28})
		gotAddr, gotDSCP, err := getOrigDstAndDSCP(append(append(validOrig, emptyTOS...), shortTClass...), 0)
		if err != nil {
			t.Fatalf("unexpected error with valid origdst + short tos/tclass: %v", err)
		}
		if gotAddr != netip.MustParseAddrPort("1.1.1.1:53") || gotDSCP != 0 {
			t.Fatalf("got=(%v, %d) want=(1.1.1.1:53, 0)", gotAddr, gotDSCP)
		}
	})
}

func BenchmarkGetOrigDstAndDSCP(b *testing.B) {
	oob := buildIPv4OrigDstAndTOSOOB([4]byte{1, 1, 1, 1}, 443, 0x28)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := getOrigDstAndDSCP(oob, 0); err != nil {
			b.Fatal(err)
		}
	}
}
