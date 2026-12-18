package v5

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestTUICv5PacketEncodeDecodeBytesLenAndAssocID(t *testing.T) {
	cases := []struct {
		name    string
		addr    Address
		payload []byte
	}{
		{
			name:    "ipv4",
			addr:    NewAddressAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte{1, 2, 3, 4}), 443)),
			payload: bytes.Repeat([]byte("a"), 1100),
		},
		{
			name:    "ipv6",
			addr:    NewAddressAddrPort(netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), 53)),
			payload: []byte("ipv6-payload"),
		},
		{
			name:    "domain",
			addr:    Address{TYPE: AtypDomainName, ADDR: append([]byte{11}, []byte("example.com")...), PORT: 8080},
			payload: []byte("domain-payload"),
		},
		{
			name:    "domain-254",
			addr:    Address{TYPE: AtypDomainName, ADDR: append([]byte{254}, bytes.Repeat([]byte("a"), 254)...), PORT: 8080},
			payload: []byte("d254"),
		},
		{
			name:    "domain-255",
			addr:    Address{TYPE: AtypDomainName, ADDR: append([]byte{255}, bytes.Repeat([]byte("b"), 255)...), PORT: 8080},
			payload: []byte("d255"),
		},
		{
			name:    "none-frag",
			addr:    Address{TYPE: AtypNone},
			payload: []byte("frag-tail"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt := NewPacket(0x1234, 0x5678, 1, 0, uint16(len(tc.payload)), tc.addr, tc.payload)
			var buf bytes.Buffer
			if err := pkt.WriteTo(&buf); err != nil {
				t.Fatalf("WriteTo error: %v", err)
			}
			raw := buf.Bytes()
			if pkt.BytesLen() != len(raw) {
				t.Fatalf("BytesLen()=%d != encoded len=%d", pkt.BytesLen(), len(raw))
			}

			assocID, ok := ParsePacketAssocID(raw)
			if !ok || assocID != 0x1234 {
				t.Fatalf("ParsePacketAssocID=(%#x, %v), want (0x1234, true)", assocID, ok)
			}
			// Truncated datagram must fail validation
			if _, ok := ParsePacketAssocID(raw[:len(raw)-1]); ok {
				t.Fatalf("expected truncated datagram to fail ParsePacketAssocID")
			}

			decoded, err := ReadPacket(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("ReadPacket error: %v", err)
			}
			if decoded.ASSOC_ID != pkt.ASSOC_ID || decoded.PKT_ID != pkt.PKT_ID || !bytes.Equal(decoded.DATA, tc.payload) {
				t.Fatalf("decoded packet mismatch: got %+v", decoded)
			}
		})
	}
}
