package cidr

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestFlatCIDRTableRoundTripAndMatch(t *testing.T) {
	set := NewIpCidrSet()
	cidrs := []string{
		"10.0.0.0/8",
		"192.168.1.0/24",
		"192.168.2.0/24",
		"2001:db8::/32",
		"::1/128",
	}
	for _, c := range cidrs {
		if err := set.AddIpCidrForString(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := set.Merge(); err != nil {
		t.Fatal(err)
	}

	raw, err := EncodeFlatIPSet(set)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := LoadFlatCIDRTable(raw)
	if err != nil {
		t.Fatal(err)
	}
	// 192.168.1.0/24 and 192.168.2.0/24 are adjacent and coalesce into 1 range,
	// leaving 4 disjoint ranges total (::1/128, 10/8, 192.168.1-2, 2001:db8::/32).
	if tbl.Count() != 4 {
		t.Fatalf("expected 4 coalesced ranges, got %d", tbl.Count())
	}

	cases := []struct {
		ip   string
		want bool
	}{
		{"::1", true},
		{"::2", false},
		{"10.1.2.3", true},
		{"11.0.0.1", false},
		{"192.168.1.255", true},
		{"192.168.2.0", true},
		{"192.168.3.1", false},
		{"2001:db8::1", true},
		{"2001:db9::1", false},
		{"::ffff:10.0.0.1", true},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := tbl.MatchIp(addr); got != tc.want {
			t.Errorf("MatchIp(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}

	// Reject corrupted length.
	if _, err := LoadFlatCIDRTable(raw[:len(raw)-1]); err == nil {
		t.Fatal("expected error for truncated flat table")
	}
}

func BenchmarkFlatCIDRTableMatch8192(b *testing.B) {
	set := NewIpCidrSet()
	for i := 0; i < 8192; i++ {
		a := (i >> 8) & 0xff
		c := (i & 0xff)
		// Non-adjacent /24s (stride 2 on third octet) so they do not coalesce.
		prefix := fmt.Sprintf("%d.%d.%d.0/25", 1+(a%200), c, (i*2)&0xfe)
		if err := set.AddIpCidrForString(prefix); err != nil {
			b.Fatal(err)
		}
	}
	if err := set.Merge(); err != nil {
		b.Fatal(err)
	}
	raw, err := EncodeFlatIPSet(set)
	if err != nil {
		b.Fatal(err)
	}
	tbl, err := LoadFlatCIDRTable(raw)
	if err != nil {
		b.Fatal(err)
	}
	hitIP := netip.MustParseAddr("17.16.32.42")
	missIP := netip.MustParseAddr("203.0.113.7")

	b.Run("Hit", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = tbl.IsContain(hitIP)
		}
	})
	b.Run("Miss", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = tbl.IsContain(missIP)
		}
	})
	b.Run("IpCidrSet_Hit", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = set.IsContain(hitIP)
		}
	})
}
