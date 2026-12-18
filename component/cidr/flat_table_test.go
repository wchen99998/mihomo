package cidr

import (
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
	// leaving 3 disjoint ranges total.
	if tbl.Count() != 3 {
		t.Fatalf("expected 3 coalesced ranges, got %d", tbl.Count())
	}

	cases := []struct {
		ip   string
		want bool
	}{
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
