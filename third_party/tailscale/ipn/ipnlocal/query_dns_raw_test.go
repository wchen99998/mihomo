package ipnlocal

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/metacubex/tailscale/health"
	"github.com/metacubex/tailscale/net/dns"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/net/tsdial"
	"github.com/metacubex/tailscale/tsd"
	"github.com/metacubex/tailscale/util/dnsname"
	"github.com/metacubex/tailscale/util/eventbus"
)

func buildRawDNSQuery(t *testing.T, id uint16, names ...string) []byte {
	t.Helper()
	var qs []dnsmessage.Question
	for _, n := range names {
		qs = append(qs, dnsmessage.Question{
			Name:  dnsmessage.MustNewName(n),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		})
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: qs,
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	return raw
}

func TestQueryDNSRawValidationAndResolution(t *testing.T) {
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	sys := tsd.NewSystemWithBus(bus)
	noopOS, err := dns.NewNoopManager()
	if err != nil {
		t.Fatalf("NewNoopManager: %v", err)
	}
	ht := health.NewTracker(bus)
	dialer := &tsdial.Dialer{Logf: t.Logf}
	dialer.SetNetMon(netmon.NewStatic())
	mgr := dns.NewManager(t.Logf, noopOS, ht, dialer, nil, nil, "linux", bus)
	t.Cleanup(func() { _ = mgr.Down() })

	wantIP := netip.MustParseAddr("100.64.1.2")
	if err := mgr.Set(dns.Config{
		Hosts: map[dnsname.FQDN][]netip.Addr{
			"peer.tailnet.ts.net.": {wantIP},
		},
	}); err != nil {
		t.Fatalf("mgr.Set: %v", err)
	}
	sys.Set(mgr)

	lb := &LocalBackend{sys: sys}
	ctx := context.Background()

	// Short query rejected.
	if _, err := lb.QueryDNSRaw(ctx, []byte{1, 2, 3}); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("short query err = %v; want too short", err)
	}

	// Zero-question query rejected.
	zeroQ := buildRawDNSQuery(t, 0x1111)
	if _, err := lb.QueryDNSRaw(ctx, zeroQ); err == nil {
		t.Fatalf("zero-question query succeeded; want error")
	}

	// Multi-question query rejected.
	multiQ := buildRawDNSQuery(t, 0x2222, "a.example.", "b.example.")
	if _, err := lb.QueryDNSRaw(ctx, multiQ); err == nil || !strings.Contains(err.Error(), "multiple questions") {
		t.Fatalf("multi-question query err = %v; want multiple questions error", err)
	}

	// Valid single-question query resolves via MagicDNS and preserves TxID.
	const wantTxID uint16 = 0xBEEF
	rawQ := buildRawDNSQuery(t, wantTxID, "peer.tailnet.ts.net.")
	origCopy := append([]byte(nil), rawQ...)
	resp, err := lb.QueryDNSRaw(ctx, rawQ)
	if err != nil {
		t.Fatalf("QueryDNSRaw valid query failed: %v", err)
	}
	if string(rawQ) != string(origCopy) {
		t.Fatalf("QueryDNSRaw mutated caller rawQuery buffer")
	}

	var parsed dnsmessage.Message
	if err := parsed.Unpack(resp); err != nil {
		t.Fatalf("Unpack response: %v", err)
	}
	if parsed.Header.ID != wantTxID {
		t.Fatalf("response TxID = 0x%x; want 0x%x", parsed.Header.ID, wantTxID)
	}
	if len(parsed.Answers) != 1 {
		t.Fatalf("answers = %d; want 1", len(parsed.Answers))
	}
	aRec, ok := parsed.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("answer body type = %T; want *dnsmessage.AResource", parsed.Answers[0].Body)
	}
	if got := netip.AddrFrom4(aRec.A); got != wantIP {
		t.Fatalf("resolved IP = %v; want %v", got, wantIP)
	}
}
