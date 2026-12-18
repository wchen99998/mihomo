package provider

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testParseRule(tp, payload, target string, params []string, subRules map[string][]C.Rule) (C.Rule, error) {
	switch tp {
	case "DOMAIN":
		return common.NewDomain(payload, target), nil
	case "DOMAIN-SUFFIX":
		return common.NewDomainSuffix(payload, target), nil
	case "DOMAIN-KEYWORD":
		return common.NewDomainKeyword(payload, target), nil
	case "IP-CIDR", "IP-CIDR6":
		isSrc, noResolve := common.ParseParams(params)
		return common.NewIPCIDR(payload, target, common.WithIPCIDRSourceIP(isSrc), common.WithIPCIDRNoResolve(noResolve))
	default:
		return nil, fmt.Errorf("unsupported test rule: %s", tp)
	}
}

func TestClassicalStrategyHomogeneousDomainParity(t *testing.T) {
	entries := []string{
		"DOMAIN,exact.example.com",
		"DOMAIN-SUFFIX,suffix.example.com",
		// Duplicate domain+suffix in both orders: suffix must win over exact.
		"DOMAIN,both1.example.com",
		"DOMAIN-SUFFIX,both1.example.com",
		"DOMAIN-SUFFIX,both2.example.com",
		"DOMAIN,both2.example.com",
		// Leading dot suffix edge case
		"DOMAIN-SUFFIX,.lead.example.com",
		// Unicode domain
		"DOMAIN-SUFFIX,测试.example.com",
	}

	indexed := NewClassicalStrategy(testParseRule)
	var linear []C.Rule
	for _, e := range entries {
		indexed.Insert(e)
		r, err := indexed.payloadToRule(e)
		require.NoError(t, err)
		linear = append(linear, r)
	}
	indexed.FinishInsert()

	assert.Equal(t, len(entries), indexed.Count())
	assert.NotNil(t, indexed.domains, "homogeneous Domain/DomainSuffix provider should be indexed")
	assert.Nil(t, indexed.rules, "original rule slice should be released after indexing")

	longHost := strings.Repeat("a", 260) + ".suffix.example.com"
	hosts := []string{
		"exact.example.com",
		"EXACT.EXAMPLE.COM",
		"sub.exact.example.com",
		"suffix.example.com",
		"sub.suffix.example.com",
		"SUB.SUFFIX.EXAMPLE.COM",
		"notsuffix.example.com",
		"both1.example.com",
		"sub.both1.example.com",
		"both2.example.com",
		"sub.both2.example.com",
		".lead.example.com",
		"a..lead.example.com",
		"a.lead.example.com",
		"SUB.测试.EXAMPLE.COM",
		longHost,
		"",
		"miss.example.net",
	}

	for _, h := range hosts {
		meta := &C.Metadata{Host: h}
		want := false
		for _, r := range linear {
			if m, _ := r.Match(meta, C.RuleMatchHelper{}); m {
				want = true
				break
			}
		}
		got := indexed.Match(meta, C.RuleMatchHelper{})
		assert.Equal(t, want, got, "host=%q", h)
	}

	indexed.Reset()
	assert.Equal(t, 0, indexed.Count())
	assert.Nil(t, indexed.domains)
	assert.False(t, indexed.Match(&C.Metadata{Host: "exact.example.com"}, C.RuleMatchHelper{}))
}

func TestClassicalStrategyMixedNotIndexed(t *testing.T) {
	s := NewClassicalStrategy(testParseRule)
	s.Insert("DOMAIN-SUFFIX,example.com")
	s.Insert("IP-CIDR,10.0.0.0/8")
	s.FinishInsert()

	assert.Nil(t, s.domains, "mixed classical provider must stay on linear path")
	assert.Len(t, s.rules, 2)

	resolved := false
	helper := C.RuleMatchHelper{ResolveIP: func() { resolved = true }}
	assert.True(t, s.Match(&C.Metadata{Host: "www.example.com"}, helper))
	assert.False(t, resolved, "ResolveIP must not run when earlier DOMAIN-SUFFIX matches")

	assert.False(t, s.Match(&C.Metadata{Host: "miss.net"}, helper))
	assert.True(t, resolved, "ResolveIP must run for non-no-resolve IP-CIDR")
}

func TestClassicalStrategyInsertAfterFinishInsert(t *testing.T) {
	s := NewClassicalStrategy(testParseRule)
	s.Insert("DOMAIN,a.example.com")
	s.Insert("DOMAIN-SUFFIX,b.example.com")
	s.FinishInsert()
	require.NotNil(t, s.domains)

	// Insert additional domain & suffix after FinishInsert and call FinishInsert again.
	s.Insert("DOMAIN,c.example.com")
	s.Insert("DOMAIN-SUFFIX,d.example.com")
	s.FinishInsert()
	assert.Equal(t, 4, s.Count())
	assert.True(t, s.Match(&C.Metadata{Host: "a.example.com"}, C.RuleMatchHelper{}))
	assert.True(t, s.Match(&C.Metadata{Host: "sub.b.example.com"}, C.RuleMatchHelper{}))
	assert.True(t, s.Match(&C.Metadata{Host: "c.example.com"}, C.RuleMatchHelper{}))
	assert.True(t, s.Match(&C.Metadata{Host: "sub.d.example.com"}, C.RuleMatchHelper{}))

	// Insert a non-domain rule after FinishInsert: must reconstruct linear rules without losing domains.
	s.Insert("IP-CIDR,10.0.0.0/8,no-resolve")
	s.FinishInsert()
	assert.Nil(t, s.domains)
	assert.Equal(t, 5, s.Count())
	assert.True(t, s.Match(&C.Metadata{Host: "a.example.com"}, C.RuleMatchHelper{}))
	assert.True(t, s.Match(&C.Metadata{Host: "sub.d.example.com"}, C.RuleMatchHelper{}))
	assert.True(t, s.Match(&C.Metadata{DstIP: netip.MustParseAddr("10.1.2.3")}, C.RuleMatchHelper{}))
}

func TestRuleSetProviderReloadConcurrentRace(t *testing.T) {
	prevTunnel := tunnel
	defer func() { tunnel = prevTunnel }()

	bp := &baseProvider{behavior: P.Domain}
	s1 := NewDomainStrategy()
	s1.Insert("+.one.example.com")
	s1.FinishInsert()
	s2 := NewDomainStrategy()
	s2.Insert("+.two.example.com")
	s2.FinishInsert()
	bp.storeStrategy(s1)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if id == 0 {
					if i%2 == 0 {
						bp.storeStrategy(s2)
					} else {
						bp.storeStrategy(s1)
					}
				} else {
					_ = bp.Count()
					_ = bp.Strategy()
					_ = bp.Match(&C.Metadata{Host: "a.one.example.com"}, C.RuleMatchHelper{})
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestInlineProviderUpdateMarshalJSONRace(t *testing.T) {
	ip := NewInlineProvider("inline-race", P.Domain, []string{"+.example.com"}, testParseRule).(*InlineProvider)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if id%2 == 0 {
					_ = ip.Update()
				} else {
					_, err := ip.MarshalJSON()
					assert.NoError(t, err)
				}
			}
		}(g)
	}
	wg.Wait()
}

type mockTunnel struct {
	providers map[string]P.RuleProvider
}

func (m *mockTunnel) Providers() map[string]P.ProxyProvider    { return nil }
func (m *mockTunnel) RuleProviders() map[string]P.RuleProvider { return m.providers }
func (m *mockTunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] {
	return nil
}

func TestRuleSetMatchDomainAndMatchIpFastPath(t *testing.T) {
	prevTunnel := tunnel
	defer func() { tunnel = prevTunnel }()

	domProv := NewInlineProvider("dom", P.Domain, []string{"+.example.com", "exact.test"}, testParseRule)
	ipProv := NewInlineProvider("ip", P.IPCIDR, []string{"10.0.0.0/8", "2001:db8::/32"}, testParseRule)
	clsProv := NewInlineProvider("cls", P.Classical, []string{"DOMAIN-SUFFIX,cls.example.com"}, testParseRule)

	SetTunnel(&mockTunnel{providers: map[string]P.RuleProvider{
		"dom": domProv,
		"ip":  ipProv,
		"cls": clsProv,
	}})

	rsDom, err := NewRuleSet("dom", "PROXY", false, false)
	require.NoError(t, err)
	assert.True(t, rsDom.MatchDomain("WWW.EXAMPLE.COM"))
	assert.True(t, rsDom.MatchDomain("exact.test"))
	assert.False(t, rsDom.MatchDomain("other.net"))

	rsCls, err := NewRuleSet("cls", "PROXY", false, false)
	require.NoError(t, err)
	assert.True(t, rsCls.MatchDomain("API.CLS.EXAMPLE.COM"))
	assert.False(t, rsCls.MatchDomain("other.net"))

	rsIP, err := NewRuleSet("ip", "DIRECT", false, true)
	require.NoError(t, err)
	assert.True(t, rsIP.MatchIp(netip.MustParseAddr("10.1.2.3")))
	assert.True(t, rsIP.MatchIp(netip.MustParseAddr("2001:db8::1")))
	assert.False(t, rsIP.MatchIp(netip.MustParseAddr("8.8.8.8")))
	assert.False(t, rsIP.MatchIp(netip.Addr{}))

	// isSrc=true must keep existing SwapSrcDst behavior (DstIP swapped to SrcIP, DstIP becomes zero).
	rsSrcIP, err := NewRuleSet("ip", "DIRECT", true, true)
	require.NoError(t, err)
	assert.False(t, rsSrcIP.MatchIp(netip.MustParseAddr("10.1.2.3")))
}

func BenchmarkClassicalStrategy50kMiss(b *testing.B) {
	s := NewClassicalStrategy(testParseRule)
	for i := 0; i < 50000; i++ {
		s.Insert(fmt.Sprintf("DOMAIN-SUFFIX,example%05d.net", i))
	}
	s.FinishInsert()

	mLower := &C.Metadata{Host: "www.example.com"}
	mMixed := &C.Metadata{Host: "WWW.Example.com"}

	b.Run("lowercase_miss", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if s.Match(mLower, C.RuleMatchHelper{}) {
				b.Fatal("unexpected match")
			}
		}
	})
	b.Run("mixed_case_miss", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if s.Match(mMixed, C.RuleMatchHelper{}) {
				b.Fatal("unexpected match")
			}
		}
	})
}

func BenchmarkRuleSetFastPath(b *testing.B) {
	prevTunnel := tunnel
	defer func() { tunnel = prevTunnel }()

	domList := make([]string, 10000)
	for i := range domList {
		domList[i] = fmt.Sprintf("+.%d.example.com", i)
	}
	domProv := NewInlineProvider("dom", P.Domain, domList, testParseRule)
	ipProv := NewInlineProvider("ip", P.IPCIDR, []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, testParseRule)
	SetTunnel(&mockTunnel{providers: map[string]P.RuleProvider{
		"dom": domProv,
		"ip":  ipProv,
	}})

	rsDom, _ := NewRuleSet("dom", "PROXY", false, false)
	rsIP, _ := NewRuleSet("ip", "DIRECT", false, true)
	ip := netip.MustParseAddr("10.1.2.3")

	b.Run("MatchDomain_mixed", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !rsDom.MatchDomain("WWW.4242.EXAMPLE.COM") {
				b.Fatal("expected match")
			}
		}
	})
	b.Run("MatchIp", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !rsIP.MatchIp(ip) {
				b.Fatal("expected match")
			}
		}
	})
}
