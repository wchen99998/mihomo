package common

import (
	"runtime"
	"testing"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDomainSuffixMatchEdgeCases(t *testing.T) {
	cases := []struct {
		suffix string
		host   string
		want   bool
	}{
		{"google.com", "google.com", true},
		{"google.com", "www.google.com", true},
		{"google.com", "a.b.google.com", true},
		{"google.com", "WWW.GOOGLE.COM", true},
		{"GOOGLE.COM", "Sub.Google.Com", true},
		{"google.com", "notgoogle.com", false},
		{"google.com", "oogle.com", false},
		{"google.com", "", false},
		{"very-long-domain-suffix-exceeding-32-bytes.example.com", "api.very-long-domain-suffix-exceeding-32-bytes.example.com", true},
		{"very-long-domain-suffix-exceeding-32-bytes.example.com", "api.xvery-long-domain-suffix-exceeding-32-bytes.example.com", false},
		// Unicode case-folding including byte-length-changing İ (U+0130 -> i) & K (U+212A -> k)
		{"example.测试", "WWW.EXAMPLE.测试", true},
		{"i.example.com", "İ.example.com", true},
		{"k.example.com", "\u212a.example.com", true},
	}

	for _, tc := range cases {
		r := NewDomainSuffix(tc.suffix, "PROXY")
		matched, adapter := r.Match(&C.Metadata{Host: tc.host}, C.RuleMatchHelper{})
		assert.Equal(t, tc.want, matched, "suffix=%q host=%q", tc.suffix, tc.host)
		assert.Equal(t, "PROXY", adapter)
	}
}

func TestParseRulePayloadTrimInPlace(t *testing.T) {
	tp, payload, target, params := ParseRulePayload(" DOMAIN-SUFFIX , example.com , PROXY , no-resolve ", true)
	assert.Equal(t, "DOMAIN-SUFFIX", tp)
	assert.Equal(t, "example.com", payload)
	assert.Equal(t, "PROXY", target)
	assert.Equal(t, []string{"no-resolve"}, params)

	tp, payload, target, params = ParseRulePayload(" DOMAIN-REGEX , ^a,b$ , DIRECT ", true)
	assert.Equal(t, "DOMAIN-REGEX", tp)
	assert.Equal(t, "^a,b$", payload)
	assert.Equal(t, "DIRECT", target)
	assert.Empty(t, params)

	tp, payload, target, params = ParseRulePayload(" MATCH , DIRECT ", true)
	assert.Equal(t, "MATCH", tp)
	assert.Equal(t, "", payload)
	assert.Equal(t, "DIRECT", target)
	assert.Empty(t, params)
}

type mockGeoSiteLoader struct {
	version int
	data    map[string][]*router.Domain
}

func (m *mockGeoSiteLoader) LoadSiteByPath(filename, list string) ([]*router.Domain, error) {
	return m.data[list], nil
}
func (m *mockGeoSiteLoader) LoadSiteByBytes(geositeBytes []byte, list string) ([]*router.Domain, error) {
	return m.data[list], nil
}
func (m *mockGeoSiteLoader) LoadIPByPath(filename, country string) ([]*router.CIDR, error) {
	return nil, nil
}
func (m *mockGeoSiteLoader) LoadIPByBytes(geoipBytes []byte, country string) ([]*router.CIDR, error) {
	return nil, nil
}

func TestGEOSITEPreparsedSelectorAndCacheInvalidation(t *testing.T) {
	prevLoader := geodata.LoaderName()
	defer func() {
		geodata.SetLoader(prevLoader)
		geodata.ClearGeoSiteCache()
	}()

	loader := &mockGeoSiteLoader{
		version: 1,
		data: map[string][]*router.Domain{
			"testlist": {
				{
					Type:  router.Domain_Domain,
					Value: "alpha.example.com",
					Attribute: []*router.Domain_Attribute{
						{Key: "ads"},
					},
				},
			},
		},
	}
	geodata.RegisterGeoDataLoaderImplementationCreator("mock_geosite_test", func() geodata.LoaderImplementation {
		return loader
	})
	geodata.SetLoader("mock_geosite_test")
	geodata.ClearGeoSiteCache()

	sel, err := geodata.ParseGeoSiteSelector("TestList@ADS")
	require.NoError(t, err)
	gs := &GEOSITE{country: "TestList@ADS", selector: sel, adapter: "REJECT"}

	assert.True(t, gs.MatchDomain("sub.alpha.example.com"))
	assert.False(t, gs.MatchDomain("beta.example.com"))

	// Negated selector
	notSel, err := geodata.ParseGeoSiteSelector("!TestList@ADS")
	require.NoError(t, err)
	notGS := &GEOSITE{country: "!TestList@ADS", selector: notSel, adapter: "DIRECT"}
	assert.False(t, notGS.MatchDomain("sub.alpha.example.com"))
	assert.True(t, notGS.MatchDomain("beta.example.com"))

	// Update underlying data and clear cache: cached pointer must invalidate immediately.
	loader.data["testlist"] = []*router.Domain{
		{
			Type:  router.Domain_Domain,
			Value: "beta.example.com",
			Attribute: []*router.Domain_Attribute{
				{Key: "ads"},
			},
		},
	}
	geodata.ClearGeoSiteCache()

	assert.False(t, gs.MatchDomain("sub.alpha.example.com"))
	assert.True(t, gs.MatchDomain("sub.beta.example.com"))
	assert.True(t, notGS.MatchDomain("sub.alpha.example.com"))
	assert.False(t, notGS.MatchDomain("sub.beta.example.com"))

	// Verify ClearGeoSiteCache() allows GC to reclaim obsolete compiled entry even
	// if gs is kept alive and never queried again (weak.Pointer does not pin it).
	cachedSnap := gs.cached.Load()
	require.NotNil(t, cachedSnap)
	oldWeak := cachedSnap.entry
	require.NotNil(t, oldWeak.Value())
	cachedSnap = nil
	geodata.ClearGeoSiteCache()
	for i := 0; i < 10 && oldWeak.Value() != nil; i++ {
		runtime.GC()
	}
	assert.Nil(t, oldWeak.Value(), "obsolete GeoSiteEntry must be GC'd after ClearGeoSiteCache even while GEOSITE rule stays alive")
	runtime.KeepAlive(gs)
}

func BenchmarkDomainSuffixMatch(b *testing.B) {
	longSuffix := NewDomainSuffix("very-long-domain-suffix-exceeding-32-bytes.example.com", "PROXY")
	shortSuffix := NewDomainSuffix("google.com", "PROXY")
	mLower := &C.Metadata{Host: "api.very-long-domain-suffix-exceeding-32-bytes.example.com"}
	mMixed := &C.Metadata{Host: "WWW.GOOGLE.COM"}
	mMiss := &C.Metadata{Host: "www.example.net"}

	b.Run("long_suffix_hit", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			ok, _ := longSuffix.Match(mLower, C.RuleMatchHelper{})
			if !ok {
				b.Fatal("expected match")
			}
		}
	})
	b.Run("mixed_case_hit", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			ok, _ := shortSuffix.Match(mMixed, C.RuleMatchHelper{})
			if !ok {
				b.Fatal("expected match")
			}
		}
	})
	b.Run("miss", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			ok, _ := shortSuffix.Match(mMiss, C.RuleMatchHelper{})
			if ok {
				b.Fatal("expected miss")
			}
		}
	})
}

func BenchmarkParseRulePayload(b *testing.B) {
	const raw = "DOMAIN-SUFFIX,api.example.com,PROXY,no-resolve"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, _, _ = ParseRulePayload(raw, true)
	}
}

func BenchmarkGEOSITEMatchDomain(b *testing.B) {
	prevLoader := geodata.LoaderName()
	defer func() {
		geodata.SetLoader(prevLoader)
		geodata.ClearGeoSiteCache()
	}()
	loader := &mockGeoSiteLoader{
		data: map[string][]*router.Domain{
			"benchlist": {
				{Type: router.Domain_Domain, Value: "example.com", Attribute: []*router.Domain_Attribute{{Key: "ads"}}},
			},
		},
	}
	geodata.RegisterGeoDataLoaderImplementationCreator("mock_geosite_bench", func() geodata.LoaderImplementation {
		return loader
	})
	geodata.SetLoader("mock_geosite_bench")
	geodata.ClearGeoSiteCache()

	sel, err := geodata.ParseGeoSiteSelector("benchlist@ads")
	require.NoError(b, err)
	gs := &GEOSITE{country: "benchlist@ads", selector: sel, adapter: "REJECT"}
	require.True(b, gs.MatchDomain("sub.example.com"))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !gs.MatchDomain("sub.example.com") {
			b.Fatal("expected match")
		}
	}
}
