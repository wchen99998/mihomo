package config

import (
	"fmt"
	"runtime"
	"testing"
	"unsafe"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

func makeSyntheticRules(n int) []string {
	// Pad each YAML rule line like realistic config entries with comments/spacing/params.
	lines := make([]string, 0, n)
	for i := 0; i < n; i++ {
		switch i % 3 {
		case 0:
			lines = append(lines, fmt.Sprintf("DOMAIN-SUFFIX,service-%05d.example.com,DIRECT", i))
		case 1:
			lines = append(lines, fmt.Sprintf("DOMAIN,host-%05d.internal.example.org,REJECT", i))
		default:
			lines = append(lines, fmt.Sprintf("IP-CIDR,10.%d.%d.0/24,DIRECT,no-resolve", (i/256)%256, i%256))
		}
	}
	return lines
}

func testDirectRejectProxies() map[string]C.Proxy {
	return map[string]C.Proxy{
		"DIRECT": adapter.NewProxy(outbound.NewDirect()),
		"REJECT": adapter.NewProxy(outbound.NewReject()),
	}
}

func TestParseRules_TargetInternedAndPayloadDetached(t *testing.T) {
	proxies := testDirectRejectProxies()
	lines := makeSyntheticRules(300)

	// Record backing data pointers of original raw YAML lines.
	origStarts := make([]uintptr, len(lines))
	origEnds := make([]uintptr, len(lines))
	for i, s := range lines {
		ptr := uintptr(unsafe.Pointer(unsafe.StringData(s)))
		origStarts[i] = ptr
		origEnds[i] = ptr + uintptr(len(s))
	}

	rules, err := parseRules(lines, proxies, map[string]P.RuleProvider{}, map[string][]C.Rule{}, "rules")
	require.NoError(t, err)
	require.Len(t, rules, len(lines))

	for i, r := range rules {
		adPtr := uintptr(unsafe.Pointer(unsafe.StringData(r.Adapter())))
		require.False(t, adPtr >= origStarts[i] && adPtr < origEnds[i], "rule[%d] adapter pins original YAML line", i)

		if p := r.Payload(); p != "" && r.RuleType() != C.IPCIDR {
			pPtr := uintptr(unsafe.Pointer(unsafe.StringData(p)))
			require.False(t, pPtr >= origStarts[i] && pPtr < origEnds[i], "rule[%d] payload pins original YAML line", i)
		}
	}
}

func TestParseRules_RetainedHeap15k(t *testing.T) {
	proxies := testDirectRejectProxies()
	const count = 15000

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	rules, err := func() ([]C.Rule, error) {
		lines := makeSyntheticRules(count)
		return parseRules(lines, proxies, map[string]P.RuleProvider{}, map[string][]C.Rule{}, "rules")
	}()
	require.NoError(t, err)
	require.Len(t, rules, count)

	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(rules)

	deltaKiB := int64(after.HeapAlloc-before.HeapAlloc) / 1024
	t.Logf("parseRules(%d rules): retained HeapAlloc delta = %d KiB (%.1f B/rule)", count, deltaKiB, float64(after.HeapAlloc-before.HeapAlloc)/float64(count))
}

func BenchmarkParseRules_15k(b *testing.B) {
	proxies := testDirectRejectProxies()
	lines := makeSyntheticRules(15000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rules, err := parseRules(lines, proxies, map[string]P.RuleProvider{}, map[string][]C.Rule{}, "rules")
		if err != nil || len(rules) != len(lines) {
			b.Fatalf("parseRules failed: len=%d err=%v", len(rules), err)
		}
	}
}
