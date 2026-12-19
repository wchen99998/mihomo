package dns

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/component/fakeip"
	C "github.com/metacubex/mihomo/constant"
	icontext "github.com/metacubex/mihomo/context"
	"github.com/metacubex/mihomo/log"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockDNSClient struct {
	addr  string
	calls atomic.Int64
	fn    func(ctx context.Context, m *D.Msg) (*D.Msg, error)
}

func (c *mockDNSClient) Address() string  { return c.addr }
func (c *mockDNSClient) ResetConnection() {}
func (c *mockDNSClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	c.calls.Add(1)
	return c.fn(ctx, m)
}

func makeAResponse(fqdn, ip string, ttl uint32, withOPT bool) *D.Msg {
	m := new(D.Msg)
	m.SetQuestion(fqdn, D.TypeA)
	m.Response = true
	m.Answer = []D.RR{
		&D.A{
			Hdr: D.RR_Header{Name: fqdn, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: ttl},
			A:   net.ParseIP(ip).To4(),
		},
	}
	if withOPT {
		m.SetEdns0(1232, false)
	}
	return m
}

func makeAAAAResponse(fqdn, ip string, ttl uint32) *D.Msg {
	m := new(D.Msg)
	m.SetQuestion(fqdn, D.TypeAAAA)
	m.Response = true
	m.Answer = []D.RR{
		&D.AAAA{
			Hdr:  D.RR_Header{Name: fqdn, Rrtype: D.TypeAAAA, Class: D.ClassINET, Ttl: ttl},
			AAAA: net.ParseIP(ip).To16(),
		},
	}
	return m
}

func TestPutMsgToCacheFiltersOPTAndZeroTTL(t *testing.T) {
	cache := Config{}.newCache()

	// 1. Zero-TTL response with OPT should not be cached and should not mutate caller msg.
	zeroMsg := makeAResponse("zero.example.com.", "1.2.3.4", 0, true)
	qZero := zeroMsg.Question[0]
	putMsgToCache(cache, qZero, zeroMsg)
	_, _, hit := getMsgFromCache(cache, qZero)
	assert.False(t, hit)
	assert.NotNil(t, zeroMsg.IsEdns0(), "caller msg OPT must not be mutated")

	// 2. Normal response with OPT + non-OPT extra: OPT stripped, non-OPT extra preserved, caller untouched.
	resp := makeAResponse("opt.example.com.", "1.2.3.4", 60, true)
	extraA := &D.A{
		Hdr: D.RR_Header{Name: "glue.example.com.", Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 30},
		A:   net.ParseIP("5.6.7.8").To4(),
	}
	resp.Extra = append(resp.Extra, extraA)
	qOpt := resp.Question[0]
	putMsgToCache(cache, qOpt, resp)

	assert.Len(t, resp.Extra, 2, "caller msg Extra must remain untouched")
	cached, expire, hit := getMsgFromCache(cache, qOpt)
	require.True(t, hit)
	require.NotNil(t, cached)
	assert.Nil(t, cached.IsEdns0(), "cached msg must not contain OPT")
	require.Len(t, cached.Extra, 1)
	assert.Equal(t, "glue.example.com.", cached.Extra[0].Header().Name)
	assert.True(t, time.Until(expire) <= 31*time.Second && time.Until(expire) > 25*time.Second)

	// 3. SERVFAIL cached for 5s even with empty Answer.
	sf := new(D.Msg)
	sf.SetQuestion("fail.example.com.", D.TypeA)
	sf.Rcode = D.RcodeServerFailure
	putMsgToCache(cache, sf.Question[0], sf)
	cachedSF, expireSF, hit := getMsgFromCache(cache, sf.Question[0])
	require.True(t, hit)
	assert.Equal(t, D.RcodeServerFailure, cachedSF.Rcode)
	assert.True(t, time.Until(expireSF) <= 6*time.Second)

	// 4. ACME challenge TXT is never cached.
	acme := new(D.Msg)
	acme.SetQuestion("_acme-challenge.example.com.", D.TypeTXT)
	acme.Answer = []D.RR{
		&D.TXT{
			Hdr: D.RR_Header{Name: "_acme-challenge.example.com.", Rrtype: D.TypeTXT, Class: D.ClassINET, Ttl: 60},
			Txt: []string{"token"},
		},
	}
	putMsgToCache(cache, acme.Question[0], acme)
	_, _, hit = getMsgFromCache(cache, acme.Question[0])
	assert.False(t, hit)
}

func TestLookupIPReadOnlyCacheHitAndConcurrentRace(t *testing.T) {
	client := &mockDNSClient{
		addr: "mock://1",
		fn: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			q := m.Question[0]
			if q.Qtype == D.TypeAAAA {
				return makeAAAAResponse(q.Name, "2001:db8::1", 120), nil
			}
			return makeAResponse(q.Name, "93.184.216.34", 120, true), nil
		},
	}
	r := NewResolverFromClient(client)

	ctx := context.Background()
	ips, err := r.LookupIPv4(ctx, "example.com")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, ips)
	assert.Equal(t, int64(1), client.calls.Load())

	// Concurrent cache hits via LookupIPv4 + ExchangeContext (tests immutability under -race).
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if (id+j)%2 == 0 {
					got, err := r.LookupIPv4(ctx, "example.com")
					assert.NoError(t, err)
					assert.Len(t, got, 1)
				} else {
					q := new(D.Msg)
					q.SetQuestion("example.com.", D.TypeA)
					msg, err := r.ExchangeContext(ctx, q)
					assert.NoError(t, err)
					assert.Len(t, msg.Answer, 1)
					// Mutate returned copy to verify cache isolation.
					msg.Answer[0].Header().Ttl = 9999
				}
			}
		}(i)
	}
	wg.Wait()
	assert.Equal(t, int64(1), client.calls.Load(), "all subsequent lookups should hit cache")

	// Literal IPv4, IPv6, and zoned IPv6 fast-paths should never invoke upstream.
	litIPs, err := r.LookupIP(ctx, "1.1.1.1")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, litIPs)
	litV6, err := r.LookupIP(ctx, "::1")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("::1")}, litV6)
	litZoned, err := r.LookupIP(ctx, "fe80::1%en0")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("fe80::1%en0")}, litZoned)
	assert.Equal(t, int64(1), client.calls.Load())
}

func TestBackgroundRefreshIsolatesCallerMsgMutation(t *testing.T) {
	refreshed := make(chan string, 1)
	client := &mockDNSClient{
		addr: "mock://refresh",
		fn: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			name := m.Question[0].Name
			select {
			case refreshed <- name:
			default:
			}
			if name == "a.test." {
				return makeAResponse(name, "10.0.0.1", 60, false), nil
			}
			return makeAResponse(name, "10.0.0.2", 60, false), nil
		},
	}
	r := NewResolverFromClient(client)

	// Seed an already-expired entry for a.test.
	qA := D.Question{Name: "a.test.", Qtype: D.TypeA, Qclass: D.ClassINET}
	r.cache.SetWithExpire(makeQuestionCacheKey(qA), makeAResponse("a.test.", "10.0.0.99", 1, false), time.Now().Add(-time.Second))

	req := new(D.Msg)
	req.SetQuestion("a.test.", D.TypeA)
	resp, err := r.ExchangeContext(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)

	// Immediately mutate caller-owned req to b.test.
	req.SetQuestion("b.test.", D.TypeA)

	select {
	case gotName := <-refreshed:
		assert.Equal(t, "a.test.", gotName, "background refresh must use snapshotted a.test., not mutated b.test.")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stale background refresh")
	}

	// Poll briefly for cache write to complete and confirm a.test. cached 10.0.0.1 (not 10.0.0.2).
	assert.Eventually(t, func() bool {
		cached, _, hit := getMsgFromCache(r.cache, qA)
		if !hit || cached == nil {
			return false
		}
		ips := msgToIP(cached)
		return len(ips) == 1 && ips[0] == netip.MustParseAddr("10.0.0.1")
	}, 2*time.Second, 5*time.Millisecond)
}

func TestBatchExchangeRCodeClientRace(t *testing.T) {
	normal := &mockDNSClient{
		addr: "mock://slow",
		fn: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			return makeAResponse(m.Question[0].Name, "1.2.3.4", 60, false), nil
		},
	}
	rc := newRCodeClient("refused")
	req := new(D.Msg)
	req.SetQuestion("rcode.test.", D.TypeA)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				msg, cacheable, err := batchExchange(context.Background(), []dnsClient{normal, rc}, req)
				assert.NoError(t, err)
				assert.False(t, cacheable)
				assert.Equal(t, D.RcodeRefused, msg.Rcode)
			}
		}()
	}
	wg.Wait()
	assert.False(t, req.Response, "caller request must not be mutated by rcodeClient")
}

func TestCloneMsgIsolatesEDNS0SubnetSlice(t *testing.T) {
	req := new(D.Msg)
	req.SetQuestion("ecs.test.", D.TypeA)
	ecsAddr := net.IP{203, 0, 113, 1}
	req.Extra = []D.RR{
		&D.OPT{
			Hdr: D.RR_Header{Name: ".", Rrtype: D.TypeOPT},
			Option: []D.EDNS0{
				&D.EDNS0_SUBNET{Code: D.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: ecsAddr},
			},
		},
	}

	cloned := cloneMsg(req)
	// Mutate caller's ECS byte slice immediately after cloning.
	ecsAddr[3] = 254

	opt := cloned.IsEdns0()
	require.NotNil(t, opt)
	require.Len(t, opt.Option, 1)
	sub, ok := opt.Option[0].(*D.EDNS0_SUBNET)
	require.True(t, ok)
	assert.Equal(t, "203.0.113.1", sub.Address.String(), "cloneMsg must deep-copy EDNS0_SUBNET bytes")
}

func TestDNSCacheKeyEscapedDotsAndRoot(t *testing.T) {
	assert.Equal(t,
		makeDNSCacheKey("", D.TypeA, D.ClassINET),
		makeDNSCacheKey(".", D.TypeA, D.ClassINET),
		"empty host and root must share the same canonical root key",
	)
	assert.Equal(t,
		makeDNSCacheKey("example.com", D.TypeA, D.ClassINET),
		makeDNSCacheKey("example.com.", D.TypeA, D.ClassINET),
	)
	// Escaped literal trailing dot: "a\." is NOT an FQDN, its FQDN is "a\..".
	kEscapedRel := makeDNSCacheKey(`a\.`, D.TypeA, D.ClassINET)
	kEscapedFQDN := makeDNSCacheKey(`a\..`, D.TypeA, D.ClassINET)
	kDanglingBS := makeDNSCacheKey(`a\`, D.TypeA, D.ClassINET)
	assert.Equal(t, kEscapedRel, kEscapedFQDN, "escaped dot host and its FQDN must match")
	assert.NotEqual(t, kEscapedRel, kDanglingBS, "escaped trailing dot must not be stripped into dangling backslash")

	// Even number of backslashes before dot: "a\\." IS an FQDN for "a\\".
	assert.Equal(t,
		makeDNSCacheKey(`a\\`, D.TypeA, D.ClassINET),
		makeDNSCacheKey(`a\\.`, D.TypeA, D.ClassINET),
	)
}

func TestMsgToIPLazyAlloc(t *testing.T) {
	cnameOnly := &D.Msg{
		Answer: []D.RR{
			&D.CNAME{
				Hdr:    D.RR_Header{Name: "a.example.", Rrtype: D.TypeCNAME, Class: D.ClassINET, Ttl: 60},
				Target: "b.example.",
			},
			&D.TXT{
				Hdr: D.RR_Header{Name: "a.example.", Rrtype: D.TypeTXT, Class: D.ClassINET, Ttl: 60},
				Txt: []string{"hello"},
			},
		},
	}
	assert.Nil(t, msgToIP(cnameOnly))
	allocs := testing.AllocsPerRun(50, func() {
		_ = msgToIP(cnameOnly)
	})
	assert.Equal(t, float64(0), allocs, "msgToIP must not allocate for answers with no A/AAAA records")

	mixed := &D.Msg{
		Answer: []D.RR{
			cnameOnly.Answer[0],
			&D.A{
				Hdr: D.RR_Header{Name: "b.example.", Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34").To4(),
			},
		},
	}
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, msgToIP(mixed))
}

func TestExchangeContextMultiQuestionFormErr(t *testing.T) {
	upstreamCalled := atomic.Int32{}
	client := &mockDNSClient{
		addr: "mock://multi",
		fn: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			upstreamCalled.Add(1)
			return makeAResponse(m.Question[0].Name, "1.1.1.1", 60, false), nil
		},
	}
	r := NewResolverFromClient(client)
	q := new(D.Msg)
	q.SetQuestion("one.example.", D.TypeA)
	q.Question = append(q.Question, D.Question{Name: "two.example.", Qtype: D.TypeA, Qclass: D.ClassINET})

	resp, err := r.ExchangeContext(context.Background(), q)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, D.RcodeFormatError, resp.Rcode)
	assert.Equal(t, int32(0), upstreamCalled.Load())

	svc := NewService(r, NewEnhancer(EnhancerConfig{IPv6: true, EnhancedMode: C.DNSNormal}))
	sResp, err := svc.ServeMsg(context.Background(), q)
	require.NoError(t, err)
	require.NotNil(t, sResp)
	assert.Equal(t, D.RcodeFormatError, sResp.Rcode)
}

func TestExchangeContextIsolatesContextualRequests(t *testing.T) {
	upstreamCalls := atomic.Int32{}
	client := &mockDNSClient{
		addr: "mock://ctx",
		fn: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			upstreamCalls.Add(1)
			if m.CheckingDisabled {
				return makeAResponse(m.Question[0].Name, "10.0.0.2", 60, false), nil
			}
			if opt := m.IsEdns0(); opt != nil && (opt.Do() || len(opt.Option) > 0) {
				return makeAResponse(m.Question[0].Name, "10.0.0.3", 60, false), nil
			}
			return makeAResponse(m.Question[0].Name, "10.0.0.1", 60, false), nil
		},
	}
	r := NewResolverFromClient(client)

	// 1. Prime cache with ordinary query.
	plain := new(D.Msg)
	plain.SetQuestion("ctx.example.", D.TypeA)
	plain.Id = 1001
	resp, err := r.ExchangeContext(context.Background(), plain)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.1")}, msgToIP(resp))
	assert.Equal(t, int32(1), upstreamCalls.Load())

	// 2. Plain query with empty EDNS0 OPT (DO=0, no options) MUST still hit cache and echo caller ID.
	plainEDNS := new(D.Msg)
	plainEDNS.SetQuestion("ctx.example.", D.TypeA)
	plainEDNS.Id = 2002
	plainEDNS.SetEdns0(1232, false)
	resp, err = r.ExchangeContext(context.Background(), plainEDNS)
	require.NoError(t, err)
	assert.Equal(t, uint16(2002), resp.Id)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.1")}, msgToIP(resp))
	assert.Equal(t, int32(1), upstreamCalls.Load(), "plain empty EDNS0 must hit shared cache")

	// 3. CD=1 MUST bypass shared cache and NOT overwrite it.
	cdReq := new(D.Msg)
	cdReq.SetQuestion("ctx.example.", D.TypeA)
	cdReq.CheckingDisabled = true
	resp, err = r.ExchangeContext(context.Background(), cdReq)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.2")}, msgToIP(resp))
	assert.Equal(t, int32(2), upstreamCalls.Load())

	// 4. DO=1 MUST bypass shared cache and NOT overwrite it.
	doReq := new(D.Msg)
	doReq.SetQuestion("ctx.example.", D.TypeA)
	doReq.SetEdns0(1232, true)
	resp, err = r.ExchangeContext(context.Background(), doReq)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.3")}, msgToIP(resp))
	assert.Equal(t, int32(3), upstreamCalls.Load())

	// 5. Client ECS MUST bypass shared cache and NOT overwrite it.
	ecsReq := new(D.Msg)
	ecsReq.SetQuestion("ctx.example.", D.TypeA)
	ecsReq.Extra = []D.RR{
		&D.OPT{
			Hdr: D.RR_Header{Name: ".", Rrtype: D.TypeOPT},
			Option: []D.EDNS0{
				&D.EDNS0_SUBNET{Code: D.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IP{203, 0, 113, 1}},
			},
		},
	}
	resp, err = r.ExchangeContext(context.Background(), ecsReq)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.3")}, msgToIP(resp))
	assert.Equal(t, int32(4), upstreamCalls.Load())

	// 6. Plain cached entry remains intact and unpoisoned.
	resp, err = r.ExchangeContext(context.Background(), plain)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.1")}, msgToIP(resp))
	assert.Equal(t, int32(4), upstreamCalls.Load())
}

func TestResolversClearCacheClearsBootstrap(t *testing.T) {
	rs := NewResolver(Config{})
	require.NotNil(t, rs.Resolver)
	require.NotNil(t, rs.Resolver.defaultResolver)

	q := D.Question{Name: "boot.example.", Qtype: D.TypeA, Qclass: D.ClassINET}
	putMsgToCache(rs.Resolver.cache, q, makeAResponse("boot.example.", "1.1.1.1", 60, false))
	putMsgToCache(rs.Resolver.defaultResolver.cache, q, makeAResponse("boot.example.", "8.8.8.8", 60, false))

	_, _, hitMain := getMsgFromCache(rs.Resolver.cache, q)
	_, _, hitBoot := getMsgFromCache(rs.Resolver.defaultResolver.cache, q)
	require.True(t, hitMain)
	require.True(t, hitBoot)

	rs.ClearCache()

	_, _, hitMain = getMsgFromCache(rs.Resolver.cache, q)
	_, _, hitBoot = getMsgFromCache(rs.Resolver.defaultResolver.cache, q)
	assert.False(t, hitMain)
	assert.False(t, hitBoot, "Resolvers.ClearCache must clear bootstrap defaultResolver cache")
}

func TestWithFakeIPSkipsNonINETAndBuildsCleanReply(t *testing.T) {
	p4, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("198.18.0.0/28"), Size: 16})
	require.NoError(t, err)
	skipper := &fakeip.Skipper{}

	nextCalled := false
	mw := withFakeIP(skipper, p4, nil, 1)(func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error) {
		nextCalled = true
		return handleMsgWithEmptyAnswer(r), nil
	})

	// Non-IN query must bypass FakeIP synthesis.
	chReq := new(D.Msg)
	chReq.Question = []D.Question{{Name: "version.bind.", Qtype: D.TypeA, Qclass: D.ClassCHAOS}}
	_, err = mw(icontext.NewDNSContext(context.Background()), chReq)
	require.NoError(t, err)
	assert.True(t, nextCalled, "non-ClassINET query must not be synthesized as ClassINET FakeIP")

	// Normal IN A query must not leak caller AD flag or Extra records into FakeIP reply.
	nextCalled = false
	inReq := new(D.Msg)
	inReq.SetQuestion("clean.example.", D.TypeA)
	inReq.AuthenticatedData = true
	inReq.SetEdns0(1232, false)
	resp, err := mw(icontext.NewDNSContext(context.Background()), inReq)
	require.NoError(t, err)
	assert.False(t, nextCalled)
	assert.False(t, resp.AuthenticatedData, "FakeIP reply must not copy caller AD bit")
	assert.Empty(t, resp.Extra, "FakeIP reply must not copy caller Extra records")
}

func TestWithFakeIPSkipsRootAndFailsCleanlyOnInvalidIP(t *testing.T) {
	p4, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("198.18.0.0/28"), Size: 16})
	require.NoError(t, err)
	skipper := &fakeip.Skipper{}

	nextCalled := false
	mw := withFakeIP(skipper, p4, nil, 1)(func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error) {
		nextCalled = true
		return handleMsgWithEmptyAnswer(r), nil
	})

	// DNS root "." trimmed to "" must bypass fake-IP and fall through to next handler.
	rootReq := new(D.Msg)
	rootReq.SetQuestion(".", D.TypeA)
	resp, err := mw(icontext.NewDNSContext(context.Background()), rootReq)
	require.NoError(t, err)
	assert.True(t, nextCalled, "root domain should bypass fake-IP synthesis")
	assert.Empty(t, resp.Answer)
}

func TestDoQPackBufferSmallAndOversized(t *testing.T) {
	// Verify normal query fits into pooled 2048-byte request buffer (aliasing reqBuf[2:]).
	small := new(D.Msg)
	small.SetQuestion("example.com.", D.TypeA)
	reqBuf := pool.Get(2048)
	b, err := small.PackBuffer(reqBuf[2:])
	require.NoError(t, err)
	assert.True(t, len(b) > 0 && &b[0] == &reqBuf[2])
	pool.Put(reqBuf)

	// Verify oversized message > 2048 bytes triggers PackBuffer independent allocation safely.
	large := new(D.Msg)
	large.SetQuestion("large.example.com.", D.TypeTXT)
	for i := 0; i < 20; i++ {
		large.Answer = append(large.Answer, &D.TXT{
			Hdr: D.RR_Header{Name: "large.example.com.", Rrtype: D.TypeTXT, Class: D.ClassINET, Ttl: 60},
			Txt: []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		})
	}
	reqBuf2 := pool.Get(2048)
	b2, err := large.PackBuffer(reqBuf2[2:])
	require.NoError(t, err)
	assert.Greater(t, len(b2), 2048)
	assert.False(t, &b2[0] == &reqBuf2[2])
	pool.Put(reqBuf2)
}

func TestResolverEnhancerIPNetPreCheck(t *testing.T) {
	p4, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("198.18.0.0/16"), Size: 16})
	require.NoError(t, err)
	p6, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("fc00::/18"), Size: 16})
	require.NoError(t, err)

	enh := NewEnhancer(EnhancerConfig{
		IPv6:         true,
		EnhancedMode: C.DNSFakeIP,
		FakeIPPool:   p4,
		FakeIPPool6:  p6,
	})
	ip4 := p4.Lookup("foo.example.com")
	ip6 := p6.Lookup("bar.example.com")

	assert.True(t, enh.IsExistFakeIP(ip4))
	assert.True(t, enh.IsExistFakeIP(ip6))
	assert.False(t, enh.IsExistFakeIP(netip.MustParseAddr("8.8.8.8")))
	assert.False(t, enh.IsExistFakeIP(netip.MustParseAddr("2001:4860:4860::8888")))

	h4, ok := enh.FindHostByIP(ip4)
	assert.True(t, ok)
	assert.Equal(t, "foo.example.com", h4)

	h6, ok := enh.FindHostByIP(ip6)
	assert.True(t, ok)
	assert.Equal(t, "bar.example.com", h6)

	enh.InsertHostByIP(netip.MustParseAddr("8.8.8.8"), "dns.google")
	hm, ok := enh.FindHostByIP(netip.MustParseAddr("8.8.8.8"))
	assert.True(t, ok)
	assert.Equal(t, "dns.google", hm)

	// Zoned IPv6 within fake-ip prefix must still pass MayContain precheck.
	assert.True(t, p6.MayContain(ip6.WithZone("en0")))

	// Cross-range CloneFrom must preserve FindHostByIP / IsExistFakeIP for cloned entries.
	p4New, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("198.19.0.0/16"), Size: 16})
	require.NoError(t, err)
	enhNew := NewEnhancer(EnhancerConfig{
		IPv6:         false,
		EnhancedMode: C.DNSFakeIP,
		FakeIPPool:   p4New,
	})
	enhNew.PatchFrom(enh)
	assert.True(t, enhNew.IsExistFakeIP(ip4))
	clonedHost, ok := enhNew.FindHostByIP(ip4)
	assert.True(t, ok)
	assert.Equal(t, "foo.example.com", clonedHost)
}

func BenchmarkResolverCacheHitExchange(b *testing.B) {
	prev := log.Level()
	log.SetLevel(log.INFO)
	defer log.SetLevel(prev)

	client := &mockDNSClient{
		addr: "mock://1",
		fn: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			return makeAResponse(m.Question[0].Name, "93.184.216.34", 300, true), nil
		},
	}
	r := NewResolverFromClient(client)
	q := new(D.Msg)
	q.SetQuestion("www.example.com.", D.TypeA)
	_, err := r.ExchangeContext(context.Background(), q)
	require.NoError(b, err)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := r.ExchangeContext(context.Background(), q)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkResolverLookupIPCacheHit(b *testing.B) {
	prev := log.Level()
	log.SetLevel(log.INFO)
	defer log.SetLevel(prev)

	client := &mockDNSClient{
		addr: "mock://1",
		fn: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			return makeAResponse(m.Question[0].Name, "93.184.216.34", 300, true), nil
		},
	}
	r := NewResolverFromClient(client)
	_, err := r.LookupIPv4(context.Background(), "www.example.com")
	require.NoError(b, err)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ips, err := r.LookupIPv4(context.Background(), "www.example.com")
		if err != nil || len(ips) != 1 {
			b.Fatal(err)
		}
	}
}

func BenchmarkPutMsgToCache(b *testing.B) {
	cache := Config{}.newCache()
	normal := makeAResponse("www.example.com.", "93.184.216.34", 300, true)
	zero := makeAResponse("zero.example.com.", "93.184.216.34", 0, true)
	qNormal := normal.Question[0]
	qZero := zero.Question[0]
	kNormal := makeQuestionCacheKey(qNormal)
	kZero := makeQuestionCacheKey(qZero)

	b.Run("A_with_OPT", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			putMsgToCacheByKey(cache, kNormal, qNormal, normal)
		}
	})
	b.Run("zero_TTL_with_OPT", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			putMsgToCacheByKey(cache, kZero, qZero, zero)
		}
	})
}

func BenchmarkIPExchangeDirect(b *testing.B) {
	prev := log.Level()
	log.SetLevel(log.INFO)
	defer log.SetLevel(prev)

	client := &mockDNSClient{
		addr: "mock://1",
		fn: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			return makeAResponse(m.Question[0].Name, "93.184.216.34", 300, false), nil
		},
	}
	r := NewResolverFromClient(client)
	q := new(D.Msg)
	q.SetQuestion("www.example.com.", D.TypeA)
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		msg, err := r.ipExchange(ctx, q)
		if err != nil || msg == nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEnhancerFindHostByIPNonFake(b *testing.B) {
	p4, _ := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("198.18.0.0/16"), Size: 16})
	p6, _ := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("fc00::/18"), Size: 16})
	enh := NewEnhancer(EnhancerConfig{
		IPv6:         true,
		EnhancedMode: C.DNSFakeIP,
		FakeIPPool:   p4,
		FakeIPPool6:  p6,
	})
	realIP := netip.MustParseAddr("1.1.1.1")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = enh.FindHostByIP(realIP)
	}
}
