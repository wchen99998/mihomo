package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/picker"
	"github.com/metacubex/mihomo/component/ech/echparser"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
	"golang.org/x/exp/slices"
)

const (
	MaxMsgSize = 65535
)

const serverFailureCacheTTL uint32 = 5

func minimalTTL(records []D.RR) uint32 {
	if len(records) == 0 {
		return 0
	}
	minTTL := records[0].Header().Ttl
	for _, rr := range records[1:] {
		if ttl := rr.Header().Ttl; ttl < minTTL {
			minTTL = ttl
		}
	}
	return minTTL
}

func minimalMsgTTL(msg *D.Msg) uint32 {
	var minTTL uint32
	hasRecord := false
	for _, rr := range msg.Answer {
		if ttl := rr.Header().Ttl; !hasRecord || ttl < minTTL {
			minTTL = ttl
			hasRecord = true
		}
	}
	for _, rr := range msg.Ns {
		if ttl := rr.Header().Ttl; !hasRecord || ttl < minTTL {
			minTTL = ttl
			hasRecord = true
		}
	}
	for _, rr := range msg.Extra {
		hdr := rr.Header()
		if hdr.Rrtype == D.TypeOPT {
			continue
		}
		if !hasRecord || hdr.Ttl < minTTL {
			minTTL = hdr.Ttl
			hasRecord = true
		}
	}
	return minTTL
}

func updateTTL(records []D.RR, ttl uint32) {
	if len(records) == 0 {
		return
	}
	delta := minimalTTL(records) - ttl
	for i := range records {
		hdr := records[i].Header()
		newTTL := hdr.Ttl - delta
		if newTTL < 1 {
			newTTL = 1
		} else if newTTL > hdr.Ttl {
			newTTL = hdr.Ttl
		}
		hdr.Ttl = newTTL
	}
}

type dnsCacheKey struct {
	name   string
	qtype  uint16
	qclass uint16
}

func makeDNSCacheKey(name string, qtype, qclass uint16) dnsCacheKey {
	if name == "" || name == "." {
		name = "."
	} else if D.IsFqdn(name) {
		name = name[:len(name)-1]
	}
	return dnsCacheKey{
		name:   name,
		qtype:  qtype,
		qclass: qclass,
	}
}

func makeQuestionCacheKey(q D.Question) dnsCacheKey {
	return makeDNSCacheKey(q.Name, q.Qtype, q.Qclass)
}

// isCacheableRequest reports whether m is a standard single-question QUERY
// without contextual flags (CD/AD) or EDNS0 options (DO, ECS, COOKIE, etc.)
// that would make sharing a cache entry or singleflight across callers unsafe.
func isCacheableRequest(m *D.Msg) bool {
	if m == nil || len(m.Question) != 1 || m.Opcode != D.OpcodeQuery || m.CheckingDisabled || m.AuthenticatedData {
		return false
	}
	if len(m.Answer) != 0 || len(m.Ns) != 0 {
		return false
	}
	for _, rr := range m.Extra {
		opt, ok := rr.(*D.OPT)
		if !ok {
			return false
		}
		if opt.Version() != 0 || opt.Do() || len(opt.Option) != 0 {
			return false
		}
	}
	return true
}

type cachedMsgSlabA1 struct {
	msg D.Msg
	q   [1]D.Question
	rr  [1]D.RR
	a   D.A
	ip  [4]byte
}

type cachedMsgSlabA4 struct {
	msg D.Msg
	q   [1]D.Question
	rr  [4]D.RR
	a   [4]D.A
	ip  [4][4]byte
}

type cachedMsgSlabAAAA1 struct {
	msg  D.Msg
	q    [1]D.Question
	rr   [1]D.RR
	aaaa D.AAAA
	ip   [16]byte
}

type cachedMsgSlabAAAA4 struct {
	msg  D.Msg
	q    [1]D.Question
	rr   [4]D.RR
	aaaa [4]D.AAAA
	ip   [4][16]byte
}

// copyCachedMsg returns a deep, caller-mutable copy of a cached DNS message.
// For the common 1-question A/AAAA (1..4 answers, no Ns/Extra) case it packs
// the Msg, Question slice, Answer slice, RR structs, and IP bytes into a single
// heap allocation (1 alloc instead of 6-8 allocs in miekg/dns.(*Msg).Copy).
func copyCachedMsg(src *D.Msg) *D.Msg {
	if src == nil {
		return nil
	}
	nAns := len(src.Answer)
	if len(src.Question) == 1 && len(src.Ns) == 0 && len(src.Extra) == 0 && nAns >= 1 && nAns <= 4 {
		switch first := src.Answer[0].(type) {
		case *D.A:
			if nAns == 1 && len(first.A) == 4 {
				slab := new(cachedMsgSlabA1)
				slab.msg.MsgHdr = src.MsgHdr
				slab.msg.Compress = src.Compress
				slab.q[0] = src.Question[0]
				slab.msg.Question = slab.q[:]
				slab.a.Hdr = first.Hdr
				copy(slab.ip[:], first.A)
				slab.a.A = slab.ip[:]
				slab.rr[0] = &slab.a
				slab.msg.Answer = slab.rr[:]
				return &slab.msg
			}
			allA := true
			for i := 0; i < nAns; i++ {
				a, ok := src.Answer[i].(*D.A)
				if !ok || len(a.A) != 4 {
					allA = false
					break
				}
			}
			if allA {
				slab := new(cachedMsgSlabA4)
				slab.msg.MsgHdr = src.MsgHdr
				slab.msg.Compress = src.Compress
				slab.q[0] = src.Question[0]
				slab.msg.Question = slab.q[:]
				for i := 0; i < nAns; i++ {
					a := src.Answer[i].(*D.A)
					slab.a[i].Hdr = a.Hdr
					copy(slab.ip[i][:], a.A)
					slab.a[i].A = slab.ip[i][:]
					slab.rr[i] = &slab.a[i]
				}
				slab.msg.Answer = slab.rr[:nAns]
				return &slab.msg
			}
		case *D.AAAA:
			if nAns == 1 && len(first.AAAA) == 16 {
				slab := new(cachedMsgSlabAAAA1)
				slab.msg.MsgHdr = src.MsgHdr
				slab.msg.Compress = src.Compress
				slab.q[0] = src.Question[0]
				slab.msg.Question = slab.q[:]
				slab.aaaa.Hdr = first.Hdr
				copy(slab.ip[:], first.AAAA)
				slab.aaaa.AAAA = slab.ip[:]
				slab.rr[0] = &slab.aaaa
				slab.msg.Answer = slab.rr[:]
				return &slab.msg
			}
			allAAAA := true
			for i := 0; i < nAns; i++ {
				aaaa, ok := src.Answer[i].(*D.AAAA)
				if !ok || len(aaaa.AAAA) != 16 {
					allAAAA = false
					break
				}
			}
			if allAAAA {
				slab := new(cachedMsgSlabAAAA4)
				slab.msg.MsgHdr = src.MsgHdr
				slab.msg.Compress = src.Compress
				slab.q[0] = src.Question[0]
				slab.msg.Question = slab.q[:]
				for i := 0; i < nAns; i++ {
					aaaa := src.Answer[i].(*D.AAAA)
					slab.aaaa[i].Hdr = aaaa.Hdr
					copy(slab.ip[i][:], aaaa.AAAA)
					slab.aaaa[i].AAAA = slab.ip[i][:]
					slab.rr[i] = &slab.aaaa[i]
				}
				slab.msg.Answer = slab.rr[:nAns]
				return &slab.msg
			}
		}
	}
	return src.Copy()
}

// getMsgFromCache returns a cached dns message if it exists, otherwise returns nil.
// the returned msg is a copy of the original msg, so it can be modified without affecting the original msg.
func getMsgFromCache(c dnsCache, q D.Question) (*D.Msg, time.Time, bool) {
	return getMsgFromCacheByKey(c, makeQuestionCacheKey(q), true)
}

func getMsgFromCacheByKey(c dnsCache, key dnsCacheKey, copyMsg bool) (*D.Msg, time.Time, bool) {
	msg, expireTime, hit := c.GetWithExpire(key)
	if copyMsg && msg != nil {
		msg = copyCachedMsg(msg) // never modify the original msg
	}
	return msg, expireTime, hit
}

// putMsgToCache puts a dns message into the cache.
// the msg is copied before being stored in the cache, so it can be modified without affecting the original msg.
func putMsgToCache(c dnsCache, q D.Question, msg *D.Msg) {
	putMsgToCacheByKey(c, makeQuestionCacheKey(q), q, msg)
}

func putMsgToCacheByKey(c dnsCache, key dnsCacheKey, q D.Question, msg *D.Msg) {
	if msg == nil {
		return
	}
	// Reject malformed messages containing nil RRs or misplaced OPT records outside Extra.
	for _, rr := range msg.Answer {
		if rr == nil || rr.Header().Rrtype == D.TypeOPT {
			return
		}
	}
	for _, rr := range msg.Ns {
		if rr == nil || rr.Header().Rrtype == D.TypeOPT {
			return
		}
	}

	// skip dns cache for acme challenge
	if q.Qtype == D.TypeTXT && strings.HasPrefix(q.Name, "_acme-challenge.") {
		if log.IsDebugEnabled() {
			log.Debugln("[DNS] dns cache ignored because of acme challenge for: %s", q.Name)
		}
		return
	}

	var ttl uint32
	if msg.Rcode == D.RcodeServerFailure {
		// [...] a resolver MAY cache a server failure response.
		// If it does so it MUST NOT cache it for longer than five (5) minutes [...]
		ttl = serverFailureCacheTTL
	} else {
		ttl = minimalMsgTTL(msg)
	}
	if ttl == 0 {
		return
	}

	// OPT RRs MUST NOT be cached, forwarded, or stored in or loaded from master files.
	// Filter OPT records before deep-copying so CopyTo's shared backing array never retains them.
	src := msg
	hasOPT := false
	nonOPTCount := 0
	for _, rr := range msg.Extra {
		if rr.Header().Rrtype == D.TypeOPT {
			hasOPT = true
		} else {
			nonOPTCount++
		}
	}
	if hasOPT {
		shallow := *msg
		if nonOPTCount == 0 {
			shallow.Extra = nil
		} else {
			filtered := make([]D.RR, 0, nonOPTCount)
			for _, rr := range msg.Extra {
				if rr.Header().Rrtype != D.TypeOPT {
					filtered = append(filtered, rr)
				}
			}
			shallow.Extra = filtered
		}
		src = &shallow
	}

	cached := copyCachedMsg(src) // never modify the original msg
	c.SetWithExpire(key, cached, time.Now().Add(time.Duration(ttl)*time.Second))
}

func setMsgTTL(msg *D.Msg, ttl uint32) {
	for _, answer := range msg.Answer {
		answer.Header().Ttl = ttl
	}

	for _, ns := range msg.Ns {
		ns.Header().Ttl = ttl
	}

	for _, extra := range msg.Extra {
		if extra.Header().Rrtype == D.TypeOPT { // TTL section in OPT is the extended RCODE and flags (RFC 6891), not real TTL value
			continue
		}
		extra.Header().Ttl = ttl
	}
}

func updateMsgTTL(msg *D.Msg, ttl uint32) {
	updateTTL(msg.Answer, ttl)
	updateTTL(msg.Ns, ttl)
	updateTTL(msg.Extra, ttl)
}

func isIPRequest(q D.Question) bool {
	return q.Qclass == D.ClassINET && (q.Qtype == D.TypeA || q.Qtype == D.TypeAAAA || q.Qtype == D.TypeCNAME)
}

func transform(servers []NameServer, resolver resolver.Resolver) []dnsClient {
	ret := make([]dnsClient, 0, len(servers))
	for _, s := range servers {
		var c dnsClient
		switch s.Net {
		case "tls":
			c = newDoTClient(s.Addr, resolver, s.Params, s.ProxyAdapter, s.ProxyName)
		case "https":
			c = newDoHClient(s.Addr, resolver, s.PreferH3, s.Params, s.ProxyAdapter, s.ProxyName)
		case "dhcp":
			c = newDHCPClient(s.Addr)
		case "system":
			c = newSystemClient()
		case "tailscale":
			c = newTailscaleClient(s.Addr)
		case "easytier":
			c = newEasyTierClient(s.Addr)
		case "rcode":
			c = newRCodeClient(s.Addr)
		case "quic":
			c = newDoQ(s.Addr, resolver, s.Params, s.ProxyAdapter, s.ProxyName)
		default:
			c = newClient(s.Addr, resolver, s.Net, s.Params, s.ProxyAdapter, s.ProxyName)
		}
		c = rewrapClient(c, s.Params)
		ret = append(ret, c)
	}
	return ret
}

// rewrapClient peels any existing wrapper layers off c to reach the raw transport
// client, then re-wraps it according to params. Passing a raw client is fine (the
// peel is a no-op), which lets a shared raw transport be re-wrapped per name server.
func rewrapClient(c dnsClient, params map[string]string) dnsClient {
	for {
		u, ok := c.(interface{ Unwrap() dnsClient })
		if !ok {
			break
		}
		c = u.Unwrap()
	}
	c = wrapClientWithEdns0Subnet(c, params)
	c = wrapClientWithDisableTypes(c, params)
	return c
}

// isWrapperOnlyParam reports whether a param only affects the wrapper layer and not
// the transport connection, so it can be ignored when comparing transports.
func isWrapperOnlyParam(key string) bool {
	return isDisableTypesParam(key) || isEdns0SubnetParam(key)
}

type clientWithDisableTypes struct {
	dnsClient
	disableTypes map[uint16]struct{}
}

func (c clientWithDisableTypes) ExchangeContext(ctx context.Context, m *D.Msg) (msg *D.Msg, err error) {
	// filter dns request
	if slices.ContainsFunc(m.Question, c.inQuestion) {
		// In fact, DNS requests are not allowed to contain multiple questions:
		// https://stackoverflow.com/questions/4082081/requesting-a-and-aaaa-records-in-single-dns-query/4083071
		// so, when we find a question containing the type, we can simply discard the entire dns request.
		return handleMsgWithEmptyAnswer(m), nil
	}

	// do real exchange
	msg, err = c.dnsClient.ExchangeContext(ctx, m)
	if err != nil {
		return
	}

	// filter dns response
	msg.Answer = slices.DeleteFunc(msg.Answer, c.inRR)
	msg.Ns = slices.DeleteFunc(msg.Ns, c.inRR)
	msg.Extra = slices.DeleteFunc(msg.Extra, c.inRR)
	return
}

func (c clientWithDisableTypes) inQuestion(q D.Question) bool {
	_, ok := c.disableTypes[q.Qtype]
	return ok
}

func (c clientWithDisableTypes) inRR(rr D.RR) bool {
	_, ok := c.disableTypes[rr.Header().Rrtype]
	return ok
}

func (c clientWithDisableTypes) Unwrap() dnsClient { return c.dnsClient }

// isDisableTypesParam reports the params consumed by wrapClientWithDisableTypes.
func isDisableTypesParam(key string) bool {
	switch key {
	case "disable-ipv4", "disable-ipv6":
		return true
	}
	return strings.HasPrefix(key, "disable-qtype-")
}

func wrapClientWithDisableTypes(c dnsClient, params map[string]string) dnsClient {
	disableTypes := make(map[uint16]struct{})
	if params["disable-ipv4"] == "true" {
		disableTypes[D.TypeA] = struct{}{}
	}
	if params["disable-ipv6"] == "true" {
		disableTypes[D.TypeAAAA] = struct{}{}
	}
	for key, value := range params {
		const prefix = "disable-qtype-"
		if strings.HasPrefix(key, prefix) && value == "true" { // eg: disable-qtype-65=true
			qType, err := strconv.ParseUint(key[len(prefix):], 10, 16)
			if err != nil {
				continue
			}
			if _, ok := D.TypeToRR[uint16(qType)]; !ok { // check valid RR_Header.Rrtype and Question.qtype
				continue
			}
			disableTypes[uint16(qType)] = struct{}{}
		}
	}
	if len(disableTypes) > 0 {
		return clientWithDisableTypes{c, disableTypes}
	}
	return c
}

type clientWithEdns0Subnet struct {
	dnsClient
	ecsPrefix   netip.Prefix
	ecsOverride bool
}

func (c clientWithEdns0Subnet) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	m = m.Copy()
	setEdns0Subnet(m, c.ecsPrefix, c.ecsOverride)
	return c.dnsClient.ExchangeContext(ctx, m)
}

func (c clientWithEdns0Subnet) Unwrap() dnsClient { return c.dnsClient }

// isEdns0SubnetParam reports the params consumed by wrapClientWithEdns0Subnet.
func isEdns0SubnetParam(key string) bool {
	switch key {
	case "ecs", "ecs-override":
		return true
	}
	return false
}

func wrapClientWithEdns0Subnet(c dnsClient, params map[string]string) dnsClient {
	var ecsPrefix netip.Prefix
	var ecsOverride bool
	if ecs := params["ecs"]; ecs != "" {
		prefix, err := netip.ParsePrefix(ecs)
		if err != nil {
			addr, err := netip.ParseAddr(ecs)
			if err != nil {
				log.Warnln("DNS [%s] config with invalid ecs: %s", c.Address(), ecs)
			} else {
				ecsPrefix = netip.PrefixFrom(addr, addr.BitLen())
			}
		} else {
			ecsPrefix = prefix
		}
	}

	if ecsPrefix.IsValid() {
		log.Debugln("DNS [%s] config with ecs: %s", c.Address(), ecsPrefix)
		if params["ecs-override"] == "true" {
			ecsOverride = true
		}
		return clientWithEdns0Subnet{c, ecsPrefix, ecsOverride}
	}
	return c
}

func handleMsgWithEmptyAnswer(r *D.Msg) *D.Msg {
	msg := &D.Msg{}
	msg.Answer = []D.RR{}

	msg.SetRcode(r, D.RcodeSuccess)
	msg.Authoritative = true
	msg.RecursionAvailable = true

	return msg
}

func msgToIP(msg *D.Msg) (ips []netip.Addr) {
	if len(msg.Answer) == 0 {
		return nil
	}
	for i, answer := range msg.Answer {
		var ip netip.Addr
		switch ans := answer.(type) {
		case *D.AAAA:
			ip, _ = netip.AddrFromSlice(ans.AAAA)
		case *D.A:
			ip, _ = netip.AddrFromSlice(ans.A)
		default:
			continue
		}
		if !ip.IsValid() {
			continue
		}
		if ips == nil {
			ips = make([]netip.Addr, 0, len(msg.Answer)-i)
		}
		ips = append(ips, ip.Unmap())
	}
	return
}

func msgToDomain(msg *D.Msg) string {
	if len(msg.Question) > 0 {
		return strings.TrimRight(msg.Question[0].Name, ".")
	}

	return ""
}

func msgToQtype(msg *D.Msg) (uint16, string) {
	if len(msg.Question) > 0 {
		qType := msg.Question[0].Qtype
		return qType, D.Type(qType).String()
	}
	return 0, ""
}

func msgToHTTPSRRInfo(msg *D.Msg) string {
	var alpns []string
	var publicName string
	var hasIPv4, hasIPv6 bool

	collect := func(rrs []D.RR) {
		for _, rr := range rrs {
			httpsRR, ok := rr.(*D.HTTPS)
			if !ok {
				continue
			}

			for _, kv := range httpsRR.Value {
				switch v := kv.(type) {
				case *D.SVCBAlpn:
					if len(alpns) == 0 && len(v.Alpn) > 0 {
						alpns = append(alpns, v.Alpn...)
					}
				case *D.SVCBIPv4Hint:
					if len(v.Hint) > 0 {
						hasIPv4 = true
					}
				case *D.SVCBIPv6Hint:
					if len(v.Hint) > 0 {
						hasIPv6 = true
					}
				case *D.SVCBECHConfig:
					if publicName == "" && len(v.ECH) > 0 {
						if cfgs, err := echparser.ParseECHConfigList(v.ECH); err == nil && len(cfgs) > 0 {
							publicName = string(cfgs[0].PublicName)
						}
					}
				}
			}
		}
	}

	collect(msg.Answer)

	//TODO: Do we need to process the data in msg.Extra?
	//      If so, do we need to validate whether the domain names within it match our request?
	//      To simplify the problem, let's ignore it for now.
	//collect(msg.Extra)

	if len(alpns) == 0 && publicName == "" && !hasIPv4 && !hasIPv6 {
		return ""
	}

	var parts []string
	if len(alpns) > 0 {
		parts = append(parts, "alpn:"+strings.Join(alpns, ","))
	}
	if publicName != "" {
		parts = append(parts, "pn:"+publicName)
	}
	if hasIPv4 {
		parts = append(parts, "ipv4hint")
	}
	if hasIPv6 {
		parts = append(parts, "ipv6hint")
	}

	return strings.Join(parts, ";")
}

func msgToLogString(msg *D.Msg) string {
	qType, qTypeStr := msgToQtype(msg)
	switch qType {
	case D.TypeHTTPS:
		return fmt.Sprintf("[%s] %s", msgToHTTPSRRInfo(msg), qTypeStr)
	default:
		return fmt.Sprintf("%s %s", msgToIP(msg), qTypeStr)
	}
}

// cloneMsg returns a deep copy of m including mutable EDNS0 option byte slices
// across every OPT record in Extra (which miekg/dns Msg.Copy shallow-copies).
func cloneMsg(m *D.Msg) *D.Msg {
	if m == nil {
		return nil
	}
	cp := m.Copy()
	for _, rr := range cp.Extra {
		opt, ok := rr.(*D.OPT)
		if !ok || len(opt.Option) == 0 {
			continue
		}
		for i, o := range opt.Option {
			switch v := o.(type) {
			case *D.EDNS0_SUBNET:
				dup := *v
				dup.Address = bytes.Clone(v.Address)
				opt.Option[i] = &dup
			case *D.EDNS0_LOCAL:
				dup := *v
				dup.Data = bytes.Clone(v.Data)
				opt.Option[i] = &dup
			case *D.EDNS0_DAU:
				dup := *v
				dup.AlgCode = bytes.Clone(v.AlgCode)
				opt.Option[i] = &dup
			case *D.EDNS0_DHU:
				dup := *v
				dup.AlgCode = bytes.Clone(v.AlgCode)
				opt.Option[i] = &dup
			case *D.EDNS0_N3U:
				dup := *v
				dup.AlgCode = bytes.Clone(v.AlgCode)
				opt.Option[i] = &dup
			case *D.EDNS0_PADDING:
				dup := *v
				dup.Padding = bytes.Clone(v.Padding)
				opt.Option[i] = &dup
			}
		}
	}
	return cp
}

func batchExchange(ctx context.Context, clients []dnsClient, m *D.Msg) (msg *D.Msg, cache bool, err error) {
	// Check for rcodeClient before spawning parallel workers to avoid mutating shared m
	// or racing with worker goroutines on cache/picker close.
	for _, client := range clients {
		if _, isRCodeClient := client.(rcodeClient); isRCodeClient {
			msg, err = client.ExchangeContext(ctx, cloneMsg(m))
			return msg, false, err
		}
	}

	cache = true
	fast, ctx := picker.WithTimeout[*D.Msg](ctx, resolver.DefaultDNSTimeout)
	defer fast.Close()
	for _, client := range clients {
		client := client   // shadow define client to ensure the value captured by the closure will not be changed in the next loop
		req := cloneMsg(m) // avoid concurrent miekg/dns EDNS OPT mutation across parallel clients
		fast.Go(func() (*D.Msg, error) {
			if log.IsDebugEnabled() {
				_, qTypeStr := msgToQtype(req)
				log.Debugln("[DNS] resolve %s %s from %s", msgToDomain(req), qTypeStr, client.Address())
			}
			m, err := client.ExchangeContext(ctx, req)
			if err != nil {
				return nil, err
			} else if m.Rcode == D.RcodeServerFailure || m.Rcode == D.RcodeRefused {
				return nil, errors.New("server failure: " + D.RcodeToString[m.Rcode])
			}
			if log.IsDebugEnabled() {
				log.Debugln("[DNS] %s --> %s from %s", msgToDomain(req), msgToLogString(m), client.Address())
			}
			return m, nil
		})
	}

	msg = fast.Wait()
	if msg == nil {
		err = errors.New("all DNS requests failed")
		if fErr := fast.Error(); fErr != nil {
			err = fmt.Errorf("%w, first error: %w", err, fErr)
		}
	}
	return
}
