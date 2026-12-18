package fakeip

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/constant/features"

	"go4.org/netipx"
)

const (
	offsetKey = "key-offset-fake-ip"
	cycleKey  = "key-cycle-fake-ip"
)

type store interface {
	GetByHost(host string) (netip.Addr, bool)
	PutByHost(host string, ip netip.Addr)
	GetByIP(ip netip.Addr) (string, bool)
	PutByIP(ip netip.Addr, host string)
	DelByIP(ip netip.Addr)
	Exist(ip netip.Addr) bool
	CloneTo(store)
	FlushFakeIP() error
}

// Pool is an implementation about fake ip generator without storage
type Pool struct {
	gateway       netip.Addr
	first         netip.Addr
	last          netip.Addr
	offset        netip.Addr
	cycle         bool
	clonedForeign atomic.Bool
	mux           sync.Mutex
	ipnet         netip.Prefix
	store         store
}

// Lookup return a fake ip with host
func (p *Pool) Lookup(host string) netip.Addr {
	if host == "" {
		return netip.Addr{}
	}

	p.mux.Lock()
	defer p.mux.Unlock()

	// RFC4343: DNS Case Insensitive, we SHOULD return result with all cases.
	host = strings.ToLower(host)
	if ip, exist := p.store.GetByHost(host); exist {
		if p.clonedForeign.Load() || p.ipnet.Contains(ip.WithZone("")) {
			return ip
		}
		// Persistent DB entry came from a previous fake-ip-range without offsetKey.
		// For atomicMappingStore, PutMapping atomically cleans up host's stale reverse
		// mapping inside the allocation transaction; only delete explicitly otherwise.
		if _, isAtomic := p.store.(atomicMappingStore); !isAtomic {
			p.store.DelByIP(ip)
		}
	}

	return p.allocate(host)
}

// LookBack return host with the fake ip
func (p *Pool) LookBack(ip netip.Addr) (string, bool) {
	p.mux.Lock()
	defer p.mux.Unlock()

	return p.store.GetByIP(ip)
}

// Exist returns if given ip exists in fake-ip pool
func (p *Pool) Exist(ip netip.Addr) bool {
	p.mux.Lock()
	defer p.mux.Unlock()

	return p.store.Exist(ip)
}

// Gateway return gateway ip
func (p *Pool) Gateway() netip.Addr {
	return p.gateway
}

// Broadcast return the last ip
func (p *Pool) Broadcast() netip.Addr {
	return p.last
}

// IPNet return raw ipnet
func (p *Pool) IPNet() netip.Prefix {
	return p.ipnet
}

// MayContain reports whether ip could possibly be stored in this pool without
// acquiring Pool.mux. It handles zoned IPv6 addresses and cross-range clones.
func (p *Pool) MayContain(ip netip.Addr) bool {
	if p.clonedForeign.Load() {
		return true
	}
	return p.ipnet.Contains(ip.WithZone(""))
}

// CloneFrom clone cache from old pool
func (p *Pool) CloneFrom(o *Pool) {
	if p == o || o == nil {
		return
	}
	// Lock in canonical pointer order to prevent AB-BA deadlock on reciprocal CloneFrom.
	if uintptr(unsafe.Pointer(p)) < uintptr(unsafe.Pointer(o)) {
		p.mux.Lock()
		o.mux.Lock()
	} else {
		o.mux.Lock()
		p.mux.Lock()
	}
	defer p.mux.Unlock()
	defer o.mux.Unlock()

	o.store.CloneTo(p.store)

	// the allocation state only matches the cloned entries if both pools cover the same range
	if o.first == p.first && o.last == p.last {
		p.offset, p.cycle = o.offset, o.cycle
		if o.clonedForeign.Load() {
			p.clonedForeign.Store(true)
		}
	} else {
		p.clonedForeign.Store(true)
	}
}

type atomicMappingStore interface {
	PutMapping(ip netip.Addr, host string, delOld bool) error
}

func (p *Pool) allocate(host string) netip.Addr {
	prevOffset, prevCycle := p.offset, p.cycle
	p.offset = p.offset.Next()

	if !p.offset.Less(p.last) {
		p.cycle = true
		p.offset = p.first
	}

	if ms, ok := p.store.(atomicMappingStore); ok {
		// Check old mapping inside the single Update tx whenever cycling or when
		// a previous entry might still exist from a restored persistent DB.
		if err := ms.PutMapping(p.offset, host, true); err != nil {
			p.offset, p.cycle = prevOffset, prevCycle
			return netip.Addr{}
		}
		return p.offset
	}

	if p.cycle || p.store.Exist(p.offset) {
		p.store.DelByIP(p.offset)
	}

	p.store.PutByIP(p.offset, host)
	p.store.PutByHost(host, p.offset)
	return p.offset
}

func (p *Pool) flushLocked() error {
	err := p.store.FlushFakeIP()
	if err == nil {
		p.cycle = false
		p.offset = p.first.Prev()
		p.clonedForeign.Store(false)
	}
	return err
}

func (p *Pool) FlushFakeIP() error {
	p.mux.Lock()
	defer p.mux.Unlock()
	return p.flushLocked()
}

func (p *Pool) StoreState() {
	p.mux.Lock()
	defer p.mux.Unlock()
	if s, ok := p.store.(*cachefileStore); ok {
		s.PutByHost(offsetKey, p.offset)
		if p.cycle {
			s.PutByHost(cycleKey, p.offset)
		}
	}
}

func (p *Pool) restoreState() {
	if s, ok := p.store.(*cachefileStore); ok {
		if _, exist := s.GetByHost(cycleKey); exist {
			p.cycle = true
		}

		if offset, exist := s.GetByHost(offsetKey); exist {
			if p.ipnet.Contains(offset) {
				p.offset = offset
			} else {
				_ = p.flushLocked()
			}
		} else if s.Exist(p.first) {
			_ = p.flushLocked()
		}
	}
}

type Options struct {
	IPNet netip.Prefix

	// Size sets the maximum number of entries in memory
	// and does not work if Persistence is true
	Size int

	// Persistence will save the data to disk.
	// Size will not work and record will be fully stored.
	Persistence bool
}

// New return Pool instance
func New(options Options) (*Pool, error) {
	var (
		hostAddr = options.IPNet.Masked().Addr()
		gateway  = hostAddr.Next()
		first    = gateway.Next().Next().Next() // default start with 198.18.0.4
		last     = netipx.PrefixLastIP(options.IPNet)
	)

	if !options.IPNet.IsValid() || !first.IsValid() || !first.Less(last) {
		return nil, errors.New("ipnet don't have valid ip")
	}

	pool := &Pool{
		gateway: gateway,
		first:   first,
		last:    last,
		offset:  first.Prev(),
		cycle:   false,
		ipnet:   options.IPNet,
	}
	if options.Persistence && !features.IOSNE {
		pool.store = newCachefileStore(cachefile.Cache(), options.IPNet)
	} else {
		size := options.Size
		if size <= 0 {
			size = 1000
		}
		pool.store = newMemoryStore(size)
	}

	pool.restoreState()

	return pool, nil
}
