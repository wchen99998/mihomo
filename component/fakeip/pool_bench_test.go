package fakeip

import (
	"fmt"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/bbolt"
	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createManagedCachefilePool(tb testing.TB, options Options) (*Pool, *bbolt.DB, func()) {
	tb.Helper()
	pool, err := New(options)
	require.NoError(tb, err)
	f, err := os.CreateTemp("", "mihomo-fakeip-*")
	require.NoError(tb, err)
	name := f.Name()
	require.NoError(tb, f.Close())

	db, err := bbolt.Open(name, 0o666, &bbolt.Options{Timeout: time.Second, NoStatistics: true})
	require.NoError(tb, err)

	pool.store = newCachefileStore(&cachefile.CacheFile{DB: db}, options.IPNet)
	cleanup := func() {
		_ = db.Close()
		_ = os.Remove(name)
	}
	return pool, db, cleanup
}

func TestPoolPersistentConcurrentRace(t *testing.T) {
	pool, _, cleanup := createManagedCachefilePool(t, Options{
		IPNet: netip.MustParsePrefix("198.18.0.0/24"),
		Size:  64,
	})
	defer cleanup()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				host := fmt.Sprintf("host-%d-%d.example.com", id, i%10)
				ip := pool.Lookup(host)
				if ip.IsValid() {
					assert.True(t, pool.IPNet().Contains(ip))
					_, _ = pool.LookBack(ip)
					_ = pool.Exist(ip)
				}
				if id == 0 && i == 10 {
					pool.StoreState()
				}
				if id == 1 && i == 15 {
					_ = pool.FlushFakeIP()
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestPutMappingPreservesNewerOwnerAndCleansStaleReverse(t *testing.T) {
	pool, db, cleanup := createManagedCachefilePool(t, Options{
		IPNet: netip.MustParsePrefix("198.18.0.0/28"),
		Size:  16,
	})
	defer cleanup()

	cs := pool.store.(*cachefileStore)
	ip1 := netip.MustParseAddr("198.18.0.4")
	ip2 := netip.MustParseAddr("198.18.0.5")

	// 1. Write ip1 -> "a", then move "a" -> ip2, then overwrite ip1 -> "b".
	// Overwriting ip1 must NOT wipe "a"'s newer forward mapping to ip2,
	// and moving "a" -> ip2 must clean stale reverse mapping ip1 -> "a".
	require.NoError(t, cs.PutMapping(ip1, "a", true))
	require.NoError(t, cs.PutMapping(ip2, "a", true))
	_, ip1HasOld := cs.GetByIP(ip1)
	assert.False(t, ip1HasOld, "stale reverse entry for ip1 should be removed when host moves to ip2")

	// Even if a pre-existing stale reverse entry ip1 -> "a" existed, PutMapping(ip1, "b") must not delete "a" -> ip2.
	cs.PutByIP(ip1, "a")
	require.NoError(t, cs.PutMapping(ip1, "b", true))
	gotIP, ok := cs.GetByHost("a")
	assert.True(t, ok, "newer forward mapping for 'a' must be preserved")
	assert.Equal(t, ip2, gotIP)
	gotHost, ok := cs.GetByIP(ip1)
	assert.True(t, ok)
	assert.Equal(t, "b", gotHost)

	// 2. Empty host and nil DB must return errors cleanly instead of silently succeeding or evicting entries.
	assert.Error(t, cs.PutMapping(ip1, "", true))
	assert.False(t, pool.Lookup("").IsValid())
	bIP, bStillExists := cs.GetByHost("b")
	assert.True(t, bStillExists)
	assert.Equal(t, ip1, bIP)
	nilStore := newCachefileStore(&cachefile.CacheFile{DB: nil}, netip.MustParsePrefix("198.18.0.0/28"))
	assert.Error(t, nilStore.PutMapping(ip1, "x.example.com", true))

	// 3. Persistent DB reopened under a new fake-ip range without offsetKey must re-allocate in-range IP.
	newPool, err := New(Options{IPNet: netip.MustParsePrefix("198.19.0.0/28"), Size: 16})
	require.NoError(t, err)
	newPool.store = newCachefileStore(&cachefile.CacheFile{DB: db}, newPool.IPNet())
	newPool.restoreState()
	reallocated := newPool.Lookup("b")
	assert.True(t, newPool.IPNet().Contains(reallocated), "Lookup must re-allocate out-of-range persistent IP")
	assert.True(t, newPool.MayContain(reallocated))
	gotHostNew, ok := newPool.LookBack(reallocated)
	assert.True(t, ok)
	assert.Equal(t, "b", gotHostNew)

	// 4. Closed DB commit error must roll back pool offset instead of returning victim IP.
	pool.Lookup("before-close.example.com")
	prevOffset := pool.offset
	require.NoError(t, db.Close())
	failedIP := pool.Lookup("after-close.example.com")
	assert.False(t, failedIP.IsValid(), "failed persistent PutMapping must not return an allocated IP")
	assert.Equal(t, prevOffset, pool.offset, "pool offset must be rolled back on commit failure")
}

func TestPoolCloneFromSelfAndReciprocalNoDeadlock(t *testing.T) {
	p1, err := New(Options{IPNet: netip.MustParsePrefix("198.18.0.0/24"), Size: 32})
	require.NoError(t, err)
	p2, err := New(Options{IPNet: netip.MustParsePrefix("198.19.0.0/24"), Size: 32})
	require.NoError(t, err)

	p1.Lookup("a.example.com")
	p2.Lookup("b.example.com")
	// Self-clone must not deadlock.
	p1.CloneFrom(p1)

	// Reciprocal concurrent CloneFrom must not AB-BA deadlock.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			p1.CloneFrom(p2)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			p2.CloneFrom(p1)
		}
	}()
	wg.Wait()
}

func BenchmarkPersistentPoolLookupNewHost(b *testing.B) {
	pool, _, cleanup := createManagedCachefilePool(b, Options{
		IPNet: netip.MustParsePrefix("198.18.0.0/16"),
		Size:  1000,
	})
	defer cleanup()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pool.Lookup(fmt.Sprintf("new-%d.example.com", i))
	}
}
