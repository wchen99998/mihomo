package geodata

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testGeoLoader struct {
	loads atomic.Int64
	mu    sync.RWMutex
	sites map[string][]*router.Domain
}

func (l *testGeoLoader) LoadSiteByPath(filename, list string) ([]*router.Domain, error) {
	l.loads.Add(1)
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.sites[list], nil
}

func (l *testGeoLoader) LoadSiteByBytes(geositeBytes []byte, list string) ([]*router.Domain, error) {
	return nil, nil
}

func (l *testGeoLoader) LoadIPByPath(filename, country string) ([]*router.CIDR, error) {
	return nil, nil
}

func (l *testGeoLoader) LoadIPByBytes(geoipBytes []byte, country string) ([]*router.CIDR, error) {
	return nil, nil
}

func TestLoadGeoSiteMatcherDoesNotRetainRawListAndClearsCache(t *testing.T) {
	prevLoader := LoaderName()
	defer func() {
		SetLoader(prevLoader)
		ClearGeoSiteCache()
	}()

	var finalizerFired atomic.Bool
	loader := &testGeoLoader{
		sites: make(map[string][]*router.Domain),
	}
	RegisterGeoDataLoaderImplementationCreator("test_geodata_no_retain", func() LoaderImplementation {
		return loader
	})
	SetLoader("test_geodata_no_retain")
	ClearGeoSiteCache()

	// Build a temporary domain slice with a finalizer on a sentinel Domain to verify
	// loadGeoSiteMatcherListSF does not retain []*router.Domain after matcher creation.
	loader.mu.Lock()
	domains := make([]*router.Domain, 0, 100)
	for i := 0; i < 100; i++ {
		d := &router.Domain{
			Type:  router.Domain_Domain,
			Value: fmt.Sprintf("d%d.example.com", i),
			Attribute: []*router.Domain_Attribute{
				{Key: "cn"},
			},
		}
		if i == 0 {
			runtime.SetFinalizer(d, func(*router.Domain) {
				finalizerFired.Store(true)
			})
		}
		domains = append(domains, d)
	}
	loader.sites["gc-test"] = domains
	loader.mu.Unlock()

	sel, err := ParseGeoSiteSelector("gc-test@cn")
	require.NoError(t, err)

	m, err := LoadGeoSiteMatcherBySelector(sel)
	require.NoError(t, err)
	assert.True(t, m.ApplyDomain("sub.d0.example.com"))
	assert.False(t, m.ApplyDomain("other.net"))

	// Release loader reference and force GC: raw []*router.Domain must be collectible!
	loader.mu.Lock()
	delete(loader.sites, "gc-test")
	loader.mu.Unlock()
	domains = nil

	for i := 0; i < 10 && !finalizerFired.Load(); i++ {
		runtime.GC()
	}
	assert.True(t, finalizerFired.Load(), "raw []*router.Domain should be GC'd after matcher is built")

	// Compiled matcher stays cached until ClearGeoSiteCache.
	genBefore := GeoSiteGeneration()
	m2, err := LoadGeoSiteMatcherBySelector(sel)
	require.NoError(t, err)
	assert.Equal(t, int64(1), loader.loads.Load())
	assert.True(t, m2.ApplyDomain("sub.d0.example.com"))

	// ClearGeoSiteCache increments generation and clears compiled cache.
	ClearGeoSiteCache()
	assert.Greater(t, GeoSiteGeneration(), genBefore)

	loader.mu.Lock()
	loader.sites["gc-test"] = []*router.Domain{
		{Type: router.Domain_Full, Value: "fresh.example.com", Attribute: []*router.Domain_Attribute{{Key: "cn"}}},
	}
	loader.mu.Unlock()

	m3, err := LoadGeoSiteMatcherBySelector(sel)
	require.NoError(t, err)
	assert.Equal(t, int64(2), loader.loads.Load())
	assert.False(t, m3.ApplyDomain("sub.d0.example.com"))
	assert.True(t, m3.ApplyDomain("fresh.example.com"))

	// Concurrent reads + cache clears under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if id == 0 && j%5 == 0 {
					ClearGeoSiteCache()
				}
				mm, err := LoadGeoSiteMatcherBySelector(sel)
				assert.NoError(t, err)
				_ = mm.ApplyDomain("fresh.example.com")
			}
		}(i)
	}
	wg.Wait()
}

func TestLoadGeoSiteZeroValueSelectorNoPanic(t *testing.T) {
	_, err := LoadGeoSiteMatcherBySelector(&GeoSiteSelector{})
	assert.Error(t, err)
	_, err = LoadGeoSiteMatcherBySelector(nil)
	assert.Error(t, err)
}

type flakyGeoLoader struct {
	fail atomic.Bool
	gate chan struct{}
}

func (l *flakyGeoLoader) LoadSiteByPath(filename, list string) ([]*router.Domain, error) {
	if l.fail.Load() {
		<-l.gate
		return nil, fmt.Errorf("transient load error")
	}
	return []*router.Domain{{Type: router.Domain_Full, Value: "recovered.example.com"}}, nil
}
func (l *flakyGeoLoader) LoadSiteByBytes(geositeBytes []byte, list string) ([]*router.Domain, error) {
	return nil, nil
}
func (l *flakyGeoLoader) LoadIPByPath(filename, country string) ([]*router.CIDR, error) {
	return nil, nil
}
func (l *flakyGeoLoader) LoadIPByBytes(geoipBytes []byte, country string) ([]*router.CIDR, error) {
	return nil, nil
}

func TestLoadGeoSiteSharedTransientErrorNotCached(t *testing.T) {
	prevLoader := LoaderName()
	defer func() {
		SetLoader(prevLoader)
		ClearGeoSiteCache()
	}()

	flaky := &flakyGeoLoader{gate: make(chan struct{})}
	flaky.fail.Store(true)
	RegisterGeoDataLoaderImplementationCreator("test_geodata_flaky", func() LoaderImplementation {
		return flaky
	})
	SetLoader("test_geodata_flaky")
	ClearGeoSiteCache()

	sel, err := ParseGeoSiteSelector("flaky-list")
	require.NoError(t, err)

	// All 8 concurrent callers share the transient failure.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, loadErr := LoadGeoSiteMatcherBySelector(sel)
			assert.Error(t, loadErr)
		}()
	}
	close(flaky.gate)
	wg.Wait()

	// Next call after recovery must succeed (shared error must not stay poisoned).
	flaky.fail.Store(false)
	m, err := LoadGeoSiteMatcherBySelector(sel)
	require.NoError(t, err)
	assert.True(t, m.ApplyDomain("recovered.example.com"))
}

type gatedGeoLoader struct {
	mu      sync.Mutex
	calls   int
	started chan struct{}
	release chan struct{}
}

func (l *gatedGeoLoader) LoadSiteByPath(filename, list string) ([]*router.Domain, error) {
	if list == "!foo" {
		return []*router.Domain{{Type: router.Domain_Full, Value: "bang.example.com"}}, nil
	}
	if list == "foo" {
		return []*router.Domain{{Type: router.Domain_Full, Value: "plain.example.com"}}, nil
	}
	l.mu.Lock()
	l.calls++
	callNum := l.calls
	l.mu.Unlock()
	if callNum == 1 {
		close(l.started)
		<-l.release
		return []*router.Domain{{Type: router.Domain_Full, Value: "old.example.com"}}, nil
	}
	return []*router.Domain{{Type: router.Domain_Full, Value: "new.example.com"}}, nil
}
func (l *gatedGeoLoader) LoadSiteByBytes(geositeBytes []byte, list string) ([]*router.Domain, error) {
	return nil, nil
}
func (l *gatedGeoLoader) LoadIPByPath(filename, country string) ([]*router.CIDR, error) {
	return nil, nil
}
func (l *gatedGeoLoader) LoadIPByBytes(geoipBytes []byte, country string) ([]*router.CIDR, error) {
	return nil, nil
}

func TestClearGeoSiteCacheResetsInFlightSingleflightAndDoubleBangKey(t *testing.T) {
	prevLoader := LoaderName()
	defer func() {
		SetLoader(prevLoader)
		ClearGeoSiteCache()
	}()

	gated := &gatedGeoLoader{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	RegisterGeoDataLoaderImplementationCreator("test_geodata_gated", func() LoaderImplementation {
		return gated
	})
	SetLoader("test_geodata_gated")
	ClearGeoSiteCache()

	// 1. Verify "!!foo" ({name:"!foo", not:true}) does not collide with "!foo" ({name:"foo", not:true}).
	mNotFoo, err := LoadGeoSiteMatcher("!foo")
	require.NoError(t, err)
	mDoubleBang, err := LoadGeoSiteMatcher("!!foo")
	require.NoError(t, err)
	assert.False(t, mNotFoo.ApplyDomain("plain.example.com"))
	assert.True(t, mNotFoo.ApplyDomain("bang.example.com"))
	assert.False(t, mDoubleBang.ApplyDomain("bang.example.com"))
	assert.True(t, mDoubleBang.ApplyDomain("plain.example.com"))

	// 2. Verify ClearGeoSiteCache resets in-flight singleflight while holding geoSiteCacheMu
	// so a post-clear caller cannot join an obsolete in-flight build and publish stale data.
	sel, err := ParseGeoSiteSelector("gated")
	require.NoError(t, err)

	oldDone := make(chan router.DomainMatcher, 1)
	go func() {
		m, loadErr := LoadGeoSiteMatcherBySelector(sel)
		assert.NoError(t, loadErr)
		oldDone <- m
	}()
	<-gated.started

	ClearGeoSiteCache()

	newMatcher, err := LoadGeoSiteMatcherBySelector(sel)
	require.NoError(t, err)
	assert.True(t, newMatcher.ApplyDomain("new.example.com"))
	assert.False(t, newMatcher.ApplyDomain("old.example.com"))

	close(gated.release)
	<-oldDone

	// Subsequent lookup must still serve new.example.com (never overwritten by old in-flight build).
	afterMatcher, err := LoadGeoSiteMatcherBySelector(sel)
	require.NoError(t, err)
	assert.True(t, afterMatcher.ApplyDomain("new.example.com"))
	assert.False(t, afterMatcher.ApplyDomain("old.example.com"))
}
