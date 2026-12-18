package geodata

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/singleflight"
	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

var (
	geoMode        bool
	geoLoaderName  = "memconservative"
	geoSiteMatcher = "succinct"
)

//  geoLoaderName = "standard"

func GeodataMode() bool {
	return geoMode
}

func LoaderName() string {
	return geoLoaderName
}

func SiteMatcherName() string {
	return geoSiteMatcher
}

func SetGeodataMode(newGeodataMode bool) {
	geoMode = newGeodataMode
}

func SetLoader(newLoader string) {
	if newLoader == "memc" {
		newLoader = "memconservative"
	}
	geoLoaderName = newLoader
}

func SetSiteMatcher(newMatcher string) {
	switch newMatcher {
	case "mph", "hybrid":
		geoSiteMatcher = "mph"
	default:
		geoSiteMatcher = "succinct"
	}
}

func Verify(name string) error {
	switch name {
	case C.GeositeName:
		_, err := LoadGeoSiteMatcher("CN")
		return err
	case C.GeoipName:
		_, err := LoadGeoIPMatcher("CN")
		return err
	default:
		return fmt.Errorf("not support name")
	}
}

// GeoSiteEntry wraps a compiled DomainMatcher so callers can hold a weak.Pointer
// to it without pinning obsolete matchers across ClearGeoSiteCache().
type GeoSiteEntry struct {
	Matcher router.DomainMatcher
}

// loadGeoSiteMatcherListSF deduplicates concurrent in-flight loads of the same
// raw GeoSite list without pinning decoded []*router.Domain graphs in RAM.
var loadGeoSiteMatcherListSF = singleflight.Group[[]*router.Domain]{}

// loadGeoSiteMatcherSF deduplicates concurrent matcher builds without caching errors.
var loadGeoSiteMatcherSF = singleflight.Group[*GeoSiteEntry]{}

// geoSiteCacheKey avoids string-prefix collisions such as "!" + "!foo" vs "!!foo".
type geoSiteCacheKey struct {
	name string
	not  bool
}

var (
	geoSiteCacheMu    sync.RWMutex
	geoSiteCache      = make(map[geoSiteCacheKey]*GeoSiteEntry)
	geoSiteGeneration atomic.Uint64
)

// GeoSiteSelector holds a pre-parsed GeoSite selector (list name, attributes,
// cache key, and negation flag) so hot-path lookups avoid reparsing strings.
type GeoSiteSelector struct {
	raw         string
	listName    string
	attrs       *AttributeList
	matcherName string
	hasAt       bool
	not         bool
}

func ParseGeoSiteSelector(countryCode string) (*GeoSiteSelector, error) {
	if countryCode == "" {
		return nil, fmt.Errorf("country code could not be empty")
	}

	not := false
	if countryCode[0] == '!' {
		not = true
		countryCode = countryCode[1:]
		if countryCode == "" {
			return nil, fmt.Errorf("country code could not be empty")
		}
	}
	countryCode = strings.ToLower(countryCode)

	parts := strings.Split(countryCode, "@")
	listName := strings.TrimSpace(parts[0])
	attrVal := parts[1:]
	attrs := parseAttrs(attrVal)

	if listName == "" {
		return nil, fmt.Errorf("empty listname in rule: %s", countryCode)
	}

	matcherName := listName
	if !attrs.IsEmpty() {
		matcherName += "@" + attrs.String()
	}

	return &GeoSiteSelector{
		raw:         countryCode,
		listName:    listName,
		attrs:       attrs,
		matcherName: matcherName,
		hasAt:       len(parts) > 1,
		not:         not,
	}, nil
}

func GeoSiteGeneration() uint64 {
	return geoSiteGeneration.Load()
}

func LoadGeoSiteMatcher(countryCode string) (router.DomainMatcher, error) {
	sel, err := ParseGeoSiteSelector(countryCode)
	if err != nil {
		return nil, err
	}
	return LoadGeoSiteMatcherBySelector(sel)
}

func LoadGeoSiteMatcherBySelector(sel *GeoSiteSelector) (router.DomainMatcher, error) {
	entry, _, err := LoadGeoSiteEntryBySelector(sel)
	if err != nil {
		return nil, err
	}
	return entry.Matcher, nil
}

// LoadGeoSiteEntryBySelector returns the cached *GeoSiteEntry and its generation.
// Errors are never cached (even when shared across concurrent callers), and
// ClearGeoSiteCache() releases all strong references so obsolete matchers are GC'd.
func LoadGeoSiteEntryBySelector(sel *GeoSiteSelector) (*GeoSiteEntry, uint64, error) {
	if sel == nil || sel.listName == "" || sel.matcherName == "" || sel.attrs == nil {
		return nil, 0, fmt.Errorf("country code could not be empty")
	}

	baseKey := geoSiteCacheKey{name: sel.matcherName, not: false}
	fullKey := geoSiteCacheKey{name: sel.matcherName, not: sel.not}

	geoSiteCacheMu.RLock()
	gen := geoSiteGeneration.Load()
	if entry, ok := geoSiteCache[fullKey]; ok {
		geoSiteCacheMu.RUnlock()
		return entry, gen, nil
	}
	baseEntry := geoSiteCache[baseKey]
	geoSiteCacheMu.RUnlock()

	if baseEntry == nil {
		var err error
		baseEntry, err, _ = loadGeoSiteMatcherSF.Do(sel.matcherName, func() (*GeoSiteEntry, error) {
			geoSiteCacheMu.RLock()
			existing := geoSiteCache[baseKey]
			geoSiteCacheMu.RUnlock()
			if existing != nil {
				return existing, nil
			}

			log.Infoln("Load GeoSite rule: %s", sel.matcherName)
			domains, err, _ := loadGeoSiteMatcherListSF.Do(sel.listName, func() ([]*router.Domain, error) {
				geoLoader, err := GetGeoDataLoader(geoLoaderName)
				if err != nil {
					return nil, err
				}
				return geoLoader.LoadGeoSite(sel.listName)
			})
			if err != nil {
				return nil, err
			}

			if sel.attrs.IsEmpty() {
				if sel.hasAt {
					log.Warnln("empty attribute list: %s", sel.raw)
				}
			} else {
				filteredDomains := make([]*router.Domain, 0, len(domains))
				hasAttrMatched := false
				for _, domain := range domains {
					if sel.attrs.Match(domain) {
						hasAttrMatched = true
						filteredDomains = append(filteredDomains, domain)
					}
				}
				if !hasAttrMatched {
					log.Warnln("attribute match no rule: geosite: %s", sel.raw)
				}
				domains = filteredDomains
			}

			var matcher router.DomainMatcher
			if geoSiteMatcher == "mph" {
				matcher, err = router.NewMphMatcherGroup(domains)
			} else {
				matcher, err = router.NewSuccinctMatcherGroup(domains)
			}
			if err != nil {
				return nil, err
			}
			return &GeoSiteEntry{Matcher: matcher}, nil
		})
		if err != nil {
			return nil, 0, err
		}
	}

	result := baseEntry
	if sel.not {
		result = &GeoSiteEntry{Matcher: router.NewNotDomainMatcherGroup(baseEntry.Matcher)}
	}

	geoSiteCacheMu.Lock()
	curGen := geoSiteGeneration.Load()
	if curGen == gen {
		if existing, ok := geoSiteCache[baseKey]; ok {
			baseEntry = existing
		} else {
			geoSiteCache[baseKey] = baseEntry
		}
		if sel.not {
			if existingNot, ok := geoSiteCache[fullKey]; ok {
				result = existingNot
			} else {
				result = &GeoSiteEntry{Matcher: router.NewNotDomainMatcherGroup(baseEntry.Matcher)}
				geoSiteCache[fullKey] = result
			}
		} else {
			result = baseEntry
		}
	}
	geoSiteCacheMu.Unlock()

	return result, gen, nil
}

var loadGeoIPMatcherSF = singleflight.Group[router.IPMatcher]{StoreResult: true}

func LoadGeoIPMatcher(country string) (router.IPMatcher, error) {
	if len(country) == 0 {
		return nil, fmt.Errorf("country code could not be empty")
	}

	not := false
	if country[0] == '!' {
		not = true
		country = country[1:]
	}
	country = strings.ToLower(country)

	matcher, err, shared := loadGeoIPMatcherSF.Do(country, func() (router.IPMatcher, error) {
		log.Infoln("Load GeoIP rule: %s", country)
		geoLoader, err := GetGeoDataLoader(geoLoaderName)
		if err != nil {
			return nil, err
		}
		cidrList, err := geoLoader.LoadGeoIP(country)
		if err != nil {
			return nil, err
		}
		return router.NewGeoIPMatcher(cidrList)
	})
	if err != nil {
		if !shared {
			loadGeoIPMatcherSF.Forget(country) // don't store the error result
			log.Warnln("Load GeoIP rule: %s", country)
		}
		return nil, err
	}
	if not {
		matcher = router.NewNotIpMatcherGroup(matcher)
	}
	return matcher, nil
}

func ClearGeoSiteCache() {
	geoSiteCacheMu.Lock()
	// Reset both singleflight groups while holding geoSiteCacheMu so no new-generation
	// caller can observe the bumped generation and join an old in-flight build.
	geoSiteGeneration.Add(1)
	geoSiteCache = make(map[geoSiteCacheKey]*GeoSiteEntry)
	loadGeoSiteMatcherListSF.Reset()
	loadGeoSiteMatcherSF.Reset()
	geoSiteCacheMu.Unlock()
}

func ClearGeoIPCache() {
	loadGeoIPMatcherSF.Reset()
}
