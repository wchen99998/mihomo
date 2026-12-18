package common

import (
	"fmt"
	"strings"
	"sync/atomic"
	"weak"

	"github.com/metacubex/mihomo/component/geodata"
	_ "github.com/metacubex/mihomo/component/geodata/memconservative"
	"github.com/metacubex/mihomo/component/geodata/router"
	_ "github.com/metacubex/mihomo/component/geodata/standard"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

type cachedGeoSiteMatcher struct {
	gen   uint64
	entry weak.Pointer[geodata.GeoSiteEntry]
}

type GEOSITE struct {
	Base
	country    string
	selector   *geodata.GeoSiteSelector
	cached     atomic.Pointer[cachedGeoSiteMatcher]
	adapter    string
	recodeSize int
}

func (gs *GEOSITE) RuleType() C.RuleType {
	return C.GEOSITE
}

func (gs *GEOSITE) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	domain := strings.ToLower(metadata.RuleHost())
	return gs.MatchDomain(domain), gs.adapter
}

// MatchDomain implements C.DomainMatcher
func (gs *GEOSITE) MatchDomain(domain string) bool {
	if len(domain) == 0 {
		return false
	}
	matcher, err := gs.GetDomainMatcher()
	if err != nil {
		return false
	}
	return matcher.ApplyDomain(domain)
}

func (gs *GEOSITE) Adapter() string {
	return gs.adapter
}

func (gs *GEOSITE) Payload() string {
	return gs.country
}

func (gs *GEOSITE) GetDomainMatcher() (router.DomainMatcher, error) {
	gen := geodata.GeoSiteGeneration()
	if cached := gs.cached.Load(); cached != nil && cached.gen == gen {
		if entry := cached.entry.Value(); entry != nil {
			return entry.Matcher, nil
		}
	}
	sel := gs.selector
	if sel == nil {
		var err error
		sel, err = geodata.ParseGeoSiteSelector(gs.country)
		if err != nil {
			return nil, fmt.Errorf("load GeoSite data error, %w", err)
		}
	}
	entry, loadedGen, err := geodata.LoadGeoSiteEntryBySelector(sel)
	if err != nil {
		return nil, fmt.Errorf("load GeoSite data error, %w", err)
	}
	// Hold only a weak.Pointer so ClearGeoSiteCache() immediately allows GC to
	// reclaim obsolete compiled matchers even on rarely-matched rules.
	if geodata.GeoSiteGeneration() == loadedGen {
		gs.cached.Store(&cachedGeoSiteMatcher{gen: loadedGen, entry: weak.Make(entry)})
	}
	return entry.Matcher, nil
}

func (gs *GEOSITE) GetRecodeSize() int {
	if matcher, err := gs.GetDomainMatcher(); err == nil {
		return matcher.Count()
	}
	return 0
}

func NewGEOSITE(country string, adapter string) (*GEOSITE, error) {
	if err := geodata.InitGeoSite(); err != nil {
		log.Errorln("can't initial GeoSite: %s", err)
		return nil, err
	}

	selector, err := geodata.ParseGeoSiteSelector(country)
	if err != nil {
		return nil, fmt.Errorf("load GeoSite data error, %w", err)
	}

	geoSite := &GEOSITE{
		Base:     Base{},
		country:  country,
		selector: selector,
		adapter:  adapter,
	}

	matcher, err := geoSite.GetDomainMatcher() // test load
	if err != nil {
		return nil, err
	}

	log.Infoln("Finished initial GeoSite rule %s => %s, records: %d", country, adapter, matcher.Count())

	return geoSite, nil
}

var _ C.Rule = (*GEOSITE)(nil)
