package common

import (
	"strings"
	"unicode/utf8"

	C "github.com/metacubex/mihomo/constant"
)

type DomainSuffix struct {
	Base
	suffix  string
	adapter string
}

func (ds *DomainSuffix) RuleType() C.RuleType {
	return C.DomainSuffix
}

func (ds *DomainSuffix) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	domain := metadata.RuleHost()
	// Fast path for ASCII hostnames: compare suffix in place without allocating
	// strings.ToLower(domain) or "."+ds.suffix.
	for i := 0; i < len(domain); i++ {
		if domain[i] >= utf8.RuneSelf {
			lower := strings.ToLower(domain)
			n := len(lower) - len(ds.suffix)
			return lower == ds.suffix || (n > 0 && lower[n-1] == '.' && strings.HasSuffix(lower, ds.suffix)), ds.adapter
		}
	}
	n := len(domain) - len(ds.suffix)
	if n < 0 {
		return false, ds.adapter
	}
	if n > 0 && domain[n-1] != '.' {
		return false, ds.adapter
	}
	tail := domain[n:]
	for i := 0; i < len(tail); i++ {
		c := tail[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != ds.suffix[i] {
			return false, ds.adapter
		}
	}
	return true, ds.adapter
}

func (ds *DomainSuffix) Adapter() string {
	return ds.adapter
}

func (ds *DomainSuffix) Payload() string {
	return ds.suffix
}

func NewDomainSuffix(suffix string, adapter string) *DomainSuffix {
	return &DomainSuffix{
		Base:    Base{},
		suffix:  strings.ToLower(suffix),
		adapter: adapter,
	}
}

var _ C.Rule = (*DomainSuffix)(nil)
