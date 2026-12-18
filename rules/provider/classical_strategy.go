package provider

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules/common"
)

type classicalStrategy struct {
	rules []C.Rule
	// domains indexes homogeneous Domain / DomainSuffix classical rule providers.
	// Value true means subdomains also match (DOMAIN-SUFFIX); false means exact only (DOMAIN).
	domains map[string]bool
	count   int
	parse   common.ParseRuleFunc
}

func (c *classicalStrategy) Behavior() P.RuleBehavior {
	return P.Classical
}

func (c *classicalStrategy) Match(metadata *C.Metadata, helper C.RuleMatchHelper) bool {
	if c.domains != nil {
		return c.matchDomain(metadata.RuleHost())
	}
	for _, rule := range c.rules {
		if m, _ := rule.Match(metadata, helper); m {
			return true
		}
	}

	return false
}

func (c *classicalStrategy) matchDomain(host string) bool {
	// Fast path for ASCII hostnames: normalize into a stack buffer when mixed-case
	// so map lookups allocate 0 bytes even on uppercase inputs.
	var lowerBuf [256]byte
	hasUpper := false
	isASCII := true
	for i := 0; i < len(host); i++ {
		b := host[i]
		if b >= utf8.RuneSelf {
			isASCII = false
			break
		}
		if b >= 'A' && b <= 'Z' {
			hasUpper = true
		}
	}

	if isASCII && hasUpper && len(host) <= len(lowerBuf) {
		for i := 0; i < len(host); i++ {
			b := host[i]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			lowerBuf[i] = b
		}
		h := lowerBuf[:len(host)]
		if _, ok := c.domains[string(h)]; ok {
			return true
		}
		for {
			idx := bytes.IndexByte(h, '.')
			if idx < 0 {
				return false
			}
			h = h[idx+1:]
			if isSuffix, ok := c.domains[string(h)]; ok && isSuffix {
				return true
			}
		}
	}

	h := host
	if !isASCII || hasUpper {
		h = strings.ToLower(host)
	}
	if _, ok := c.domains[h]; ok {
		return true
	}
	for {
		idx := strings.IndexByte(h, '.')
		if idx < 0 {
			return false
		}
		h = h[idx+1:]
		if isSuffix, ok := c.domains[h]; ok && isSuffix {
			return true
		}
	}
}

func (c *classicalStrategy) Count() int {
	return c.count
}

func (c *classicalStrategy) Reset() {
	c.rules = nil
	c.domains = nil
	c.count = 0
}

func (c *classicalStrategy) Insert(rule string) {
	r, err := c.payloadToRule(rule)
	if err != nil {
		log.Warnln("parse classical rule [%s] error: %s", rule, err.Error())
		return
	}
	c.count++
	if c.domains != nil {
		switch dr := r.(type) {
		case *common.DomainSuffix:
			c.domains[dr.Payload()] = true
			return
		case *common.Domain:
			p := dr.Payload()
			if _, exists := c.domains[p]; !exists {
				c.domains[p] = false
			}
			return
		default:
			// A non-domain rule was inserted after FinishInsert(): fall back to
			// linear rules while preserving all previously indexed domain entries.
			c.rules = make([]C.Rule, 0, len(c.domains)+1)
			for domain, isSuffix := range c.domains {
				if isSuffix {
					c.rules = append(c.rules, common.NewDomainSuffix(domain, ""))
				} else {
					c.rules = append(c.rules, common.NewDomain(domain, ""))
				}
			}
			c.domains = nil
		}
	}
	c.rules = append(c.rules, r)
}

func (c *classicalStrategy) payloadToRule(rule string) (C.Rule, error) {
	tp, payload, target, params := common.ParseRulePayload(rule, false)
	switch tp {
	case "MATCH", "RULE-SET", "SUB-RULE":
		return nil, fmt.Errorf("unsupported rule type on classical rule-set: %s", tp)
	}
	return c.parse(tp, payload, target, params, nil)
}

func (c *classicalStrategy) FinishInsert() {
	if c.domains != nil || len(c.rules) == 0 {
		return
	}
	for _, r := range c.rules {
		switch r.(type) {
		case *common.Domain, *common.DomainSuffix:
		default:
			return
		}
	}
	domains := make(map[string]bool, len(c.rules))
	for _, r := range c.rules {
		switch rule := r.(type) {
		case *common.DomainSuffix:
			domains[rule.Payload()] = true
		case *common.Domain:
			p := rule.Payload()
			if _, exists := domains[p]; !exists {
				domains[p] = false
			}
		}
	}
	c.domains = domains
	c.rules = nil
}

func NewClassicalStrategy(parse common.ParseRuleFunc) *classicalStrategy {
	return &classicalStrategy{rules: []C.Rule{}, parse: parse}
}
