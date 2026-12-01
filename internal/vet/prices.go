package vet

import (
	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// pricing is how one cloud call is priced: the owner's [prices] entry, the built-in table, the
// ChatGPT plan (cost 0), or nothing known (decision 261201-100000-02).
type pricing struct {
	source  string // vetapi.PriceConfigured, PriceBuiltin, PricePlan or PriceUnknown
	price   Price  // configured, or the built-in numbers
	builtin vetapi.BuiltinPrice
}

func (p pricing) known() bool { return p.source != vetapi.PriceUnknown }

// version is what calls.price_version records.
func (p pricing) version() string {
	switch p.source {
	case vetapi.PriceBuiltin:
		return p.builtin.Version
	case vetapi.PriceUnknown:
		return vetapi.PriceUnknown
	}
	return p.price.Version
}

// info is the pricing as Health.Prices shows it.
func (p pricing) info() vetapi.PriceInfo {
	pi := vetapi.PriceInfo{Source: p.source, Version: p.version()}
	if p.source == vetapi.PriceConfigured || p.source == vetapi.PriceBuiltin {
		pi.Input, pi.Output, pi.CacheRead, pi.CacheWrite = p.price.Input, p.price.Output, p.price.CacheRead, p.price.CacheWrite
	}
	if p.source == vetapi.PricePlan {
		pi.Version = ""
	}
	return pi
}

// priceOf finds the price of a call of model on a cloud vetter: an entered price first, then
// the built-in table. The local vetter is never priced (it costs 0 and is not asked here).
func (s *Service) priceOf(v *vetter, model string) pricing {
	if v.chatgpt != nil {
		// On the plan a call costs nothing in money; it counts against the plan's limits.
		return pricing{source: vetapi.PricePlan, price: Price{Version: "chatgpt-plan"}}
	}
	if p, ok := s.cfg.Prices[v.name+"/"+model]; ok {
		return pricing{source: vetapi.PriceConfigured, price: p}
	}
	if b, ok := vetapi.LookupBuiltinPrice(v.name, model); ok {
		return pricing{source: vetapi.PriceBuiltin, builtin: b,
			price: Price{Version: b.Version, Input: b.Input, Output: b.Output, CacheRead: b.CacheRead, CacheWrite: b.CacheWrite}}
	}
	return pricing{source: vetapi.PriceUnknown}
}

// costOf is a call's cost in micro-USD and whether it is known. An unknown cost is never
// reported as 0: the row says so (calls.cost_unknown) and nothing sums it.
func costOf(vetterName string, p pricing, r result) (int64, bool) {
	switch p.source {
	case vetapi.PricePlan:
		return 0, true
	case vetapi.PriceUnknown:
		return 0, false
	case vetapi.PriceBuiltin:
		b := p.builtin
		price := p.price
		if b.LongPromptTokens > 0 && r.inTok+r.cacheRead+r.cacheWrite > b.LongPromptTokens {
			price.Input, price.Output = b.LongInput, b.LongOutput
		}
		if !b.CacheKnown {
			// Cache prices not known: an upper bound, so that the cost stays known and a cap
			// can only overcount (a cache read never costs more than input, a cache write not
			// more than twice it).
			price.CacheRead, price.CacheWrite = price.Input, 2*price.Input
		}
		return cost(vetterName, price, r), true
	}
	return cost(vetterName, p.price, r), true
}
