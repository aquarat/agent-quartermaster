package vetapi

// The built-in price table (decision 261201-100000-02): what a cloud vetter's call costs when the
// owner entered no price for its model. It is part of the contract because three parties read
// it: the vetting service prices calls with it, the root runner checks a spending cap has a
// price to count with, and the broker shows it on the setup form. An entered price
// ([prices."<vetter>/<model>"]) always wins; a model in neither is logged with unknown cost.
//
// Only prices with a source are listed. A model whose price cannot be stated exactly is left
// out rather than approximated: a wrong price would make a spending cap count wrongly.

// BuiltinPrice is one model's published price in US dollars per million tokens.
type BuiltinPrice struct {
	Vetter string  `json:"vetter"`
	Model  string  `json:"model"` // exact model ID; a dated or other variant is not matched
	Input  float64 `json:"input"`
	Output float64 `json:"output"`
	// CacheRead and CacheWrite (the 5-minute cache write) apply only when CacheKnown. The
	// vetters send no cache_control, so their calls have no cache tokens; should a call report
	// some while CacheKnown is false, they are costed at an upper bound (a read at the input
	// price, a write at twice it), so the cost stays known and a cap can only overcount.
	CacheRead  float64 `json:"cache_read,omitempty"`
	CacheWrite float64 `json:"cache_write,omitempty"`
	CacheKnown bool    `json:"cache_known"`
	// LongPromptTokens > 0: a call whose prompt (input, cache read and cache write tokens)
	// exceeds it is billed at LongInput and LongOutput instead.
	LongPromptTokens int     `json:"long_prompt_tokens,omitempty"`
	LongInput        float64 `json:"long_input,omitempty"`
	LongOutput       float64 `json:"long_output,omitempty"`
	// Source says where the numbers come from and as of when; Version is recorded with every
	// call priced by this entry (calls.price_version).
	Source  string `json:"source"`
	Version string `json:"version"`
}

const (
	anthropicPricingSource  = "Anthropic pricing (first-party API), as of 2026-11-03"
	anthropicPricingVersion = "builtin:anthropic-2026-11-03"
)

// BuiltinPrices is the table, in display order. OpenAI models are not listed: no sourced
// price was at hand, so an OpenAI vetter on an API key logs unknown cost unless the owner
// enters its price.
var BuiltinPrices = []BuiltinPrice{
	{Vetter: VetterAnthropic, Model: "claude-fable-5-2", Input: 8, Output: 40, CacheRead: 0.20, CacheWrite: 10, CacheKnown: true,
		Source: anthropicPricingSource, Version: anthropicPricingVersion},
	{Vetter: VetterAnthropic, Model: "claude-opus-5-5", Input: 4, Output: 20, CacheRead: 0.20, CacheWrite: 5, CacheKnown: true,
		Source: anthropicPricingSource, Version: anthropicPricingVersion},
	{Vetter: VetterAnthropic, Model: "claude-sonnet-5-5", Input: 2, Output: 10, CacheRead: 0.10, CacheWrite: 2.5, CacheKnown: true,
		Source: anthropicPricingSource, Version: anthropicPricingVersion},
	// Haiku 5.5 is priced by prompt size (up to 100K tokens, and above); its cache prices are
	// not known here (costed at the upper bound above).
	{Vetter: VetterAnthropic, Model: "claude-haiku-5-5", Input: 0.10, Output: 0.50, LongPromptTokens: 100_000, LongInput: 0.50, LongOutput: 2.50,
		Source: anthropicPricingSource, Version: anthropicPricingVersion},
}

// LookupBuiltinPrice returns the built-in price of a vetter's model, if the table has one.
func LookupBuiltinPrice(vetter, model string) (BuiltinPrice, bool) {
	for _, p := range BuiltinPrices {
		if p.Vetter == vetter && p.Model == model {
			return p, true
		}
	}
	return BuiltinPrice{}, false
}
