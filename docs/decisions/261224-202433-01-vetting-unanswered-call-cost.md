# LLM vetting: a call that brought back no answer is costed at its upper bound

- Date: 2026-12-24
- Decided by: a contributor (an AI agent), fixing a finding of a security review of 0.27.0;
  the choice between an upper bound and "unknown" awaits the owner's confirmation
- Status: built, not yet released
- Refines: `261201-100000-02-vetting-prices-optional.md` and
  `261201-100000-03-vetting-cap-needs-a-price.md` (an unknown cost is never logged as 0; a cap
  must be able to count every call it lets through)

**What was wrong.** A call that timed out, or whose connection broke after it carried the
request, has no usage in its row. For a model with a price the cost was then computed from zero
tokens: 0, recorded as a known cost. The provider may have generated up to the call's token
limit before the client went away, and may bill it. Such calls never counted toward a monthly
or daily cap or a replay's cost limit, and the page showed a spend that was too low. A
requester's text decides how long a model thinks, so a requester could make calls of this kind.

1. **Which attempts.** Those the service already refuses to retry because the provider may
   have processed them: an error once a connection carried the request (a timeout included),
   and no token count in whatever came back. A connection that could not be made, a missing
   sign-in and an answered call (any HTTP status) are costed as before.
2. **An upper bound, not "unknown".** The cost is the model's price for one input token per
   byte of the request body plus every output token the call allowed (`max_tokens`, or
   `max_output_tokens` for OpenAI; thinking counts against both). A token covers at least one
   byte of text and usually several, so a token per byte is well above what a provider counts
   for the request, the few tokens it adds around a message included; the built-in table's
   long-prompt tier and its upper bound for unknown cache prices apply as for any call. Why not
   `cost_unknown`: nothing sums an unknown cost, so a cap would still not count these calls,
   and a cap cannot refuse them beforehand the way it refuses a model without a price. The
   same reasoning as the built-in table's cache prices: the cost stays known and a cap can
   only overcount.
3. **What the owner sees.** The spend and a summary's cost include these bounds, so they can
   be higher than the provider's invoice, never lower. With the default limits one such call
   counts as roughly 0.2 USD on `claude-sonnet-5-5` (16000 output tokens at 10 USD a million,
   plus the request). The row keeps outcome `timeout` (or `http`) and empty token columns, which
   is how such a row is told from a priced answer. The alternative, logging these calls as
   `cost_unknown` and leaving caps blind to them, is a two-line change in
   `internal/vet/service.go`.
4. **Unchanged.** A model without a price is still logged with unknown cost and never called
   under a cap; calls on the ChatGPT plan cost 0; no schema, configuration or API field changes.
   Rows written before this change keep their 0.

**Tests.** `TestTimedOutCallCostsAnUpperBound` (the cost, the spend, and the next call skipped
as over the day's limit), `TestUnanswered`.
