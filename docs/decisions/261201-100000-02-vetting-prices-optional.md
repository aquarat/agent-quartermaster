# Vetting prices are optional: a built-in table, else unknown cost

- Date: 2026-12-01
- Decided by: the owner ("API call costing shouldn't need entering — it should either be
  optional or retrieved automatically"), design by an AI agent
- Status: built
- Replaces: the rule that a cloud vetter on an API key needs an entered input and output price
  (`261130-222608-02-vetting-setup-from-the-web-ui.md`, `VetPrice.check(..., required)`), and the
  vetting service's `skipped: price` for every call of a model without a configured price.

**What**:

1. **Prices are optional** in "Set up LLM vetting" (form and runner). The fields sit under an
   "Override prices" disclosure, open when a price was entered before. Entered, a price still
   needs at least input and output and overrides the built-in one; empty, nothing is written to
   `[prices]`. The signed parameter schema is unchanged.
2. **A built-in price table**, `vetapi.BuiltinPrices` (in the contract package because the
   vetting service prices with it, the root runner checks caps against it and the broker shows it
   to the form): Anthropic first-party prices, USD per million tokens, source "Anthropic pricing,
   as of 2026-11-03", version `builtin:anthropic-2026-11-03` recorded with every call it prices:

   | Model | Input | Output | Cache read | 5-minute cache write |
   |---|---|---|---|---|
   | `claude-fable-5-2` | 8 | 40 | 0.20 | 10 |
   | `claude-opus-5-5` | 4 | 20 | 0.20 | 5 |
   | `claude-sonnet-5-5` | 2 | 10 | 0.10 | 2.5 |
   | `claude-haiku-5-5` | 0.10 (0.50 above 100K prompt tokens) | 0.50 (2.50 above) | unknown | unknown |

   Exact model IDs only (a dated variant is not matched). Haiku's tiering is represented (a
   prompt — input plus cache tokens — above 100,000 tokens is billed at the higher pair). Its
   cache prices are not known; the vetters send no `cache_control`, so their calls carry no cache
   tokens. Should a call report some anyway, they are costed at an **upper bound**: a cache
   read at the applicable input price, a cache write at twice it. (Amended on review, before
   any release: the first version logged such a call with unknown cost, which let calls under a
   cap run as "priced" and then not count; with the bound the cost stays known and a cap can only
   overcount.)
   **No OpenAI model is listed**: no sourced price was at hand, and a wrong price would make a
   cap count wrongly.
3. **Unknown cost** when neither applies: the call is still made and logged with its tokens,
   `calls.cost_unknown = 1` (a new column, `CHECK (0,1)`, added to older databases at start;
   older rows are all known, since older versions never called without a price) and
   `price_version = "unknown"`. Its `cost_microusd` is 0 but never read as its cost: it does not
   reach the `spend` table (so not a cap), a summary row counts it apart
   (`cost_unknown_calls`, the sum being a lower bound), a case shows "unknown (no price for the
   model)", an export says `cost_unknown: true`, and the spending table says "+ N calls of
   unknown cost" next to the month's sum.
4. **Health** reports each running cloud vetter's pricing (`prices`: `configured`, `built-in`,
   `unknown`, `plan`, with the numbers), shown in the spending table's Price column.

**Why**: a table compiled into the release is the "retrieved automatically" the owner asked
for, without a network lookup the vetting service would need egress and parsing for (neither
provider publishes prices through its API). Unknown rather than 0 keeps the cost data honest:
a 0 would read as free and silently disable a cap.

**Mixed versions**: an older vetting service sends no `prices` and no unknown-cost fields; the
page then shows "–" and sums as before (an older service never calls without a configured
price). A configuration without `[prices]` is only ever written by a runner of this version,
which also restarts the service with the same binary.
