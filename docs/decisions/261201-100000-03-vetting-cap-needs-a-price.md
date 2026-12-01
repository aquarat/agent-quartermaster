# A spending cap needs a price: the combination is refused

- Date: 2026-12-01
- Decided by: an AI agent (the owner asked for the safer of "require a price" and "say plainly the
  cap cannot apply")
- Status: built
- Context: `261201-100000-02-vetting-prices-optional.md` lets a cloud vetter run with no known
  price; a monthly cap (`overBudget`, the `cap` action) can only count calls whose cost is known.

**What**: a cap and an unknown price never coexist silently. Each place that could create the
combination refuses it, and the vetting service fails closed should it arise anyway:

1. **Broker**: `POST /api/ui/vetting/cap` (setting or lowering, no tap), the `cap` challenge and
   its decide answer 409 when the cap is above 0 and the vetting service's health reports the
   provider's model price as `unknown`. Removing a cap (0) is always possible. When the service
   does not answer, or is older and reports no prices, nothing is refused (point 4 still holds).
2. **Setup**: "Set up LLM vetting" refuses an enabled API-key vetter whose provider has a cap
   and whose model has neither an entered nor a built-in price. The runner reads the caps from
   the broker's facts (`setup-facts` now carries `vetting_caps`; facts are prerequisites, never
   proof of approval); the form says the same before the tap and shows, under "Override prices",
   that the price is needed.
3. **Replays**: starting a replay of such a model with a cost limit (the page always sets one
   for a cloud vetter) or while the provider has a cap answers `409 no_price`.
4. **Service**: a live or replay call whose cost would be unknown while the provider has a cap
   or the replay has a cost limit is not made (`skipped: price`), and the spending table's Price
   column says "unknown: no call is made while the cap is set".

**Why refuse rather than warn**: a cap that silently stops counting is worse than no cap; the
owner sets one to bound spend, and a page note is easy to miss. Refusing costs one step (enter
the price, or remove the cap) and keeps "a cap is set" meaning "spend is bounded". Calls without
a cap keep running with unknown cost, which is the owner's "optional".

**Not chosen**: estimating unknown models from a similar one (wrong prices would count wrongly);
letting calls through and showing a warning.
