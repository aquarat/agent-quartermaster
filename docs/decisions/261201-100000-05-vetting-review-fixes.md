# Review fixes to the vetting setup changes (models, effort, prices)

- Date: 2026-12-01
- Decided by: an AI agent, from an independent review of the branch before any release
- Status: built
- Amends: `261201-100000-01` … `-04` (all unreleased).

1. **ChatGPT-plan calls skip the model check again.** The price change folded the plan vetter
   into the branch meant for the local vetter, so before every call it sent the plan's token
   to `GET /v1/models` (where that token was never sent before) and recorded `http` or
   `model-mismatch` without calling. The three cases are separate again (plan: no price, no cap,
   no check; key: price and cap; local: the `/v1/models` check), with a regression test whose
   fake does not list the model.
2. **Unknown cache prices are costed at an upper bound**, not as unknown cost: a cache read at
   the applicable input price, a cache write at twice it (`internal/vet/prices.go`). Otherwise a
   built-in price without cache prices (Claude Haiku 5.5) let a call run under a cap as priced
   and then not count. With the bound the cost stays known and a cap can only overcount.
   Recorded in `261201-100000-02`.
3. **Default limits follow the effort.** With the model's default effort (`high` on some models)
   or `medium` and above, a configuration without `max_tokens` / `max_output_tokens` /
   `timeout_seconds` now gets 16000 tokens and 120 s (`medium` included: it is the unset
   default on some models, and adaptive thinking at `medium` can still pass 4096); `low` and
   `minimal` keep 4096 and 30 s; explicit values win (`callLimits`, `internal/vet/config.go`). Thinking counts against
   the token limit, so the old limits turned higher efforts into truncated or timed-out (and
   still billed) calls. Checked before relying on it: the broker's `vetEnqueue` is a
   non-blocking send, inputs are handed over with a 1 s deadline and dropped on failure, and
   the calls are made by the vetting service's own workers, so a slower vote holds up no
   request; a call queued longer than `max_queue_age_seconds` is skipped as stale.
4. **No model is preselected.** When the key's list arrives and no model is set (a vetter not
   set up yet, or switched off), the select starts at "Choose a model" instead of the newest
   (possibly most expensive) model, and an enabled vetter without a model is refused before the
   tap ("choose the model, or enter its ID").
5. Smaller: choosing the installed model again restores the effort it was set up with;
   switching OpenAI from a key to the plan turns the Model field back into a text field (keeping
   the chosen ID) and back again; the `cost_unknown` migration tolerates another process adding
   the column at the same time; a partial index (`calls_cost_unknown`, rows with unknown cost)
   serves the health page's monthly count.

6. **Stopping waits for a running call.** A call may now take 120 s and stopping the service
   waits for it (the ChatGPT sign-in is saved on the way out), longer than systemd's 90 s default
   stop timeout: `aqmas-vet.service` sets `TimeoutStopSec=180`. The unit is written by "Set up LLM
   vetting", so an existing installation gets it when that runs again.
