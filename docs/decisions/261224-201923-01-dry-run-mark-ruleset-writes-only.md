# Cloudflare: only a zone ruleset write is reported as a dry run

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0. The choice between
  "not marked" and "refused" below awaits the owner's confirmation.
- Status: accepted
- Follows: `261217-112314-01-ruleset-refs-dry-runs-targets.md` §2 (dry runs marked), which
  settled the spelling of the parameter and left the route open.
- Changes: `docs/CLOUDFLARE.md` §2.1, §4.1 step 6 and 7, §7; `docs/API.md` §5.5
  (`X-Aqmas-Dry-Run`); `docs/AGENTS.md` (Cloudflare)

**Problem.** A call was marked `(dry run)` in the `cf_write` and `cf_refused` audit rows, the
owner's push, the log and the `aqmas cf env` lines whenever its query had `dry_run=true`, on
every route. Cloudflare documents `dry_run` on the Rulesets API mutation endpoints only; on
every other endpoint it is an unknown parameter and the write is made. The proxy forwards any
query on every route, so a DNS record, a tunnel configuration or any `cf.admin` write could be
made for real and reach the owner labelled as a dry run. The alarm that contradicts the label
(`DRY RUN CHANGED IT`) compares ruleset snapshots and so existed for ruleset routes only.
§4.1 promised that "a real write is never marked as one".

**Decision.** A call is a dry run to aqmasd only when both hold:

1. its query asks for one, as before (`api.CFDryRun`: a `dry_run` parameter spelled exactly so,
   every value `true` once percent-decoded);
2. its method and path are a zone ruleset write, one of the routes with snapshot type
   `ruleset` or `ruleset-entrypoint` (`cfscope.Route.RulesetWrite`): the entrypoint PUT, the
   ruleset POST, the rule POST, PATCH and DELETE and the ruleset PUT by id, under cf.rulesets,
   cf.read, cf.admin or cf.call. These are the routes where Cloudflare documents the parameter
   and where aqmasd compares the ruleset's before- and after-snapshots, so the mark is checked
   and not only claimed.

Every other call with `dry_run` in its query is forwarded as before, query included, and is
reported as the write it is: no `(dry run)` in the audit detail (the query itself stays
visible there), none in the push, `dry_run=false` in the log. Refusals follow the same rule
(`cfscope.Catalogue.DryRun`, by method and path).

**The CLI follows the broker.** `aqmas cf env` derived the mark from the query too. aqmasd now
sets `X-Aqmas-Dry-Run: true` on the answers and refusals of the calls it treats as dry runs,
and the shim marks a line only when that header is there. With a broker that predates the
header the CLI marks nothing, which errs on the side of reading a dry run as a write.

**Why not refuse `dry_run` on the other routes (400).** It would also protect a well-meaning
agent that believes it is planning. It was not done because aqmas cannot tell for every path
whether Cloudflare honours the parameter: `cf.admin` and `cf.call` reach paths no route names,
among them the account ruleset endpoints, where Cloudflare documents `dry_run` and a
`tofu plan` under `cf.admin` sends it (decision `261218-160157-01`). A refusal would break
that plan; a refusal limited to the named scopes' routes would leave the owner's record
depending on the mark rule anyway. Not marking is safe whichever way Cloudflare behaves: a
write is never under-reported. The agent guide now says that only zone rule changes have a
dry run.

**Consequence the owner may want changed.** An account ruleset dry run under `cf.admin` (or
`cf.call`) now reads as a write in the audit row and the push, although Cloudflare writes
nothing: aqmas has no snapshot of an account ruleset to check it with. Marking those too
would need a snapshot type for account rulesets.

**Unchanged.** Dry runs under cf.read (the four routes, exactly `?dry_run=true`), the
comparison of snapshots, `dry_run_changed` and `dry_run_unconfirmed`, and that a dry run is
pushed and snapshotted like a write (the owner's decision in `261217-112314-01`).

**Rollback.** No schema or configuration change. An older aqmasd marks by the query alone and
sends no header; a newer CLI then marks nothing.

**Tests.** `TestDryRunMarkOnlyOnRulesetWrites` (cfproxy), `TestShimMarksDryRuns` (client).
Cloudflare itself was not exercised.
