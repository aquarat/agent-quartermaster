# cf.read and cf.read.private read the account's configuration, path by path

- Date: 2026-12-18
- Decided by: the owner (Forgejo #27, the plan in comment 538: an allow-list grown path by
  path, not every GET under `/accounts/{id}/`); a contributor (AI agent) for the paths found
  in the provider, the Turnstile redaction, the preset exception and the probes
- Status: accepted, released in 0.26.0
- Changes: `docs/CLOUDFLARE.md` §2.1 (cf.read and cf.read.private routes, R:turnstile), §2.2,
  §3 (named scopes and the preset), §3.3, §8 (proxy parent permissions); `docs/AGENTS.md`
  (Cloudflare); the approval page's scope texts and permission checklist

**Problem.** A tool that snapshots a Cloudflare account root (its own GETs, then `tofu plan`
with the `cloudflare/cloudflare` provider through the proxy) was refused on its first account
call under cf.read (`GET /accounts/{a}/rulesets`, hint `cf.admin`). The only grant that read
the account was cf.admin, which also writes.

**Why not every GET under `/accounts/{id}/`.** cf.read is auto-approved and may be standing,
and its catalogue text promises no secrets, tokens, personal data or object data. A blanket
GET would hand out, without a tap, tunnel run tokens, KV values, R2 objects, Images signing
keys, Worker source, packet captures and the like. So each path below was added on its own,
after checking what it answers.

**What.** All GET; `{acct}` is the item's account only; any query string is passed on (list
items page with `?per_page=500&cursor=…`).

| Path under `/accounts/{acct}` | Scope | Why there |
|---|---|---|
| `rulesets`, `rulesets/{id}`, `rulesets/phases/{phase*}/entrypoint` | cf.read | as the zone's (rules; header values in transform rules, as on the zone side) |
| `rules/lists`, `rules/lists/{id}`, `…/{id}/items`, `…/{id}/items/{id}` | cf.read | IPs, hostnames, ASNs, redirects: configuration |
| `workers/scripts/{script*}/schedules` | cf.read | cron expressions |
| `workers/services/{script*}` | cf.read | the provider's Worker resource reads it first: ids, dates, handlers, usage model, never source |
| `workers/domains/{id}` | cf.read | the list (already cf.read) by id |
| `pages/projects/{project*}/domains/{name}` | cf.read | the list (already cf.read) by name |
| `challenges/widgets`, `challenges/widgets/{id}` | cf.read, R:turnstile | the widget with its `secret` redacted |
| `members`, `members/{id}` | cf.read.private | names, email addresses, roles |
| `alerting/v3/policies[/{id}]` | cf.read.private | recipients' email addresses |
| `alerting/v3/destinations/webhooks[/{id}]` | cf.read.private | a webhook URL is often a credential in itself |

The provider's reads were taken from its source (`terraform-provider-cloudflare` 5.30,
`cloudflare-go` v7.16): each resource's `Read` and `ImportState`. Already covered before this
change: Access apps, policies, groups and organizations, D1 databases (configured ones), the
Workers script and Pages project lists, Pages domains (cf.read); identity providers, a Pages
project by name and a Worker's settings (cf.read.private).

**Deliberately left out (cf.admin, or cf.call for one call):**

- `GET …/workers/scripts/{script}/content/v2` (and `…/content`): the Worker's source, which
  the provider's `cloudflare_workers_script` reads on every refresh. Source is code, not
  configuration; the preset lists it. So planning a Worker script still needs more than the
  read scopes; the refusal names that path.
- `GET …/workers/scripts/{script}/subdomain` (`cloudflare_workers_script_subdomain`): not one
  of the issue's resources; harmless, so easy to add if a run asks for it.
- `GET …/rules/lists/bulk_operations/{id}`: polled only after a list write.
- Ruleset versions, a policy's `test`, other alerting destinations (PagerDuty, ...): not read
  by the issue's resources.
- Account ruleset dry runs (`PUT|POST …/rulesets…?dry_run=true`): cf.read's dry runs exist
  because cf.rulesets checks zone ruleset writes; nothing checks account ruleset writes, so
  they stay writes for cf.admin.
- `{phase*}` still accepts `[a-z_]` only, on accounts as on zones: `ddos_l4`/`ddos_l7`
  entrypoints are not read by phase (the provider reads rulesets by id).

**The Turnstile secret.** The global redaction already replaced a non-empty string under any
`secret` key, for every grant. The route redaction `R:turnstile` (as `R:dcv`) also replaces
any other shape of it and makes a non-JSON answer a 502, so the route never passes on an
answer it could not check. Nobody gets the secret through aqmas: cf.admin is still refused the
widget GET (built-in exact-call only), and a cf.call grant for it gets the global redaction.
The provider keeps `secret` as a computed, sensitive value, so a refresh stores the marker.

**The preset and the exact-call-only list.** Decision `261217-213025-01` keeps the named
scopes off every call of the preset and of the exact-call-only list. Two of the paths the owner
agreed are on them: `GET /accounts/*/members` (preset, "account members") and `GET
/accounts/*/challenges/widgets/*` (preset and built-in exact-call only, "Turnstile secret").
They are exceptions, by route (`overPreset`, held by `TestOverPresetRoutes`), and each route
names the entries it passes over (`* /accounts/*/members (and below)`, `GET
/accounts/*/challenges/widgets/*`): a call another preset or built-in entry lists as well, one
added in a later release say, stays off the scope (review of #27). Match lets
cf.read.private make the members GETs and cf.read the widget GET, because their answers carry
no credential there (members: personal data, under the scope for personal data; the widget:
its secret redacted). Everything else about those lists stays: while the preset is on, both
are `denied` for every grant (an upgraded broker keeps the preset until the owner chooses); an
owner's `deny`, `exact_call_only` or scope `extra_deny` entry refuses them; cf.admin may not
read a widget. The refusal for a widget no longer adds "only a grant for this exact call can
make it" when the hint is cf.read.

**Refusals name the scope.** `NeedsScope` already picks the lowest-risk scope that has the
path, so a refusal for a members, notification or webhook path says `cf.read.private` (not
`cf.admin`), and for a widget `cf.read`. It now tries the named scopes for an exact-call-only
call too (Match decides), instead of naming `cf.call` at once.

**Parent token.** The token check probes `GET …/rulesets` (Account Rulesets Read),
`…/rules/lists` (Account Filter Lists Read), `…/members?per_page=1` (Account Settings Read)
and `…/alerting/v3/policies` (Notifications Read). Each is only part of a scope, so a failure
names no scope "that will fail"; the title says which reads need it, as the KV probe does.

**Configurable.** Any of these is turned off per scope with `extra_deny`, e.g.
`[cloudflare.scopes."cf.read"] extra_deny = ["GET /accounts/{acct}/challenges/widgets"]`, or
for every grant with `deny`. The scopes' catalogue texts are unchanged (they are in every
installation's pinned fingerprint); the page's own texts say what they newly cover.

**Not done.** `aqmas cf env --request` already takes several scopes for one run (`--request
cf.read --request cf.read.private`); nothing was added. The Pages domain answers carry
`validation_data` (a TXT value), as the list already did under cf.read; it was not redacted
here.
