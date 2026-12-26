Superseded in part by `261224-201923-01-dry-run-mark-ruleset-writes-only.md` (§2: a call is marked as a dry run only on zone ruleset writes, not on every route; `aqmas cf env` follows the broker's `X-Aqmas-Dry-Run` header)

# Ruleset rules paired by ref; dry runs marked, and allowed under cf.read; origin-rule and redirect targets judged

- Date: 2026-12-17
- Decided by: the owner (Forgejo #24, comment 339: "The recommendations are fine, please
  proceed with those suggested fixes", answering comments 327 and 330), and a contributor (AI
  agent) for the details below.
- Status: released in 0.24.0
- Follows: `261215-141500-01-ruleset-creation-and-zone-reach.md`, whose open questions 1 to 3
  this answers. Its question 4 (SSL and Certificates Read on the proxy parent) was settled by
  `261215-133527-01`.
- Changes: `ruleset-keep-rules`, `ruleset-protected-hostname` and `ruleset-protected-removal`
  pair rules by id or ref; dry runs are marked in the audit row, push, log and `aqmas cf env`
  lines; cf.read may send four ruleset writes as dry runs; `ruleset-protected-hostname` also
  judges where origin rules and redirects send requests. docs/CLOUDFLARE.md 2.1, 4, 4.1, 7.

## 1. Rules paired by id or ref

The `cloudflare/cloudflare` provider 5.x updates a ruleset with `PUT
/zones/{zone}/rulesets/{id}` and never sends rule ids (they are computed). It sends each rule's
`ref`, and Cloudflare keeps the id of the earlier rule whose `ref` is repeated ("The `ref`
field is a user-defined external identifier that must be unique for each rule in a ruleset ...
the rule ID will be preserved"; "By default, when you create a rule, its `ref` value will be
equal to the rule ID", Terraform docs, "Rule IDs change when I modify a ruleset"). Comparing
ids only, `ruleset-keep-rules` saw every rule dropped.

Decision: one pairing (`pairRules`) serves every guard that compares a written rule with its
earlier version: keep-rules, the protected-hostname guard and the removal guard. A body rule
with an `id` pairs with the earlier rule of that id; one without pairs by `ref` with the earlier
rule whose ref (its id when it has none) is that. Strict where Cloudflare's choice is not
certain:

- a body rule whose `id` and `ref` name different earlier rules pairs with nothing;
- an `id` or `ref` no earlier rule has, or a ref two earlier rules share, pairs with nothing;
- an earlier rule that two or more body rules name pairs with none of them (review on
  `issue-24-followups-review`: pairing the first claimant let a body keep a protective rule
  "unchanged" by its ref while a second rule carrying its id, which Cloudflare might apply to
  it, moved it to another host).

An unpaired body rule is new; an unpaired earlier rule is removed (keep-rules, and the removal
guard in the protective phases).

**Smuggling a rule in by its ref.** Pairing by ref gives a body exactly what pairing by id
already gave: an agent can read every id with a GET. A rule paired with a rule that covers a
protected hostname may not newly cover one, change its action, parameters or enabled state,
or (in the protective phases) stop covering one, whichever way it was paired. What pairing by
ref could add is a second claimant: two body rules naming the same earlier rule (two equal
refs, or a ref and the same rule's id). None of them is paired: each is a new rule and may not
match a protected hostname at all, and the earlier rule counts as dropped. A ref on a different rule's id, or a ref that names
a rule whose own ref is something else, pairs with nothing. `ref` (and `expression`, `action`,
`action_parameters`, `enabled`, which the guards read and which were missing) join the strict
JSON field list, so `Ref` is refused rather than read differently by Cloudflare. Tests:
`TestPairRules`, `TestRulesetRefSmuggling`.

## 2. Dry runs marked

Provider 5.25 and later sends the same POST or PUT with `?dry_run=true` while planning.
aqmasd keeps treating these as writes (scope, guard rails, snapshots, audit, push), so a dry
run gets the answer the real write would get. A call is a dry run when its query has a
`dry_run` parameter and every value of it is `true` once percent-decoded, as Cloudflare reads
it (`api.CFDryRun`); a key that decodes or folds to `dry_run` without being spelled exactly so
(`dry%5Frun`, `Dry_Run`) makes it no dry run, so that a cf.rulesets holder can't mark a real
write as one (`dry_run=true&dry%5Frun=false`). It is marked:

- the `cf_write` and `cf_refused` audit details show the path with its query and `(dry run)`;
- the push ends `(dry run)`; the log line has `query` and `dry_run`;
- `aqmas cf env` prints the call with its query (clipped, sanitised) and `(dry run)`.

aqmasd also compares the ruleset's before- and after-snapshots of every ruleset dry run (the
`version`, else the rules; for a creation, that the entrypoint is still missing). If they
differ, Cloudflare did not honour the flag, or another client changed the ruleset meanwhile:
the answer carries a warning, the audit row `dry_run_changed`, and a push `DRY RUN CHANGED IT`
goes out. When there is no after-snapshot to compare, the audit row says
`dry_run_unconfirmed` and the push `(dry run, unconfirmed: compare the snapshots)`, so the
owner, not only the agent, hears that it could not be checked. Skipping the push and snapshots for dry runs (comment 327's possible follow-up) was
not done: the owner asked to keep them.

## 3. Dry runs under cf.read

Cloudflare's documentation, read 2026-12-17:

- "Validate rule changes before deployment" (Rulesets API): "Supported Rulesets API mutation
  endpoints accept the `dry_run=true` query parameter ... with POST, PUT, PATCH, and DELETE
  operations at the account or zone level. A dry run performs the same authorization and
  server-side validation checks as the requested operation. It does not create, update,
  delete, or publish any configuration." Changelog 2026-09-17: "does not persist or publish
  it. Successful operations that normally return a 200 response return `result: null`."
- The API reference of each of the four routes lists the query parameter `dry_run`
  ("Validates the request without persisting changes when set to `true`. Responses that
  normally return 200 return `result: null`"): "Update an account or zone entry point ruleset"
  (`PUT …/rulesets/phases/{ruleset_phase}/entrypoint`), "Create an account or zone ruleset"
  (`POST …/rulesets`), "Create an account or zone ruleset rule" (`POST …/rulesets/{ruleset_id}/rules`)
  and "Update an account or zone ruleset" (`PUT …/rulesets/{ruleset_id}`). Each page covers
  the zone form.

So cf.read gains these four routes, each only when the raw query is exactly `dry_run=true`
(not `dry_run=true&x=1`, a repeated or percent-encoded parameter, or `TRUE`): one meaning,
which Cloudflare documents. They carry the cf.rulesets snapshot types and guard rails, and the
cf.rulesets checks apply as to a grant without `phase`: a configured zone, a phase cf.rulesets
may write, kind `zone` and a phase's first ruleset for a creation. The rule PATCH and DELETE
also document `dry_run`, but the issue asked for PUT and POST, and they stay cf.rulesets
only. cf.read is auto-approved, so the cost of Cloudflare not honouring the flag would be an
unreviewed ruleset write; it would still have passed every guard rail, it would be in the
snapshots (revertable) and the audit, and the comparison in 2 pushes it at once.
`[cloudflare.scopes."cf.read"] extra_deny = ["PUT /zones/*/rulesets", "POST /zones/*/rulesets"]`
turns the four off. The scope's catalogue text is unchanged (it is part of the pinned
fingerprint); the approval page's own description and docs say what cf.read newly covers.

The same comparison of snapshots is what makes this safe to leave on by default: the owner
asked for it (comment 330, accepted in 339) on the condition that Cloudflare documents the
flag on each path, which it does.

## 4. Origin-rule and redirect targets

`ruleset-protected-hostname` judged only rule expressions. It now also refuses a new or
changed rule whose action sends a zone's requests or visitors to a protected hostname,
matched as `protected-hostname` matches (exact, a wildcard on either side, a value that can't
be judged counts), against every protected hostname, in every zone:

- `route` (Origin Rules, `http_request_origin`, cf.admin only): `host_header`, `origin.host`
  (DNS record override; "a hostname on the same Cloudflare account (possibly on a different
  zone)") and `sni.value`. A non-string, or a key in another case (`Host`, which strict JSON
  does not cover because header maps elsewhere may use it), counts as a match.
- `redirect` (`http_request_dynamic_redirect`, which cf.rulesets may write):
  `from_value.target_url.value` and `.expression`. A dynamic target is judged only in a few
  forms (a literal URL; `concat` whose leading string arguments fix the host, or end with it
  before `http.request.uri.path` or `http.request.uri`, which begin with `/`: Cloudflare's own
  examples `concat("https://www.example.com", http.request.uri.path)` and `concat("https://",
  "www.example.com", http.request.uri.path)` were refused at first; `concat("https://",
  http.host, "/…")` and `concat("/…", …)`, the request's own host; `wildcard_replace(
  http.request.full_uri, …, "<URL>")`; `lower`/`upper` of these); anything else is refused.
  Cloudflare's own example `concat("https://", ip.src.country, ".example.com")` is a reason:
  the country code `ID` makes `id.example.com`. `from_list` can't be judged.

Why redirects too: a redirect does not change what a protected hostname serves, but it sends
a zone's visitors to it with a path and query the rule chooses (an identity provider's login
or authorize URL, say). The owner wants this rail strict when in doubt (issue #24), and it
cannot be overridden.

Unchanged rules (paired, same expression, action, parameters, enabled) are not re-checked, so
a rule the owner set up in the dashboard does not block other changes to its ruleset.

Checked and left out: `set_config` names no host; Request Header Transform Rules cannot set
`Host`; URL rewrites change only path and query; cache rules shape only the cache key.
Response header transforms (`Location`, `Refresh`; cf.admin only), Cloud Connector rules
(cf.admin only), Snippets (writes deny-listed) and Workers (their routes and domains are under
`protected-hostname`) can also send traffic elsewhere; they are outside a ruleset rule's action
parameters and are not judged here.

## Rollback

No schema or configuration change (docs/UPDATES.md). An older aqmasd pairs by id only, refuses
cf.read's dry runs, marks nothing and does not judge targets.
