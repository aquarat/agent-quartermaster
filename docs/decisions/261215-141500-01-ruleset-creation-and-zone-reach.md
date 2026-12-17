# Ruleset creation through cf.rulesets; zone rules compared only with protected names they can reach

Follow-up: the owner answered questions 1 to 3 below (issue #24, comment 339); what was built
is `261217-112314-01-ruleset-refs-dry-runs-targets.md`.

- Date: 2026-12-15
- Decided by: a contributor (AI agent), working on Forgejo issue #24 ("cf.rulesets: OpenTofu
  can't create a zone's first ruleset (POST is on the deny-list; the protected-hostname guard
  ignores the zone)"). The owner's open questions are at the end; until they are answered, the
  cautious option is built.
- Status: built on branch `issue-24-cf-rulesets`
- Changes: `cf.rulesets` gains `POST /zones/{zone}/rulesets`, which leaves the deny-list;
  `ruleset-protected-hostname` and `ruleset-protected-removal` compare a zone's rules only with
  the protected hostnames the zone's rules can reach, when aqmasd can confirm that.
  docs/CLOUDFLARE.md 2.1, 3, 4 and 4.2.

## The problem

The `cloudflare/cloudflare` provider 5.x (OpenTofu, Terraform) creates a `cloudflare_ruleset`
with `POST /zones/{zone}/rulesets`, never with the phase entrypoint PUT. The deny-list refused
every such POST, so a tool built on the provider could not create a zone's first ruleset even
with a `cf.rulesets` grant. Then the entrypoint PUT that a script could use instead was refused
in a zone that holds no protected hostname: `ruleset-protected-hostname` compared every rule
without an `http.host` condition with every protected hostname, in every zone.

## 1. Creating a phase's first zone ruleset

`POST /zones/{zone}/rulesets` is a `cf.rulesets` route with the entrypoint's snapshot type and
guard rails. It is accepted only when it does what the entrypoint PUT that is already allowed
would do:

- The body's `kind` is exactly `zone`. Any other kind (`custom`, which Cloudflare allows at zone
  level in `http_request_firewall_custom`; `root`; `managed`) or none is 403 `denied`, also for
  `cf.admin`, as the deny-list refused it before. `kind` joins the strict-JSON field list, so a
  second spelling (`Kind`) is refused.
- The body's `phase` is a phase `cf.rulesets` may write and, when the grant names a phase, that
  one. This is scope enforcement (403 `no_grant`, with `X-Aqmas-Needs-Scope`), as `{phase}` is
  on the entrypoint PUT; `cf.admin` is not limited by it, as on the PUT.
- The phase has no ruleset yet. aqmasd checks this with the before GET it already makes for the
  entrypoint snapshot (`GET /zones/{zone}/rulesets/phases/{phase}/entrypoint`): only a 404 lets
  the POST through. A ruleset there (or any 2xx) is 403 `denied` naming its id; any other
  answer is 502 and nothing is written.

Kind and phase are checked before anything is read upstream. The rules in the body then go
through the guard rails of a first entrypoint PUT (`ruleset-protected-hostname`;
`ruleset-keep-rules` and the removal guard have nothing before to compare). Snapshots are the
entrypoint's: before = missing, after = the GET of the entrypoint, object key
`ruleset-entrypoint:<zone id>:<phase>`, so a revert is the entrypoint PUT of the snapshot.

**Races.** Another client (the dashboard, another tool) can create the phase's ruleset between
aqmasd's GET and the POST. aqmasd does not lock against that, because a lock in aqmasd would
not stop those other clients. Cloudflare closes the gap itself: a phase has at most one
zone-level entry point ruleset ("Each phase has at most one entry point ruleset at the account
level and at the zone level", Ruleset Engine docs, "About rulesets"), and a second
`kind: "zone"` POST is refused with 400, code 20217 ("exceeded maximum number of zone rulesets
for phase ..."), as reported in terraform-provider-cloudflare issues 6273 and 6569. So a lost
race ends in Cloudflare's refusal and replaces nothing. Two such POSTs through aqmasd race the
same way.

`DELETE /zones/{zone}/rulesets/{id}` stays on the deny-list: `tofu destroy` of a ruleset is
refused, as before.

## 2. Which protected hostnames a zone's rules can reach

A zone-level rule runs for requests to hostnames at or below the zone's name. Researched cases
where it reaches further (Cloudflare docs, 2026-12-15):

- **Cloudflare for SaaS.** A zone's custom hostnames can be in any domain ("vanity domains (for
  example, `customer.com`)", SaaS "Domain support"), and the SaaS zone's WAF custom rules, rate
  limiting, transform rules, origin rules and cache rules apply to their traffic ("Product
  compatibility"). In the same account, an exact-match custom hostname even takes priority over
  the hostname's own zone ("Certificate and hostname priority"). So a SaaS zone's rules can
  run for a protected hostname of another zone. **Detectable**: the zone's custom hostnames.
- **Origin Rules** (`route` action, phase `http_request_origin`): a DNS record override and SNI
  override may name "a hostname on the same Cloudflare account (possibly on a different
  zone)" ("Origin Rules settings"), and no restriction is documented for the Host header
  override. Such a rule does not run for the other zone's hostname, but it sends this zone's
  visitors to that hostname's origin. That phase is not one `cf.rulesets` may write; only
  `cf.admin` can.
- **DNS-only records that lead into this zone** (added in review): "If a hostname resource
  record is not proxied (gray-clouded) for a zone on Cloudflare, that zone's settings are not
  applied and any settings configured at the associated origin are applied instead. This
  origin could be another zone on Cloudflare" ("Certificate and hostname priority"), and
  "Cloudflare will also proxy a request if a hostname on a CNAME chain ... is proxied", with
  the example of a DNS-only CNAME in one zone to a proxied hostname in another zone of the
  account ("Proxied DNS records"). So when a protected hostname's record in its own zone is
  DNS only and leads to a proxied hostname of this zone, its requests get this zone's settings
  and rules, Host unchanged. **Detectable**: the protected hostname's records in its own zone.
- **Workers routes and custom domains, partial (CNAME) zones, subdomain zones**: nothing found
  that makes a zone's rulesets run for a hostname outside it. A subrequest to another zone is
  evaluated by that zone. A subdomain zone takes over its subtree from the parent, so
  comparing the parent's rules with names below the parent only over-includes, which is safe.
- **Allowed phases with effects elsewhere**: a cache key includes the zone's id (Cloudflare
  Trace's `key_string`), so `http_request_cache_settings` cannot reach another zone's cache;
  Request Header Transform Rules cannot set `Host`; URL rewrites change only path and query.
  A dynamic redirect can send visitors to a protected hostname, but that was never judged
  (the guard reads expressions), and it does not change what the protected hostname serves.
- **Account-level rulesets** run across zones, but they are written under `/accounts/…`, which
  `cf.rulesets` does not reach; they do not change what a zone rule can do.

Decision: for a zone ruleset write (entrypoint PUT, creation, ruleset PUT by id, rule
POST/PATCH/DELETE), `ruleset-protected-hostname` and `ruleset-protected-removal` compare the
rules only with the protected hostnames at or below the zone's name when **all** of these hold;
otherwise with every protected hostname, as before:

1. The phase is one `cf.rulesets` may write (`cfscope.AllowedPhases`). In other phases (only
   `cf.admin` writes them), such as `http_request_origin`, every protected name counts.
2. Cloudflare confirms the zone's name: `GET /zones/{id}` with the item's token, its `id`
   matching. The configured name is not used, because the owner typed it and a mistake there
   would open the guard. A zone id never changes its name, so the answer is remembered for the
   process's life.
3. Cloudflare lists no custom hostnames for the zone: `GET /zones/{id}/custom_hostnames` answers
   `success` with an empty list and no `total_count` above 0, asked on every write that needs it
   (custom hostnames can be added at any time). Anything else counts as "has custom hostnames",
   including an error or a token that cannot read them (the list needs SSL and Certificates
   Read).
4. Every protected name that would be dropped is served by its own zone (added in review):
   it is a plain name in a configured zone other than this one, and `GET
   /zones/{its zone}/dns_records?name=<name>` lists at least one `A`, `AAAA` or `CNAME`
   record of exactly that name, all proxied, and no more records than it returned. A
   wildcard protected name, a name in no configured zone, a name covered only by a wildcard
   record, and any error keep every name. The configured zone is only where aqmasd looks: a
   wrong one finds no record and keeps every name.

"At or below" is judged per protected name: a plain name counts when it is the zone or below
it; `*.name` when `name` is at, above or below the zone (it then covers hosts in the zone);
`*`, any other wildcard form and names aqmasd cannot judge (non-ASCII, ...) always count. aqmasd
makes these GETs only when some protected name would be dropped, so a zone that holds every
protected name costs nothing extra. A refusal says why every protected name counted (custom
hostnames, a DNS-only record, a name or list aqmasd could not confirm, the phase).

The rail stays never-overridable. Residual risks, accepted:

- The owner can add a custom hostname in the dashboard after a rule was accepted; the rule then
  also runs for it. Nothing aqmasd serves can add one (`/zones/*/custom_hostnames` writes are on
  the deny-list, also for `cf.admin`).
- The owner can likewise make a protected hostname's record DNS only after a rule was
  accepted. No agent can: `protected-hostname` refuses DNS writes touching a protected
  hostname, also for `cf.admin`.
- An origin rule (DNS record override), load balancer or Worker of the protected hostname's
  own zone that sends its requests on to a proxied hostname of this zone was not researched to
  the end: the docs say a Worker's subrequest to another zone is evaluated by that zone, but
  not which `Host` an origin-rule override presents there. Only cf.admin or the owner can set
  those up, in the protected hostname's zone.
- The guard judges rule expressions, not where an action sends a request; this was so before
  and is unchanged (question 3).

## Rollback

No schema or configuration change. An older aqmasd denies the POST again and compares every
rule with every protected name again.

## Questions for the owner (asked on issue #24)

1. OpenTofu's updates are still refused by `ruleset-keep-rules`: provider 5.x updates with `PUT
   /zones/{zone}/rulesets/{id}` and never sends rule ids (they are computed), and Cloudflare
   keeps a rule's id only when the body repeats its `ref`. Recommended: count an existing rule
   as kept when the body has a rule with the same `ref` (a rule's `ref` is its id unless set),
   with the protected-hostname guards still treating it as new (strict). Built: unchanged.
2. Provider 5.25 and later sends the same POST/PUT with `?dry_run=true` at plan time; aqmasd
   treats it as a write (guards, audit, snapshots, push). Recommended and built: keep that for
   now; a follow-up could skip pushes and snapshots for dry runs.
3. Origin-rule targets (`host_header`, `origin.host`, `sni` of a `route` action, cf.admin only)
   are not checked against protected hostnames. Recommended: a separate issue.
4. (Found after the comment on the issue; not asked there.) The recommended proxy parent token
   (CLOUDFLARE.md 8) leaves out SSL and Certificates, and listing custom hostnames needs SSL
   and Certificates Read, so with that token the narrowing never applies and the issue's
   second refusal stays. Recommended: add SSL and Certificates Read (zones) to the proxy
   parent, after checking what else it lets the token read (certificate writes stay on the
   deny-list either way). Built: the docs describe it as an option; nothing else changes.
