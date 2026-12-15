# cf.read reads a zone's whole configuration, with domain-validation values redacted

- Date: 2026-12-15
- Decided by: a contributor (AI agent), building Forgejo issue #19, which left the
  domain-validation question to the build
- Status: on branch `issue-19-cf-read-routes`, not released
- Changes: `docs/CLOUDFLARE.md` §2.1 (cf.read routes, R annotation), §3.3 (route redactions),
  §8 (proxy parent permissions); the approval page's permission checklist

**Problem.** A tool that snapshots a zone (OpenTofu with the `cloudflare/cloudflare` provider)
stopped with `no_grant` under cf.read on plain configuration GETs, and the refusal pointed at
cf.admin, which is break-glass. Configuration can only narrow a scope, so the owner could not
add the routes either.

**What.**

- cf.read gains GET (only) on `/zones/{zone}/dnssec`, `…/url_normalization`,
  `…/argo/tiered_caching`, `…/cache/tiered_cache_smart_topology_enable`,
  `…/ssl/certificate_packs[/{id}]`, `…/custom_hostnames[/{id}]`,
  `…/custom_hostnames/fallback_origin`, and the single objects `…/pagerules/{id}` and
  `…/workers/routes/{id}`. Each path was checked against Cloudflare's API reference. `{zone}`
  is a configured zone as for every cf.read route; `{id}` is `[A-Za-z0-9_-]{1,64}`, which
  covers the UUIDs (certificate packs, custom hostnames) and 32-hex ids (page rules, Worker
  routes) Cloudflare uses.
- Certificate packs and custom hostnames carry domain-validation (DCV) values. For cf.read
  these routes redact them (new route annotation `R:dcv`, `cfscope.Route.Redact`, applied by
  cfproxy after the global set): every `txt_value`, `http_body`, `http_url` at any depth
  (they sit in `validation_records`, `dcv_delegation_records`, `ownership_verification_http`
  and, in older custom hostname answers, directly on `ssl`), and `value` under
  `ownership_verification`, key names case-insensitive. cf.admin, which the owner approves
  with a tap, gets them as Cloudflare sends them. An unknown redaction name, or an answer on
  such a route that is not JSON, makes the proxy answer 502 rather than pass the answer on
  unchecked; a JSON answer is always re-encoded from the form that was checked.
- Writes are unchanged: cf.read has no write route, and the deny-list keeps refusing every
  non-GET on certificate packs, custom hostnames and page rules.
- The proxy parent needs SSL and Certificates **Read** for the certificate pack and custom
  hostname reads (Write stays on the leave-out list); URL normalisation is filed under Sanitize
  Read in Cloudflare's reference, needed only if the parent cannot already read it.

**Why redact rather than move the two route groups behind a tap.** The snapshot needs the
objects (ids, hosts, status, settings), not the tokens: OpenTofu keeps the validation fields as
computed values, so refresh and import still work with the marker in them. A configuration that
copied a token into a DNS record would write the marker, which the `redacted-write` guard
refuses. Putting the routes behind a tap would make every routine snapshot wait for the owner.
The tokens are not credentials (each is bound to Cloudflare's own CA account or hostname
check, and the TXT ones end up in public DNS), so this is the cautious end of a low risk.

**Not done.** The owner may prefer the values unredacted under cf.read (they are published in
DNS once placed) or the reads behind cf.read.private; either is a small change to the
`optR(RedactDCV)` routes in `internal/server/cfscope/routes.go`.
