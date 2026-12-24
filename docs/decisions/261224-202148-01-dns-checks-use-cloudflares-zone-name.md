# Cloudflare: the DNS checks use Cloudflare's name for the zone, not the configured one

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. The
  two choices marked "for the owner" below await the owner's confirmation.
- Status: accepted, not yet released
- Changes: `docs/CLOUDFLARE.md` §4 ("The zone's name in DNS checks"), §6, §8.1 step 3

**Problem.** A zone is configured as a name and an id. The name is free text: the file takes
any lower-case label string, the approval page proposes one and lets the owner edit it, and a
zone whose name has characters outside ASCII gets another name by default. The DNS guard rails
completed and compared record names with that configured name. Where it was not the zone's DNS
name (example.com configured as `prod`), every record name was read as a name below the label
(`id.example.com.prod`), so no record was the apex and none was a protected name:
`dns-protected` and `protected-hostname` did not apply to that zone's DNS writes. The ruleset
guards already ask Cloudflare for the name for this reason (`261215-141500-01` §2, item 2).

**Decision.** Every check of a DNS write or a cache purge that reads the zone's name uses the
name Cloudflare reports for the zone id (`GET /zones/{id}` with the item's token, the answer's
`id` matching, remembered for the process's life, as the ruleset guards do): `dns-protected`,
`protected-hostname` on DNS records, the `name` glob of `cf.dns.edit`, the `dns-name` snapshot
(its key and its before GET) and the purge check's "URL in the zone". The configured name
stays what agents and cards call the zone (`zone=prod`), what hints name, and what the
catalogue checks a `name` glob against.

- **Fail closed.** When Cloudflare does not confirm the name (the GET fails, answers another
  id or no name), the write answers 502 `upstream` and nothing is written. The same when the
  name is not a plain ASCII hostname (lower-case letters, digits, `-`, `.`): aqmasd compares
  names as ASCII and cannot tell what such a zone's apex or a relative name in it is. A zone
  with an internationalised name is served when Cloudflare reports it in its ASCII (`xn--`)
  form, which was not tried against Cloudflare.
- **The `name` glob.** The catalogue requires a glob to lie inside the configured zone name, so
  in a zone configured as `prod` a glob is written `*.dev.prod`. The proxy reads the part
  before the configured name as relative to the zone: `*.dev.prod` covers `*.dev.example.com`.
  Before, such a grant matched relative record names by accident (`x.dev` was read as
  `x.dev.prod`) and refused full ones. For the owner: the alternative is to leave the glob
  untranslated, which makes a name-limited grant in such a zone match nothing.
- **Cache purge.** In a zone under another name every purge was refused (no URL is "in" the
  label). It now works there, checked against the DNS name. For the owner: this is a flow that
  did not work before; it follows from using one name for every check.
- **Cost.** One more `GET /zones/{id}` per zone and process, on the first DNS write or purge
  there. The proxy parent already holds Zone Read (§8).

**Not done.** The configuration still accepts any name for a zone, and nothing compares it
with Cloudflare's at setup or Look up. Refusing a differing name there, or keeping a display
name and a DNS name side by side, would be a change to the configuration and the page; with
the checks reading Cloudflare's name the label no longer decides anything a guard rail reads.
The other users of the configured name were left as they are, because they refuse when the
name is wrong: Workers custom domains and routes (hostnames must lie in the grant's zone name),
R2 custom domains and the "served by its own zone" lookup of the ruleset guards (a hostname is
looked up in the configured zone whose name it ends with).

**Rollback.** No configuration or schema change. An older aqmasd compares with the configured
name again.

**Tests.** `TestDNSZoneConfiguredUnderAnotherName` (the protected hostname's record, the apex,
`protected_dns_names`, the snapshot key, the glob, purge, and the answers Cloudflare may give
for the zone), `TestDNSNameGlob`. The test harness's fake Cloudflare now answers `GET
/zones/{id}` for its two configured zones, as Cloudflare does; `TestRulesetProtectedZoneName`
sets the nameless answer it tests itself.
