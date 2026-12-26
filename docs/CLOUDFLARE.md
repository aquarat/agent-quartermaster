# aqmas milestone 2: Cloudflare access through aqmasd

Status: built and tested (milestone 2). Wire types: `internal/api/cloudflare.go`; agent and web
API: `docs/API.md` section 5; catalogue: `internal/server/cfscope/`; operator setup: section 8
(on a sealed broker, from the approval page: §8.1, decision `261203-141315-01`).

Goal: an account-wide Cloudflare API token should not sit on hosts where agents can read it; it
lives only on the bastion inside aqmasd. Agents get **time-boxed area grants** (Cloudflare work
comes in bursts on a project day: per-call approval would get in the way) and use them
through aqmasd's **proxy**, which checks every call against the grant's scope, injects the
parent token, enforces the owner's Cloudflare rules (guard rails) and snapshots objects before
writing them. Tools that cannot use the proxy get a **minted child token** (fallback).

Threat model: almost every agent session is trustworthy; aqmas contains one compromised
session or service on one host. So: reads are cheap (auto-approved), writes are scoped and
time-boxed, nothing an agent holds is a long-lived Cloudflare secret, and every write leaves an
audit row, a push notification and a revertable snapshot.

## 1. Model

- **Items.** What the proxy serves is a Cloudflare item: one parent token and one Cloudflare
  account, at a path `org/service/name` (decision `261205-093808-01`). The personal item
  `personal/dns-cdn/proxy` is configured in the file or the configuration pin (§6, §8.1) and
  is the only one with token mode; any organisation may hold any number of other items (kind
  `cloudflare-proxy`, made on the approval page, §8.2), each with its own token, account,
  names and policy, and its own CA-signed configuration chain. Agents name the item by its
  path in every request (`aqmas cf request acme/cloudflare/main cf.dns.edit zone=acme.example`);
  without a path the broker uses the host's only item. A request, its grant, its "approve
  similar" rule, its approval window and the auto-approval cap all belong to one item; the
  proxy serves one item per call, with that item's token, account and names.
- A request of kind `cloudflare` names a **scope** from the built-in catalogue (section 2; or one exact call, `cf.call`, §2.2: an agent may ask for any call, and only the owner's deny-list, §3, refuses one outright),
  its **parameters** (zone, tunnel, script, ...) and a **mode**:
  - `proxy` (default): no secret is returned. The host calls
    `https://<bastion>:8443/cf/client/v4/<cloudflare path>` with its mTLS client certificate and
    `X-Aqmas-Grant: <grant id>[,<id>...]`. Revoking the grant stops it at once.
  - `token` (fallback): aqmasd mints a child API token limited by a fixed per-scope template,
    the grant's expiry and the configured IP condition (`token_ip_condition`), and returns its value **once**.
- Scope names and their parameter keys are **built into the code** (Go: `cfscope`; web:
  `web/src/cfscopes.ts`) so the approval page can always describe what it signs. aqmasd's config
  may only narrow scopes (section 6).
- Parameters naming zones, tunnels and D1 databases use **names configured in aqmasd**
  (`[[cloudflare.zones]]` etc.); aqmasd maps them to ids. An unconfigured zone/tunnel/database
  can only be reached with `cf.admin` (a tunnel that agents should not edit routinely is simply
  left out of the config). Set up on the approval page, the configuration starts with
  **everything the token reaches** (§8.1 step 3, decision `261215-140000-01`). The token is the
  list of what agents may ask for, and the owner unticks what they should not name. The list is
  still explicit and signed whole: a zone the token gains later is not reachable until the
  owner adds it (Look up shows it; one tap).
- **Approval** works as in M1 (passkey per decision; the canonical text now carries
  `scope`, `scope_params`, `mode`, `ip_condition`; API.md 5.4). `cf.read` and `cf.cache.purge`
  in proxy mode are **auto-approved** (config can turn that off). "Approve similar for N hours" (standing
  approvals) exists per scope, proxy mode only, matching host + address + scope + exact
  scope_params. Never for `cf.admin`, `cf.read.private` or `cf.call`, never for token mode.
- A proxy grant is usable only from the **address the request came from** (as M1 binds SSH
  certificates with `source-address`).

## 2. Scope catalogue

Risk L/M/H/A = low/medium/high/admin. TTLs: default / max. "Token": child-token template
(permission group names; `acct` = account resources, `zone` = the zone parameter's zone).
Every write scope also includes the GETs of the objects it writes, so one grant is enough.

| Scope | Params | Risk | Auto | Standing | TTL | Token |
|---|---|---|---|---|---|---|
| `cf.read` | – | L | yes | yes | 8h / 8h | – |
| `cf.read.private` | – | H | never | never | 1h / 2h | – |
| `cf.dns.edit` | `zone`, `name`? | H | no | yes | 2h / 8h | zone: DNS Write, Zone Read |
| `cf.tunnel.config` | `tunnel` | H | no | yes | 2h / 8h | – |
| `cf.access.apps` | – | H | no | yes | 2h / 8h | – |
| `cf.access.policies` | – | H | no | yes | 2h / 8h | – |
| `cf.access.idp-org` | – | H | no | no | 1h / 2h | – |
| `cf.rulesets` | `zone`, `phase`? | H | no | yes | 2h / 8h | – |
| `cf.zone-settings` | `zone` | M | no | yes | 1h / 8h | – |
| `cf.cache.purge` | `zone` | L | yes | yes | 1h / 8h | zone: Cache Purge, Zone Read |
| `cf.workers.deploy` | `script`, `zone`? | M | no | yes | 2h / 8h | acct: Workers Scripts Write, Account Settings Read; zone: Workers Routes Write, Zone Read |
| `cf.pages` | `project` | M | no | yes | 2h / 8h | acct: Pages Write, Account Settings Read |
| `cf.d1` | `db`, `access`=read\|migrate | M | no | yes | 1h / 8h | acct: D1 Read or D1 Write, Account Settings Read |
| `cf.r2.admin` | – | M | no | yes | 1h / 8h | – |
| `cf.r2.objects` | `bucket`, `access`=read\|write | M | no | yes | 1h / 8h | acct: Workers R2 Storage Read or Write |
| `cf.email` | `zone` | H | no | no | 1h / 8h | – |
| `cf.admin` | – | A | never | never | 1h / 1h | – |
| `cf.call` (§2.2) | `method`, `path` | A | never | never | 15m / 1h | – |

Deferred (not in M2): `cf.token.ci:{repo}` (minting long-lived CI deploy tokens into a CI
secret store); `cf.access.service-tokens` (the response carries `client_secret`; rare, done
by the owner in the dashboard. A `cf.call` grant for the creating call does not help: the
call is made and the token exists at Cloudflare, but its `client_secret` comes back
redacted, §2.2 and §3.3).

### 2.1 Route tables

Paths are below `/client/v4`. Every placeholder is checked against the configuration of the
item whose grant serves the call (one item per call; another item's zones, tunnels, databases
and account do not match). Placeholders:

| Placeholder | Accepts | Bound to |
|---|---|---|
| `{acct}` | the item's `account_id` only | always |
| `{zone}` | 32 lowercase hex, a configured zone | the `zone` param's id when the scope has one |
| `{tunnel}` | UUID, a configured tunnel | the `tunnel` param's id when the scope has one |
| `{db}` | UUID, a configured D1 database | the `db` param's id |
| `{script}` | `[a-z0-9][a-z0-9_-]{0,62}` | the `script` param |
| `{project}` | `[a-z0-9][a-z0-9-]{0,57}` | the `project` param |
| `{bucket}` | R2 bucket name | the `bucket` param |
| `{phase}` | one of `cfscope.AllowedPhases` | the `phase` param when set |
| `{id}` | `[A-Za-z0-9_-]{1,64}` | – |
| `{name}` | `[A-Za-z0-9_.-]{1,128}` | – |
| `{key...}` | the rest of the path, ≥ 1 segment, percent-encoding allowed (R2 object keys) | – |
| `{dbname}` | the NAME of a configured D1 database (wrangler looks databases up by name) | the `db` param |

`cf.admin` accepts any well-formed id for `{zone}`/`{tunnel}`/`{db}` (configured or not) but
still only the configured `{acct}`.

Annotations: **S:type** = snapshot type (section 4.2), **G:name** = guard rails (section 4),
**U** = upload (streamed, `upload_max_body_bytes`), **J** = JWT passthrough (the client's
`Authorization: Bearer <upload JWT>` is forwarded and the parent token is NOT injected; the JWT
came from an upload-session call the same scope allowed), **R:name** = a response redaction
beyond the global set (section 3.3), for that scope only.

**`cf.read`** (GET, plus the ruleset dry runs below):
```
/accounts/{acct}
/accounts/{acct}/cfd_tunnel                       /accounts/{acct}/cfd_tunnel/{tunnel}
/accounts/{acct}/cfd_tunnel/{tunnel}/configurations   /accounts/{acct}/cfd_tunnel/{tunnel}/connections
/accounts/{acct}/access/apps   /accounts/{acct}/access/apps/{id}   /accounts/{acct}/access/apps/{id}/policies
/accounts/{acct}/access/policies   /accounts/{acct}/access/policies/{id}
/accounts/{acct}/access/groups     /accounts/{acct}/access/groups/{id}
/accounts/{acct}/access/organizations   /accounts/{acct}/access/service_tokens
/zones   /zones/{zone}
/zones/{zone}/dns_records   /zones/{zone}/dns_records/{id}   /zones/{zone}/dns_records/export
/zones/{zone}/rulesets   /zones/{zone}/rulesets/{id}   /zones/{zone}/rulesets/phases/{phase*}/entrypoint
/zones/{zone}/settings   /zones/{zone}/settings/{name}
/zones/{zone}/workers/routes   /zones/{zone}/workers/routes/{id}   /zones/{zone}/pagerules   /zones/{zone}/pagerules/{id}
/zones/{zone}/bot_management   /zones/{zone}/managed_headers
/zones/{zone}/dnssec   /zones/{zone}/url_normalization
/zones/{zone}/argo/tiered_caching   /zones/{zone}/cache/tiered_cache_smart_topology_enable
/zones/{zone}/ssl/certificate_packs   /zones/{zone}/ssl/certificate_packs/{id}        (R:dcv)
/zones/{zone}/custom_hostnames   /zones/{zone}/custom_hostnames/{id}                 (R:dcv)
/zones/{zone}/custom_hostnames/fallback_origin
/zones/{zone}/email/routing   /zones/{zone}/email/routing/rules   /zones/{zone}/email/routing/rules/catch_all
/accounts/{acct}/workers/scripts   /accounts/{acct}/workers/domains   /accounts/{acct}/workers/subdomain
/accounts/{acct}/workers/account-settings   /accounts/{acct}/workers/scripts/{script*}/versions
/accounts/{acct}/workers/scripts/{script*}/deployments
/accounts/{acct}/pages/projects                                                    (R:pages-projects)
/accounts/{acct}/pages/projects/{project*}/domains
/accounts/{acct}/r2/buckets   /accounts/{acct}/r2/buckets/{bucket*}
/accounts/{acct}/d1/database   /accounts/{acct}/d1/database/{db}
/accounts/{acct}/challenges/widgets   /accounts/{acct}/challenges/widgets/{id}      (R:turnstile)
/accounts/{acct}/rulesets   /accounts/{acct}/rulesets/{id}   /accounts/{acct}/rulesets/phases/{phase*}/entrypoint
/accounts/{acct}/rules/lists   /accounts/{acct}/rules/lists/{id}
/accounts/{acct}/rules/lists/{id}/items   /accounts/{acct}/rules/lists/{id}/items/{id}
/accounts/{acct}/workers/scripts/{script*}/schedules   /accounts/{acct}/workers/services/{script*}
/accounts/{acct}/workers/domains/{id}   /accounts/{acct}/pages/projects/{project*}/domains/{name}
```
(`{phase*}` here: any phase name `[a-z_]{1,64}`, read-only; `{script*}`/`{project*}`/`{bucket*}`:
any well-formed name, cf.read has no parameters.) The account reads from `rulesets` down (and
the single widget) are what an OpenTofu snapshot of the account root reads besides those
above (Forgejo #27, decision `261218-160157-01`), each checked against the
`cloudflare/cloudflare` provider's (v5) reads: account rulesets and their phase entrypoints;
IP, hostname, ASN and redirect lists and their items (the provider pages the items with
`?per_page=500&cursor=…`; any query is passed on); a Worker's cron triggers and its service
metadata (`workers/services/{script}`, which the provider reads before the settings; never the
script's source); a Worker custom domain by id and a Pages custom domain by name. **R:pages-projects**
= the list of Pages projects is reduced to each project's id, name, subdomain, domains,
production branch and creation date (section 3.3): Cloudflare's list answers whole projects,
which are `cf.read.private`'s, as are a project's deployments and build logs (they were
cf.read's up to 0.27.0; decision `261224-201923-03`). **R:turnstile**
= a Turnstile widget's `secret` is redacted (section 3.3). The single widget, `GET
/accounts/{acct}/challenges/widgets/{id}`, is on the preset and on the built-in exact-call-only
list (§2.2) because its answer carries the secret: with the secret redacted cf.read may read it,
unless the preset is on (§3), the owner lists it (`deny`, `exact_call_only`, `extra_deny`), or
the grant is `cf.admin` (which still may not: a `cf.call` grant for it may). The zone reads from `dnssec` down are what an
OpenTofu snapshot of a zone (the `cloudflare/cloudflare` provider) reads besides DNS, rulesets
and settings; the provider asks for certificate packs with `?status=all`. **R:dcv** = the
answer's domain-validation values are redacted (section 3.3). `{id}` is `[A-Za-z0-9_-]{1,64}`,
so `ssl/certificate_packs/quota` (the zone's certificate quota) also matches. Writes to
certificate packs, custom hostnames (the fallback origin included) and page rules stay on the
deny-list.

`cf.read` also has four ruleset writes, **as dry runs only** (decision `261217-112314-01`):
`PUT /zones/{zone}/rulesets/phases/{phase}/entrypoint`, `POST /zones/{zone}/rulesets`, `POST
/zones/{zone}/rulesets/{id}/rules` and `PUT /zones/{zone}/rulesets/{id}`, each only when the
query string is exactly `dry_run=true` (no other parameter, no other spelling). Cloudflare's API
reference documents `dry_run` on each of these four ("Validates the request without persisting
changes when set to `true`"; Rulesets API, "Validate rule changes before deployment": a dry run
"does not create, update, delete, or publish any configuration"), so OpenTofu's plan (provider
5.25 and later sends its POST or PUT with `?dry_run=true`) can be checked without a write grant.
Everything else stays as for cf.rulesets without a `phase`: a configured `{zone}`, a phase
`cf.rulesets` may write (from the path, the before-snapshot or, for a creation, the body), the
creation rules of `cf.rulesets`, every guard rail, both snapshots and the `cf_write` audit row,
so a dry run gets the answer the real write would get. The rule PATCH and DELETE are not among
them, nor any other write. Only zone ruleset writes are ever reported as dry runs (§4.1 step
6): `dry_run` on any other route is a parameter Cloudflare may ignore. aqmasd compares the ruleset's before- and after-snapshots of every
ruleset dry run (any scope): if they differ, Cloudflare did not honour the flag (or another
client changed the ruleset meanwhile), and the answer carries a warning, the audit row
`dry_run_changed` and the push `DRY RUN CHANGED IT`; if there is no after-snapshot to compare,
the audit row says `dry_run_unconfirmed` and the push `(dry run, unconfirmed: …)`. A ruleset
changed by another client in the same moment raises the same alarm. To turn these off: `[cloudflare.scopes."cf.read"]
extra_deny = ["PUT /zones/*/rulesets", "POST /zones/*/rulesets"]`.

**`cf.read.private`** (GET): `/accounts/{acct}/access/logs/access_requests`,
`/accounts/{acct}/access/users[/{id}[/active_sessions|/last_seen_identity]]`,
`/accounts/{acct}/access/identity_providers[/{id}]`,
`/accounts/{acct}/email/routing/addresses[/{id}]`, `/accounts/{acct}/pages/projects/{project*}`,
`/accounts/{acct}/pages/projects/{project*}/deployments[/{id}[/history/logs]]` (a deployment
repeats the project's environment variables, build configuration and source, with the commit
message; the build log prints whatever the build prints),
`/accounts/{acct}/workers/scripts/{script*}/settings`, `/accounts/{acct}/audit_logs`;
since Forgejo #27, `/accounts/{acct}/members[/{id}]` (names, email addresses, roles),
`/accounts/{acct}/alerting/v3/policies[/{id}]` (notification policies: recipients' email
addresses) and `/accounts/{acct}/alerting/v3/destinations/webhooks[/{id}]` (a webhook URL is
often a credential in itself, such as a chat service's incoming-webhook URL). The members
GETs are on the preset (§3): while the preset is on they stay `denied` for every grant.

So a full OpenTofu plan of an account root needs `cf.read` and `cf.read.private` together
(`aqmas cf env PATH --request cf.read --request cf.read.private --ttl 1h --why "..." -- tofu
plan`: one tap, for `cf.read.private`); a zone, or the account without members,
notifications, identity providers, a Pages project (its deployments and build logs included)
or a Worker's settings, needs `cf.read` alone. For a path of one Pages project the refusal's
hint is `cf.pages project=<name>`, the lower-risk scope that has it; `cf.read.private` reads
it too. Not offered by either, so still `cf.admin` (or `cf.call`): a Worker's source (`GET
…/workers/scripts/{script}/content/v2`, which the provider's Worker resource reads too, so
planning a `cloudflare_workers_script` needs more than the read scopes), and every write,
account ruleset dry runs included (cf.read's dry runs are zone rulesets only).

What `cf.read` returns without a tap is configuration as it was written, and the approval
page says so: Access policies and groups name the people they allow (email addresses), email
routing rules name the addresses mail is forwarded to, a Worker's versions and deployments
name who made them (`author_email`), DNS records include TXT values, and a
rule's expression or a header-transform value holds whatever was typed into it (decision
`261218-160157-01`). Not in it: what Cloudflare stores as a credential (API and tunnel
tokens, Worker and Pages secrets, a Turnstile secret, a service token's secret), a Pages
project's environment variables, bindings, build configuration, deployments and build logs,
a Worker's settings and source, Access logs and users, and object data.

**`cf.dns.edit`** (zone, name?): GET `/zones/{zone}`, `/zones/{zone}/dns_records[/{id}]`;
`POST /zones/{zone}/dns_records` (S:dns-name, G:dns); `PUT|PATCH|DELETE
/zones/{zone}/dns_records/{id}` (S:dns-record, G:dns). With `name`, every record written (body
for POST/PUT/PATCH, before-snapshot for PUT/PATCH/DELETE) must match the glob
(`*.example.com` matches one or more labels below `example.com`, not `example.com` itself).

**`cf.tunnel.config`** (tunnel): GET `/accounts/{acct}/cfd_tunnel/{tunnel}`,
`…/{tunnel}/configurations`; `PUT /accounts/{acct}/cfd_tunnel/{tunnel}/configurations`
(S:tunnel-config, G:tunnel).

**`cf.access.apps`**: GET apps, app, app policies, policies, groups (as cf.read);
`POST /accounts/{acct}/access/apps` (S:access-app, G:access-app); `PUT|DELETE
/accounts/{acct}/access/apps/{id}` (S:access-app, G:access-app); `PATCH …/apps/{id}` (G:access-patch,
always refused with a hint); `POST /accounts/{acct}/access/apps/{id}/policies`, `PUT|DELETE
…/apps/{id}/policies/{id}` (app-scoped legacy policies; S:access-app). The app of a
protected hostname is not changed, deleted or given other policies (`access-protected-hostname`,
§4).

**`cf.access.policies`**: GET policies, policy, groups, group, apps; `POST
/accounts/{acct}/access/policies`, `PUT|DELETE …/policies/{id}` (S:access-policy, G:access-policy);
`POST /accounts/{acct}/access/groups`, `PUT|DELETE …/groups/{id}` (S:access-group, G:access-policy).

**`cf.access.idp-org`**: GET/POST `/accounts/{acct}/access/identity_providers`, GET/PUT/DELETE
`…/identity_providers/{id}` (S:access-idp, G:idp); GET/PUT `/accounts/{acct}/access/organizations`
(S:access-org).

**`cf.rulesets`** (zone, phase?): GET `/zones/{zone}/rulesets[/{id}]`,
`…/rulesets/phases/{phase}/entrypoint`; `PUT /zones/{zone}/rulesets/phases/{phase}/entrypoint`
(S:ruleset-entrypoint, G:ruleset); `POST /zones/{zone}/rulesets/{id}/rules`, `PATCH|DELETE
…/rulesets/{id}/rules/{id}` (S:ruleset, G:ruleset: the ruleset's `phase`, read from the
before-snapshot, must be allowed and equal the `phase` param when set); `POST
/zones/{zone}/rulesets` (S:ruleset-entrypoint, G:ruleset), which is how OpenTofu and Terraform
create a ruleset. It is accepted only when it amounts to the entrypoint PUT: the body's `kind`
is `zone` (any other kind, or none, is 403 `denied`, also for `cf.admin`), its `phase` is
allowed and equals the `phase` param when set (scope enforcement, as `{phase}`), and the
phase has no ruleset yet. aqmasd checks the last one with the before GET of the phase
entrypoint: only a 404 lets the POST through; an existing ruleset is 403 `denied`, naming its
id (change it by id, or import it into OpenTofu). If another client creates the phase's
ruleset between that GET and the POST, Cloudflare refuses the POST itself (a phase has at
most one zone ruleset; 400, code 20217), so nothing is replaced. The rules in the body go
through the same guard rails as a first entrypoint PUT (`ruleset-protected-hostname`), and the
snapshots are the entrypoint's (`ruleset-entrypoint:<zone id>:<phase>`, before = missing).
Deleting a ruleset stays denied (section 3). `PUT /zones/{zone}/rulesets/{id}` (S:ruleset,
G:ruleset) replaces a ruleset by id, the provider's update: it sends no rule ids (provider 5.x
computes them) but each rule's `ref`, and Cloudflare keeps the id of the rule whose `ref` is
repeated. So every ruleset guard pairs a rule of the body with its earlier version by id, or
by `ref` when the body rule has no id (a rule created without a ref has its id as its ref;
section 4, "Rule pairing"). An OpenTofu config without `ref`s still cannot change a ruleset
that has rules: `ruleset-keep-rules` sees each existing rule dropped. OpenTofu's plan sends the
same calls with `?dry_run=true`: they are writes to aqmasd as well (scope, guard rails,
snapshots, audit), marked as dry runs, and `cf.read` may send them too (above).

**`cf.zone-settings`** (zone): GET settings; `PATCH /zones/{zone}/settings/{name}` and `PATCH
/zones/{zone}/settings` (bulk `{"items":[…]}`) (S:zone-setting, G:zone-settings).

**`cf.cache.purge`** (zone): `POST /zones/{zone}/purge_cache` (G:purge: body exactly
`{"files":[…]}`, 1-30 entries, each an `http(s)` URL (string, or `{"url":…}` object) whose host
is the zone or below it).

**`cf.workers.deploy`** (script, zone?): the calls wrangler 4.165's `deploy`, `versions
upload|deploy`, `secret put|list|delete|bulk` and `triggers deploy` make for one script, read
from its bundle (`S` = `/accounts/{acct}/workers/scripts/{script}`, `W` = `/accounts/{acct}/workers`):
```
GET          W/services/{script}   W/services/{script}/environments/{name}[/bindings|routes|subdomain]
GET          W/workers/{script}                                   (new Workers API: metadata, subdomain)
PUT          S                                                    (U, G:workers-bindings; first deploy, DO migrations, `secret put` stub; GET S is source: denied)
GET|POST     S/versions   GET S/versions/{id}                     (POST: U, G:workers-bindings, ?bindings_inherit=strict)
GET|POST     S/deployments
GET          S/settings|script-settings   PATCH S/settings|script-settings   (S:workers-script-settings, G:workers-bindings)
POST         S/assets-upload-session                              (parent token; answers the upload JWT)
POST         W/assets/upload   W/assets/upload/{id}               (U, J: Bearer = the session JWT)
GET|POST     S/subdomain   GET W/subdomain                        (wrangler POSTs S/subdomain on every deploy)
GET|PUT      S/schedules
GET|PUT      S/secrets   PATCH S/secrets-bulk   GET|DELETE S/secrets/{name}
GET          S/routes   PUT S/routes                              (G:workers-route, S:workers-script-routes)
GET|POST     /zones/{zone}/workers/routes   PUT|DELETE …/routes/{id}  (fallback; G:workers-route, S:workers-routes)
GET          /zones                                               (wrangler: ?name=<host>&account.id=<acct>)
GET          W/domains   W/domains/records   W/domains/records/{id}   S/domains/records
PUT          W/domains   S/domains/records   POST S/domains/changeset (G:workers-domain; PUT: S:workers-domains)
DELETE       W/domains/{id}   W/domains/records/{id}              (G:workers-domain-remove, S:workers-domains)
GET          W/account-settings   W/durable_objects/namespaces
```
G:workers-domain (scope check): every `hostname` in the body must be in the `zone` param's zone
(refused without `zone`), every `service`/`script` must equal the script, `zone_id`/`zone_name`
the zone. G:workers-route: on the zone routes `script` equals the script; on `PUT S/routes`
(a JSON array) every pattern's host is in the `zone` param's zone (refused without `zone`
unless the array is empty) and `zone_id`/`zone_name`/`script` match. Not covered (cf.admin):
queues, workflows (`PUT /accounts/{acct}/workflows/{name}`), containers, dispatch namespaces,
`PUT /accounts/{acct}/workers/subdomain` (registering the account's workers.dev subdomain),
`PUT /accounts/{acct}/workers/triggers/{script}` (event subscriptions). With
`CLOUDFLARE_API_TOKEN` and an account id set, wrangler makes no `/user/tokens/verify` or
`/memberships` call; it does call them (all synthetic, 3.2) after an API error 10000/9106.

**`cf.pages`** (project): GET/PATCH `/accounts/{acct}/pages/projects/{project}` (S:pages-project; PATCH: G:pages-bindings);
GET/POST `…/{project}/deployments` (POST: U, multipart incl. `_worker.bundle`); GET/DELETE
`…/deployments/{id}`, POST `…/deployments/{id}/retry|rollback`, GET
`…/deployments/{id}/history/logs`; GET `…/{project}/upload-token`; `POST
/pages/assets/check-missing|upload|upsert-hashes` (U, J: Bearer = the upload-token JWT);
GET/POST `…/{project}/domains`, GET/PATCH/DELETE `…/domains/{name}` (writes: G:pages-domain,
protected hostnames). That is all `wrangler pages
deploy` calls for an existing project (project creation, `POST …/pages/projects`, is cf.admin;
note wrangler turns `pages deploy` of a missing project into `wrangler deploy` when it detects
an AI agent).

**`cf.d1`** (db, access): GET `/accounts/{acct}/d1/database`, GET `…/database/{db}`, GET
`…/database/{dbname}` (wrangler's lookup by name, `?fields=uuid,name`, when the binding has no
`database_id`); `POST …/database/{db}/query|raw` (G:d1: with `access=read` every statement of
the `sql` (also in a batch) must be `SELECT`, `EXPLAIN`, `WITH … SELECT` or a read-only
`PRAGMA` (`table_list`, `table_info`, `table_xinfo`, `index_list`, `index_info`,
`foreign_key_list`, never `= value`), and no write keyword may appear outside literals and
comments; with `migrate` anything). `POST …/database/{db}/import` only with `access=migrate`
(`d1 execute --file`: init/ingest/poll; the file itself goes to a presigned R2 URL that does
not pass the proxy and is never checked). `migrations apply --remote` is only `/query` calls.
Export is denied (section 3).

**`cf.r2.admin`**: GET/POST `/accounts/{acct}/r2/buckets`, GET `…/buckets/{bucket*}`,
GET/PUT/DELETE `…/buckets/{bucket*}/cors|lifecycle`, GET/POST `…/buckets/{bucket*}/domains/custom`,
GET/PUT/DELETE `…/domains/custom/{name}`, GET `…/domains/managed`. Custom-domain writes
(G:r2-domain): the domain must lie in a configured zone (and `zoneId`, when given, be its id;
scope check) and never touch a protected hostname. The scope has no `bucket` parameter: it
reaches every bucket of the account. No object passes through it, but two of its settings
reach every object of a bucket, and the approval page's text says so (decision
`261224-201923-02`): a **lifecycle rule** deletes objects (one that expires the empty prefix
empties the bucket), and a **custom domain** makes the bucket public (anyone who knows or
guesses a key reads the object at that domain, outside aqmas and its audit). The bucket's
public `r2.dev` address (`PUT …/domains/managed`), which does the same without a zone, is not
in the scope: it is read only here, and switching it needs `cf.admin` or a `cf.call` grant for
that call. The scope's pinned description still ends "No object data" (it is in every
installation's fingerprint and is not reworded); this paragraph and the page's own text are
what hold.

**`cf.r2.objects`** (bucket, access): GET `/accounts/{acct}/r2/buckets/{bucket}/objects`,
GET `…/objects/{key...}`; with `access=write` also PUT (U) / DELETE `…/objects/{key...}`.

**`cf.email`** (zone): GET/POST `/zones/{zone}/email/routing/rules`, GET/PUT/DELETE
`…/rules/{id}`, GET/PUT `…/rules/catch_all` (S:email-rules, G:email-forward); GET/POST/PATCH/DELETE
`/zones/{zone}/email/routing/dns`; POST `/zones/{zone}/email/routing/enable|disable`;
GET/POST `/accounts/{acct}/email/routing/addresses` (POST: G:email-forward), GET/DELETE `…/addresses/{id}`;
GET/POST/DELETE `/zones/{zone}/email/sending/{key...}`.

**`cf.admin`**: any method on any path that passes normalisation (3.1) and is not denied
(section 3). When the call also matches a route of another scope (ignoring parameter binding,
literals and ids compared case-insensitively, unconfigured objects allowed), that route's
snapshot type applies. **Guard rails do not apply to `cf.admin`** (the owner's answer on #25,
comment 441: it is a broad, risky scope used for development; every write it makes is still
audited, pushed with `OVERRIDE all-guard-rails` and snapshotted). With `admin_guard_rails = true`
(§6) they apply as before 0.25.0: the overridable ones can be overridden per call with
`X-Aqmas-Override: <guard>[,<guard>]` (section 4), the never-overridable ones only on a card
for the exact call (§2.2). The scope's pinned description ("Guard rails still apply unless the
call names an override") is not reworded (it is in every installation's fingerprint); this
section is what holds. A path with a percent-encoded segment is accepted only when it matches
such a route with `{key...}` at that position. It never makes a call on the exact-call-only
list (§2.2).

### 2.2 One exact call (`cf.call`) and the exact-call-only list

Forgejo #25, decision `261217-213025-01`. **An agent may ask for any call.** A call no named
scope covers is asked for as `cf.admin` (break-glass, everything for an hour) or as itself:
`cf.call` with `method` (GET, POST, PUT, PATCH or DELETE) and `path` (the Cloudflare path
below `/client/v4`, as it is called: letters, digits and `. _ : @ + -` between slashes, no
percent-encoding, no query, at most 253 characters), e.g. `aqmas cf request acme/cloudflare/main
cf.call method=POST path=/accounts/<id>/r2/temp-access-credentials --why "..."`.

- The grant allows exactly that method and path, byte for byte, with any query string, as
  often as the agent likes until it ends. It never allows another method, another spelling or a
  path below it.
- Risk `admin`: a red card naming the call. Never auto-approved, never "approve similar" or
  "don't ask again", never in a Batch, never token mode, never "until revoked"; at most 1 hour
  (15 minutes by default). It has no rule in an organisation's policy. The configuration may
  narrow it (`[cloudflare.scopes."cf.call"]`: `disabled`, `max_ttl_seconds`,
  `default_ttl_seconds`, `extra_deny`).
- The owner's deny-list (§3) applies: a request for a denied call is refused at once, naming
  the entry. So does `cf.admin`'s `extra_deny` besides `cf.call`'s own: what the owner keeps
  from the break-glass scope, a grant for one call does not make either. Guard rails and
  snapshots apply (the route the call would have under a named scope gives them), except the
  ones the card names (below). An unconfigured zone is reached only when it belongs to the
  item's account, as for `cf.admin`.
- **Passing a guard rail** (the owner's answer on #25: for development, at the operator's
  discretion, and meant to be uncommon): `override=GUARD[+GUARD...]` names guard rails the grant
  passes for that call, any of section 4's, the never-overridable ones and the two
  ruleset-creation checks (`ruleset-create-kind`, `ruleset-create-first`) included, e.g.
  `aqmas cf request PATH cf.call method=PUT path=/zones/<id>/rulesets/phases/<phase>/entrypoint
  override=ruleset-protected-hostname --why "..."`. Writes only. Such a grant lasts at most 15
  minutes (the request's duration is cut to it); the red card names each guard and what it
  protects (`cfscope.Guards`, the page's own `CF_GUARDS`) and the push says `PASS GUARD RAIL`;
  each one passed is audited and pushed as an override. `X-Aqmas-Override` with such a grant may
  name only guards it passes (it changes nothing). A guard rail's refusal (403 `guard_rail`)
  carries `X-Aqmas-Needs-Scope: cf.call method=…;override=…;path=…`, the card to ask for.
  `guards_not_requestable` (§6) lists guards no card may pass (`"*"`: none); the hint is then
  left out and such a request is refused.
- `cf.call` is offered beside the catalogue, not in it: `GET /v1/cf/catalogue` answers it as
  `call` (a broker before 0.25.0 leaves it out), because the scope list is in every
  installation's pinned configuration fingerprint.

**Exact-call only.** Some calls only a `cf.call` grant for that call may make: never
`cf.admin`, never a named scope, so never an automatic or a standing approval. The card for
such a call says why. The built-in list (`cfscope.ExactCallOnly`):

- **Calls that create or return a credential usable outside aqmas** (the card says what it
  allows, and that ending the grant does not revoke it; only Cloudflare can): `POST
  /user/tokens`, `POST /accounts/*/tokens`, any write under `/user/tokens/*` and
  `/accounts/*/tokens/*` (roll, change, delete a token, aqmas's own included); non-GET under
  `/accounts/*/members`, `/memberships` and `/user`; `/accounts/*/cfd_tunnel/*/token`,
  `…/management`, `/accounts/*/warp_connector/*/token`, `/accounts/*/tunnels/*/token`; `POST
  /accounts/*/cfd_tunnel`, `PUT|PATCH /accounts/*/cfd_tunnel/*` (a tunnel's secret); `POST
  /accounts/*/access/service_tokens`, `…/service_tokens/*/rotate|refresh`, and the same under
  `/zones/*/access/service_tokens`; `GET /accounts/*/challenges/widgets/*` and
  `…/rotate_secret` (Turnstile secrets; since #27 cf.read reads the widget itself with the
  secret redacted, §2.1, so only `cf.admin` is refused that GET); `POST /accounts/*/r2/temp-access-credentials`;
  `/accounts/*/d1/database/*/export` (a download link); `POST /certificates` (origin
  certificates); `/accounts/*/workers/scripts/*/tails` and `/accounts/*/workers/tails` and below
  (a live-log URL that streams the Worker's requests, headers included, to whoever holds it).
  Those were all on the former built-in deny-list. Added since (round 2 of #25; `cf.admin` could
  make them before): Stream signing keys (`/accounts/*/stream/keys`), live inputs and their
  stream keys (`…/stream/live_inputs`), the Stream webhook secret, Stream direct and resumable
  upload URLs (`POST …/stream/direct_upload`, `POST /accounts/*/stream`) and signed playback
  tokens (`POST …/stream/*/token`); Images signing keys (`/accounts/*/images/v1/keys`) and
  direct upload URLs (`POST …/images/v1|v2/direct_upload`); Calls apps (`POST
  …/calls/apps`) and TURN keys (writes under `…/calls/turn_keys`); WARP admin override codes
  (`GET …/devices/*/override_codes`, `…/devices/registrations/*/override_codes`); IPsec
  pre-shared keys (`POST …/magic/ipsec_tunnels/*/psk_generate`); secondary DNS TSIG secrets
  (`/accounts/*/secondary_dns/tsigs`); API Shield client certificates (`POST
  /zones/*/client_certificates`); container registry passwords (`POST
  …/containers/registries/*/credentials`); Pub/Sub broker credentials. No named scope's route
  is among them. Left out on purpose: the short-lived upload JWTs that `cf.pages` and
  `cf.workers.deploy` deploys need (scoped to one project or script).
  **The response redaction (§3.3) applies to a `cf.call` grant as to every grant.** A
  credential Cloudflare answers in one of the fields it always replaces (`secret`,
  `client_secret`, `tunnel_secret`, `token`, `private_key`, `password`, `credentials_file`)
  arrives redacted, although the call was made and the credential now exists at Cloudflare:
  an Access service token's `client_secret`, a new tunnel's `token`, `credentials_file` and
  `tunnel_secret`, a rotated Turnstile `secret`, a Calls app's or TSIG key's `secret`. Nobody
  holds that secret then, so such a credential is created in the dashboard, not through
  aqmas; the page's text for `cf.call` says so. A credential answered under another name or as
  a bare value comes through (an API token's `value`, a tunnel's run token). Whether a card
  for a credential call should pass its secret through is open (decision
  `261224-201923-04`).
- **Past the item's account boundary**: `/graphql` (a GraphQL query names the zones and
  accounts it reads in its body, so the boundary does not check it; a user parent token may
  reach other accounts).
- **Writes the guard rails do not check in that shape**, only with `exact_call_only_shapes =
  true` (§6; by default `cf.admin` may make them, the owner's answer on #25): the "other
  shapes" group of §3's
  preset (zone-level Access, DNS batch/import/bulk writes, partial Access app writes, legacy
  tunnels and WARP connectors, `PUT|PATCH /zones/*`, per-hostname TLS settings, page rules,
  Snippets, legacy Worker filters, load balancers, Spectrum, custom hostnames, `DELETE
  /zones/*/rulesets/*`, the legacy Workers services and Workers APIs, Worker custom domains by
  id).

`exact_call_only` (§6) adds entries in the deny-list's form; `no_builtin_exact_call_only = true`
leaves the built-in list out (the `cf.call` card still says what a call on it creates or
returns). A refusal of such a call under another grant is `no_grant` with
`X-Aqmas-Needs-Scope: cf.call method=…;path=…` (the single Turnstile widget GET excepted: its
hint is `cf.read`, which reads it with the secret redacted, §2.1).

## 3. The owner's deny-list (always wins, also for `cf.admin`)

aqmas has no deny-list of its own (Forgejo #25). What the item's configuration lists is refused
with 403 `denied` under every grant, `cf.admin` and `cf.call` included, and the message names
the entry: `aqmas denied: the owner's deny-list has this: entry "POST /zones/{zone}/rulesets";
no grant can make this call`. Agents stop on `denied`; on `no_grant` ("no grant covers it: ask
with …") they may ask. The list is:

- `deny`: `"METHOD /path/template"` entries (`*` or `{x}` for any method or segment; an entry
  covers its path and everything below it; invalid entries are a start-up error) for every grant
  of the item. Empty by default. The path is the one below `/client/v4`, without it; an entry
  with a query, percent-encoding, a space or `*` inside a segment is refused, as it could
  never match a call (the same for `exact_call_only` and `cf.call`'s `extra_deny`; other
  scopes' `extra_deny` keeps its older, looser check).
- `[cloudflare.scopes."<scope>"].extra_deny`, in the same form, for that scope's grants only
  (and `cf.admin`'s for `cf.call` grants too, §2.2).
- **The preset** (`deny_preset = "on"`): aqmas's former built-in deny-list, below, refused as
  before (the message says `preset entry "…" (reason)`). Not set, it is off on a broker
  installed with 0.25.0 or later and **on** on one upgraded from an earlier release, until the
  owner chooses (the Cloudflare page asks once, listing it, with Keep and Turn off; for a
  configuration in the file, set `deny_preset` there). `"off"` turns it off.

Whatever the list says, a call for another account than the item's is refused (`denied`, the
item's boundary, not an entry), and the synthetic GETs (3.2) are never refused. Taking a call
off the list makes it requestable, not allowed: it still needs a grant. The named scopes keep
the reach their descriptions give them: none covers a call of the preset, on or off; such a
call is asked for as `cf.admin` or `cf.call` (exact-call only: §2.2). The exceptions, agreed by
the owner on #27 (decision `261218-160157-01`), are three GETs whose answers the scope may
carry once the preset is off: `GET /accounts/{acct}/members[/{id}]` under `cf.read.private`
(personal data, no credential), and `GET /accounts/{acct}/challenges/widgets/{id}` under
`cf.read` with the widget's secret redacted (§2.1). Each route names the entries it passes
over (`* /accounts/*/members (and below)`, `GET /accounts/*/challenges/widgets/*`): a call
another entry lists as well stays off the scope. While the preset is on they stay `denied`;
an owner's `deny`, `exact_call_only` or the scope's `extra_deny` entry refuses them too.

Per item: `/accounts/X` for any account other than the item's is denied. `cf.admin` reaches a
zone the item does not name only once the broker has asked Cloudflare, with that item's
token, that the zone belongs to the item's account (`GET /zones/{id}`, remembered an hour per
item); otherwise 403 `denied`. `GET /zones` is forwarded with `account.id` set to the item's
account (a user token's zones can belong to other accounts).

**The preset** (the list before 0.25.0, unchanged), with an audit row for each refusal and a
push for the first four groups:

- `/user/tokens` and below (except `GET /user/tokens/verify`, answered by aqmasd, 3.2);
  `/accounts/*/tokens` and below. (Token values, account takeover.)
- `/memberships` and below, `/accounts/*/members` and below, any non-GET on `/user`, anything
  else under `/user/` (`GET /user` and `GET /memberships` are synthetic, 3.2).
- Tunnel secrets: `/accounts/*/cfd_tunnel/*/token`, `…/cfd_tunnel/*/management` and below,
  `/accounts/*/warp_connector/*/token`, `/accounts/*/tunnels/*/token` (legacy).
- Tunnel lifecycle: `POST /accounts/*/cfd_tunnel`, `PUT|PATCH|DELETE /accounts/*/cfd_tunnel/*`,
  `DELETE …/cfd_tunnel/*/connections` (rogue connectors / kicking the connector).
- `POST /accounts/*/access/service_tokens`, `…/service_tokens/*/rotate|refresh`.
- `GET /accounts/*/challenges/widgets/*` (single widget = Turnstile secret), `…/rotate_secret`.
- `/accounts/*/workers/scripts/*/tails` and below, `/accounts/*/workers/tails` and below;
  `GET /accounts/*/workers/scripts/*` and `…/content` and below,
  `/accounts/*/workers/services/*/environments/*/content` and below, `GET
  /accounts/*/workers/dispatch/namespaces/*/scripts/*` and its `…/content` (script source).
- `POST /accounts/*/r2/temp-access-credentials`; `/accounts/*/d1/database/*/export`.
- `/accounts/*/logpush` and `/zones/*/logpush` and below.
- `/certificates` and below; `/zones/*/origin_tls_client_auth`, `/zones/*/custom_certificates`
  and below; `/zones/*/ssl/certificate_packs` writes.
- Writes under `/accounts/*/secrets_store`, `/accounts/*/hyperdrive`, `/accounts/*/teamnet`,
  `/accounts/*/devices`, `/accounts/*/gateway`; anything under `/accounts/*/registrar`,
  `/accounts/*/subscriptions`, `/zones/*/subscription`, `/user/billing`.
- `POST /zones`, `DELETE /zones/*`; `/graphql`; any non-GET on `/accounts`.
- `/accounts/{other}` for any account id but the configured one.
- Other shapes of objects a guarded route owns, and hostname-bearing objects nobody manages
  through aqmas (they would bypass guard rails and snapshots, also for cf.admin): non-GET
  `/zones/*/access` and below; `/zones/*/dns_records/batch|import` and below; `PUT|PATCH|DELETE
  /zones/*/dns_records`; non-GET `/accounts/*/access/apps/*/settings`; non-GET
  `/accounts/*/tunnels` and `/accounts/*/warp_connector` and below (pushed); `PUT|PATCH
  /zones/*`; non-GET under `/zones/*/hostnames/settings`, `/zones/*/pagerules`,
  `/zones/*/snippets`, `/zones/*/workers/filters`, `/zones/*/load_balancers`,
  `/zones/*/spectrum`, `/zones/*/custom_hostnames`, `/accounts/*/workers/services`,
  `/accounts/*/workers/workers`; `DELETE /zones/*/rulesets/*`; `PUT|PATCH|POST
  /accounts/*/workers/domains/*` and below. (`PUT /zones/{zone}/rulesets/{id}` is a
  cf.rulesets route with S:ruleset and `ruleset-keep-rules`; `POST /zones/{zone}/rulesets` is
  one too, for a phase's first zone ruleset only, section 2.1: any other ruleset creation is
  still 403 `denied`, also for `cf.admin`.)
Deny matching (the owner's entries, the preset and the exact-call-only list) compares percent-decoded, lower-cased segments (`/User/%74okens` is denied),
except that `/accounts/{acct}` must be the configured id byte for byte. The synthetic GETs
(3.2) are never denied.

### 3.1 Path, query, method and header normalisation

- Only `GET POST PUT PATCH DELETE` (others 405). `X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override` present → 400 `bad_request`.
- The **escaped** path after `/cf/client/v4` is checked and forwarded byte for byte (no
  re-encoding): it must start with `/`, contain only `A-Za-z0-9 . _ ~ - ! $ & ' ( ) * + , = : @ / %`,
  no empty segment (`//`), no trailing `/`, no `.` or `..` segment, no `;`, no `\`. A `%` must
  start a valid `%XX`; percent-encoded segments match only `{key...}`, and their decoded form
  must not be `.`/`..`/empty or contain `/`, `\` or NUL. Otherwise 400 `bad_path`.
- Query: at most 2048 bytes of `A-Za-z0-9 . _ ~ - % = & + , : *`, valid `%XX`; forwarded as is.
- Upstream URL = `api_base` + escaped path + `?query`; the host is fixed (no SSRF), redirects
  are never followed (a 3xx becomes 502).
- Request headers forwarded: `Content-Type`, `Accept`, `If-Match`, `If-None-Match`,
  `Cloudflare-Workers-Script-Api-Date` (wrangler sets it on `POST …/subdomain`; it selects the
  API behaviour) (and the body). `Authorization` only on J routes. Everything else (cookies, `X-Auth-*`, `Cf-*`, the
  local shim's bearer) is dropped. aqmasd sets `Authorization: Bearer <proxy parent>` and its
  own `User-Agent`.
- Response headers passed back: `Content-Type`, `Content-Disposition`, `Cf-Ray`, `Retry-After`,
  `ETag`, `Last-Modified`; plus the `X-Aqmas-*` headers (`internal/api`).
- Bodies: routes whose guard rails parse the body read at most `max_body_bytes` (2 MiB); U routes
  stream up to `upload_max_body_bytes` (100 MiB); other routes 2 MiB. Over → 413.

### 3.2 Synthetic endpoints (answered by aqmasd; any active proxy grant suffices)

- `GET /user/tokens/verify` → `{"success":true,…,"result":{"id":"aqmas:<grant id>","status":"active","expires_on":"<grant not_after>"}}`.
- `GET /user` → `{"result":{"id":"aqmas","email":"aqmas-proxy@<host>.invalid"}}`.
- `GET /memberships`, `GET /accounts` → the configured account only
  (`{"id":"<acct>","name":"aqmas proxy"}`; memberships wrap it as `{"account":{…},"status":"accepted"}`).

### 3.3 Response redaction (all scopes, also cf.admin)

JSON responses (`application/json`, up to 32 MiB) are rewritten when they contain, at any
depth: keys `secret`, `client_secret`, `tunnel_secret`, `token`, `private_key`, `password`,
`credentials_file`, `custom_key` (a custom hostname's certificate key) (case-insensitive) with a
non-empty string value; and `value` inside any object under an `env_vars` key whose `type` is
not `plain_text` (Pages secrets) — every such value becomes `"[redacted by aqmas]"`. Redaction
adds `X-Aqmas-Warning: redacted N fields`. Non-JSON (logs) and R2 object bodies (whatever their
content type: they are the caller's data) pass through unchanged, except on the R routes below. A JSON answer that does not parse, or is larger than 32 MiB, answers
502 rather than going out unchecked. Snapshots store the redacted form.

Routes marked **R:dcv** (cf.read's certificate packs and custom hostnames) also redact
domain-validation values: every `txt_value`, `http_body` and `http_url` at any depth (Cloudflare
puts them in `validation_records` and `dcv_delegation_records`, in
`ownership_verification_http` and, in older answers, directly on a custom hostname's `ssl`),
and `value` under `ownership_verification`; key names case-insensitive, any non-empty value.
They are challenge tokens for a certificate authority or for Cloudflare's hostname check, not
credentials, but an auto-approved read has no use for a pending one. Names, statuses, hosts,
`txt_name`, `cname`, `cname_target`, `emails` and `validation_errors` stay. Such an answer is
always re-encoded from the checked form, and one that is not JSON (any content type other than
JSON, or none) answers 502 instead of passing through. The OpenTofu provider's schema has these
fields read-only (`validation_records`, `dcv_delegation_records` on `cloudflare_certificate_pack`;
`ownership_verification(_http)` on `cloudflare_custom_hostname`), so a snapshot or a refresh
still works; a configuration that copies one into a DNS record would write the marker and be
refused (below). `cf.admin`, which needs the owner's tap, gets them unredacted; the global set
above still applies to it.

Routes marked **R:turnstile** (cf.read's Turnstile widgets, Forgejo #27) also redact every
`secret` at any depth, whatever the value's type (the global set already replaces a non-empty
string; null and `""` stay), and refuse an answer that is not JSON in the same way. The widget's
secret key is what a site's server sends to Cloudflare to check a visitor's token: a credential,
which no grant gets through aqmas (the global set redacts it for `cf.admin` and `cf.call` too).
The OpenTofu provider keeps `secret` as a computed value, so a refresh stores the marker.

The route marked **R:pages-projects** (cf.read's list of Pages projects, decision
`261224-201923-03`) is reduced to what names each project. Cloudflare's list answers whole
project objects, the same as the single GET: `deployment_configs` with every plain-text
environment variable and data binding, `build_config`, `source` and the latest deployments.
Of each object in `result` only `id`, `name`, `subdomain`, `domains`, `production_branch` and
`created_on` stay, spelled exactly so and only with a plain value (a string, number, boolean,
null, or a list of those); every other field is dropped, one Cloudflare adds later included.
An entry of `result` that is no object becomes the marker, a top-level key outside
Cloudflare's envelope (`success`, `errors`, `messages`, `result_info`) is dropped, and an
answer that is not JSON answers 502. The dropped fields are counted in `X-Aqmas-Warning:
redacted N fields`. `cf.admin` gets the list as Cloudflare answers it (the global set
applies). **Any write whose body contains the string
`[redacted by aqmas]` is refused** (the guard rail `redacted-write`: `X-Aqmas-Override` cannot
pass it, only a card for that exact call, §2.2; `cf.admin` without guard rails, §2.1, is not
checked): writing a redacted object back would destroy the secret.

## 4. Guard rails

Refusals answer 403 `guard_rail` (409 for `tunnel-version`) with a Cloudflare-shaped error body
naming the guard and `X-Aqmas-Needs-Scope` naming the card that would pass it for that call
(§2.2: any guard, the "never" ones included, unless `guards_not_requestable` lists it);
warnings answer normally with `X-Aqmas-Warning`. Under `cf.admin` none applies unless
`admin_guard_rails = true` (§2.1). Two more guards check a ruleset creation (`POST
/zones/{zone}/rulesets`): `ruleset-create-kind` (only kind `zone`) and `ruleset-create-first`
(only a phase's first ruleset); both were `denied` before round 2 of #25 and are never
overridable by the header. A ruleset of another kind, created with `ruleset-create-kind`
passed on its card, is a new object, not the phase's entrypoint: the ruleset guard rails see
no earlier rules, and it is snapshotted by its id. Each guard has a name;
**overridable** ones can be overridden only by a `cf.admin` grant with `X-Aqmas-Override: <name>`
(the override is audited and pushed). **Never** = not even then.

| Guard | Applies to | Refuses | Override |
|---|---|---|---|
| `tunnel-whole-config` | tunnel PUT | body other than `{"config":{"ingress":[…], …}}` | yes |
| `tunnel-catch-all` | tunnel PUT | last ingress rule not a catch-all (`service: http_status:404`, no hostname/path) | yes |
| `tunnel-traefik-sni` | tunnel PUT | a rule with `service == traefik_origin` whose `originRequest.originServerName != hostname` (warns when `matchSNItoHost`/`http2Origin` are not true) | yes |
| `tunnel-plain-origin` | tunnel PUT | a rule whose service is in `traefik_plain_origins` (redirect loop) | yes |
| `tunnel-no-tls-verify` | tunnel PUT | `noTLSVerify: true` on a rule that did not have it before | yes |
| `tunnel-access-aud` | tunnel PUT | removing or changing `originRequest.access` of a hostname that had it (e.g. a rule whose origin checks the Access aud) | yes |
| `tunnel-version` | tunnel PUT | live config `version` differs from the version this host last read through the proxy (or the host never read it): 409, "GET the config again and re-apply your change" | yes |
| `access-protected-hostname` | Access app POST/PUT/DELETE, app policy POST/PUT/DELETE, reusable policy and group PUT/DELETE | a body whose `domain`, any `self_hosted_domains[]`, or any `destinations[].uri`/`hostname` touches a protected hostname (below); any change to an existing app whose own domains touch one, read from the before-snapshot: its PUT (also one that moves it to another hostname), its DELETE, a write to its app-level policies; a PUT or DELETE of a reusable policy or group that such an app uses ("The Access app of a protected hostname" below) | **never** |
| `protected-hostname` | Workers custom domains (`PUT W/domains`, `S/domains/records`, `POST S/domains/changeset`; DELETE of one by id), Workers routes (`pattern`, also of the existing route on PUT/DELETE by id), Pages domains, R2 custom domains, DNS records (body, merged PATCH, before-snapshot), tunnel PUT | a hostname touching a protected hostname. Tunnel: the ingress rules for protected hostnames must stay byte-identical and in the same order (none added, removed or changed, no wildcard rule covering one added), no rule without a hostname (it matches every host) may come before one of them (except the last, catch-all rule), and the config-wide `originRequest` must not change while such a rule exists | **never** |
| `access-patch` | Access app PATCH | always: "PATCH on Access apps fails with 10405: GET it, change it, PUT the whole object" | **never** |
| `access-policy-shared` | policy/group PUT/DELETE | a `reusable` policy (or a group) referenced by more than one app (aqmasd counts via GET apps): "change which policy the app references instead" | yes |
| `idp-delete` | IdP DELETE | always | yes |
| `dns-protected` | DNS writes | records named the zone apex, `MX`/`NS`/`SOA`/`CAA` types, `TXT` at the apex or `_dmarc.*`/`*._domainkey.*` or starting `v=spf1`, names starting `_acme-challenge.`, names in `protected_dns_names` (checked on the body and on the before-snapshot) | yes |
| `ruleset-keep-rules` | entrypoint PUT, ruleset PUT by id | a PUT that drops a rule of the before-snapshot: one no rule of the body pairs with by id or `ref` (below) ("add rules, never replace a ruleset") | yes |
| `ruleset-phase` | ruleset writes | phase not allowed / not the grant's phase | (scope) |
| `zone-settings-policy` | settings PATCH | `always_use_https` off, `min_tls_version` < 1.2, `ssl` other than `strict`, HSTS (`security_header`) `include_subdomains` or `preload` true | yes |
| `workers-domain-remove` | Workers custom-domain DELETE | always (dropping a custom domain deletes its DNS record) | yes |
| `redacted-write` | any write | body contains `[redacted by aqmas]` | **never** |
| `ruleset-protected-hostname` | ruleset writes (entrypoint PUT, ruleset creation, ruleset PUT by id, rule POST/PATCH), all phases but logging and managed-ruleset ones | a new rule that could match a protected hostname the zone's rules can reach (below); a changed rule that newly could; a rule that could match one changing anything but its description and the names in its `http.host` conditions, or becoming enabled, and such rules changing their order among themselves ("A rule that matches a protected hostname" below). A new or changed rule whose action sends requests or visitors to any protected hostname (an origin rule's `host_header`, `origin.host` or `sni.value`; a redirect's target; "Rule targets" below). Unchanged rules (paired with their earlier version, every field the same) are not re-checked | **never** |
| `ruleset-protected-removal` | the same writes and rule DELETE in `http_request_late_transform` / `http_request_firewall_custom` | a rule that could match a protected hostname stops matching it, is disabled (`enabled` true → false) or is removed (such rules usually protect it, e.g. dropping a spoofable header) | yes |
| `email-forward` | email routing rule POST/PUT, catch-all PUT, destination address POST | a `forward` action to an address not in `email_forward_allow`, a `worker` (or any other non-`drop`) action, a destination address not in the list | yes |

**Protected hostnames** = `protected_access_hostnames` ∪ `protected_dns_names` (both empty by
default: then nothing is protected, and aqmasd warns at start). A candidate (hostname, URL,
route pattern) touches one when, lower-cased and without scheme, port, path and trailing dot,
it equals it, or a `*` wildcard in either covers the other (`*.example.com`, `*example.com`,
`*`). Candidates that cannot be judged (non-ASCII, `%`, user info) count as touching.

**The zone's name in DNS checks** (decision `261224-202148-01`): `dns-protected`,
`protected-hostname` on DNS records, the `name` glob of `cf.dns.edit`, the `dns-name` snapshot
and the cache purge check complete a relative record name and compare names with the zone's
name as Cloudflare reports it (`GET /zones/{id}` with the item's token, its `id` matching,
remembered for the process's life). The configured name is not used: it is the owner's label
for the zone (§6, §8.1 step 3) and need not be the zone's DNS name, and against a label no
record would be the apex or a protected name. A `name` glob is written under the configured
name and means the names below the zone's DNS name: with example.com configured as `prod`,
`zone=prod name=*.dev.prod` covers `*.dev.example.com`. When Cloudflare does not confirm the
name (an error, another id, a name that is not a plain ASCII hostname), these writes answer
502 `upstream` and nothing is written.

**The Access app of a protected hostname** (`access-protected-hostname`; decision
`261224-202430-01`): no Access app is put on a protected hostname through aqmas, and an app
that is on one (the owner made it in the dashboard) is not changed through aqmas either. The
app as it is now is read from the before-snapshot of the write: when any of its domains
touches a protected hostname (one that cannot be judged counts), its PUT, its DELETE and every
write to its app-level policies are refused, whatever the body says. A reusable policy or a
group is not changed or deleted while such an app uses it: aqmasd looks for the policy's id in
each app's `policies[]`, and for the group's id anywhere in the app, in the app list it reads
for `access-policy-shared`. Creating a policy or group stays free: it opens nothing until an
app uses it, and attaching it to that app is one of the writes above. Not covered: the Access
organization and the identity providers (`cf.access.idp-org`, which the card says affects
every login), and what the dashboard or another token changes.

**Ruleset expressions** "could match" a protected hostname unless the expression is a
top-level conjunction (`and`/`&&` only, parentheses allowed) containing `http.host eq "x"`,
`http.host == "x"` or `http.host in {"x" "y"}` conjuncts whose names all avoid it (every such
conjunct must exclude it). Strings may use only the `\"` and `\\` escapes; any other escape
(`\x69`, …) or a raw string (`r"…"`, `r#"…"#`) makes the expression unjudgeable, which counts
as matching every protected hostname. Anything else (`true`, a path test, `or`, `not`, `ne`, `lower(…)`,
`ends_with`/`contains`/`wildcard`/`matches` on `http.host` or the URI) could. Adding or removing
unprotected names in an `http.host in {…}` set of a rule that already covers a protected
hostname is allowed when everything else about the rule stays the same (next paragraph). A new
`http_request_firewall_custom` rule with action `log` is not checked.

**A rule that matches a protected hostname** (`ruleset-protected-hostname`; decision
`261224-202955-01`) stays as it is. Compared with its earlier version (paired as below), it may
change only:
- its `description`;
- the names in its `http.host` conditions: the expression must be the same token for token
  once every conjunct `http.host eq "x"` / `http.host in {…}` (the forms above, also inside a
  parenthesised conjunction) is left out of the comparison, so a condition beside them (an
  address, a path) cannot be dropped or widened; an expression aqmasd cannot tokenise must be
  equal. Which names: it may not newly match a protected hostname, as before;
- `enabled` from true to false (in the two phases of `ruleset-protected-removal`, that guard
  decides).

Every other field must equal the earlier one, whether aqmasd knows it or not (`action`,
`action_parameters`, `ratelimit`, `logging`, `exposed_credential_check`, a rule PATCH's
`position`, a field of a later API version), and a field the body leaves out counts as changed,
since Cloudflare resets it. `id`, `ref`, `version` and `last_updated` are not compared (the
pairing read the first two; Cloudflare sets the others), so a body that names rules by `ref`
only, as OpenTofu's does, passes unchanged rules. **Order**: in a whole-ruleset body, the
rules that match one protected hostname keep their order among themselves (a block moved in
front of the `skip` that exempts the hostname changes what the hostname gets); rules that
never match it may move, and new rules may come between. **A rule PATCH** is judged as a merge
over the stored rule and, when its body has an `expression` and an `action` (so that it could
be a whole rule), also as the whole rule: Cloudflare may read it either way, and in the second
reading a field the body leaves out is back at its default (`enabled` is true). To change the
description of such a rule by PATCH, send the description alone or the whole rule.

**Rule pairing** (decision `261217-112314-01`): every ruleset guard (`ruleset-keep-rules`,
`ruleset-protected-hostname`, `ruleset-protected-removal`) judges a rule of a whole-ruleset body
(entrypoint PUT, ruleset PUT by id) against the earlier rule it continues, paired the same
way. A body rule with an `id` pairs with the earlier rule of that id; one without an `id` pairs
by `ref` with the earlier rule of that `ref` (a rule created without a `ref` has its id as its
`ref`), which is how Cloudflare keeps rule ids when OpenTofu sends refs only. Where Cloudflare's
choice is not certain, the pairing is strict: a body rule whose `id` and `ref` name different
earlier rules, whose `id` or `ref` no earlier rule has, or whose `ref` two earlier rules share,
pairs with nothing; an earlier rule that two or more body rules name (two equal refs, or its
ref and its id) pairs with none of them, since which one Cloudflare would apply is not certain.
An unpaired body rule is judged as new; an unpaired earlier rule as removed. So a body that
repeats a ref, or names a protective rule's ref on a different rule, gains nothing: every
claimant is a new rule (it may not match a protected hostname at all), the earlier rule counts
as dropped, and a rule paired with a protected rule may change only what an id-paired change
could. `ref` is
read under strict JSON (a second spelling such as `Ref` is refused).

**Rule targets** (`ruleset-protected-hostname`, decision `261217-112314-01`): a new or changed
rule may not send a zone's requests or visitors to a protected hostname, compared as the
`protected-hostname` guard compares (exact, a wildcard on either side, a value that can't be
judged counts). Every protected hostname counts here, in every zone, since a target can name
any host. Checked:
- `route` (origin rules, phase `http_request_origin`, cf.admin only): `action_parameters.host_header`,
  `.origin.host` (the DNS record override) and `.sni.value`. A value that isn't a string, or a
  key spelled in another case (`Host`), counts as naming every protected hostname.
- `redirect` (phase `http_request_dynamic_redirect`, which cf.rulesets may write):
  `from_value.target_url.value` (a URL: its host; a path `/…` keeps the request's host; no
  scheme, a `\` or control characters: can't be judged) and `from_value.target_url.expression`,
  judged only in these forms: a string literal URL; `concat("<scheme>://<host>/…", …)` (a `/`,
  `?` or `#` must end the host in the leading string arguments, which may be split as in
  `concat("https://", "<host>", "/…")`); `concat("<scheme>://<host>", http.request.uri.path, …)`
  (or `http.request.uri`: the path ends the host; Cloudflare's own example of a redirect to
  another host); `concat("https://", http.host, "/…", …)`
  and `concat("/<path>", …)` (the request's own host, which the rule's expression already
  decides); `wildcard_replace(http.request.full_uri, "<pattern>", "<URL>"[, flags])` (the
  replacement's host, which may not contain `${…}`); `lower(…)`/`upper(…)` of these. Any other
  expression (`concat("https://", ip.src.country, ".example.com")`, `regex_replace`, …) can't be
  judged and is refused. `from_list` (Bulk Redirects' lists, which live outside the ruleset)
  can't be judged either.

Not covered, and why: `set_config` has no parameter that names a host (its options switch
features on and off; `redirects_for_ai_training` redirects to canonical URLs of the same
site); Request Header Transform Rules cannot set `Host`, and URL rewrites change only path and
query; cache rules only shape the cache key. Response header transforms (phase
`http_response_headers_transform`, cf.admin only) could set `Location` or `Refresh` on a
response, and Snippets, Cloud Connector rules and Workers can send requests anywhere: those
are outside what a ruleset rule's action parameters say: Snippets writes are on the
deny-list, Cloud Connector rules (`/zones/{zone}/cloud_connector/rules`) and response header
transforms only `cf.admin` reaches, and Workers are bound by `protected-hostname` on their
routes and custom domains.

**Which protected hostnames a zone's rules can reach** (`ruleset-protected-hostname` and
`ruleset-protected-removal`; decision `261215-141500-01`): a zone's rules run for requests to
hostnames at or below the zone's name, and also for the zone's Cloudflare for SaaS custom
hostnames, which may be in any domain. So a zone's rules are compared only with the protected
hostnames at or below the zone's name (a `*.name` entry counts when `name` is at, above or
below the zone; `*`, other wildcard forms and names aqmasd cannot judge always count), and only
when all of these hold:
- the phase is one `cf.rulesets` may write (`cfscope.AllowedPhases`). In other phases (cf.admin
  only), such as `http_request_origin`, whose `route` action can send the zone's requests to a
  host in another zone of the account, every protected hostname counts;
- Cloudflare confirms the zone's name (`GET /zones/{id}` with the item's token, remembered for
  the process's life; the configured name is not used);
- Cloudflare lists no custom hostnames for the zone (`GET /zones/{id}/custom_hostnames`, on
  every such write, answering `success` with an empty list). This needs the item's token to
  read SSL and Certificates; without that, or with any error, every protected hostname
  counts;
- every protected hostname left out is served by its own zone: it is a plain name (no
  wildcard) in a configured zone other than this one, and Cloudflare lists at least one `A`,
  `AAAA` or `CNAME` record of exactly that name there, all of them proxied (`GET
  /zones/{id}/dns_records?name=…`, on every such write). A DNS-only record would hand the
  name's requests to the zone where its CNAME chain reaches a proxied record, with the `Host`
  header unchanged, so that zone's rules would see them. A name covered only by a wildcard
  record, a record that cannot be read, or any error: every protected hostname counts.

aqmasd makes these GETs only when some protected hostname lies outside the zone. A refusal
says why every protected hostname counted. Nothing aqmasd serves can add a custom hostname
(section 3) or change a protected hostname's DNS record (`protected-hostname`), but the owner
can in the dashboard; a rule accepted before that then also runs for the new custom hostname,
or for the name whose record became DNS only.

**Strict JSON** on every route with a guard rail or scope check (and Pages project PATCH): the
body must be `application/json` (aqmasd forwards it as exactly that), valid UTF-8, and no
object may have two keys that are equal ignoring case (Unicode simple folding, exact
duplicates included) or a key that folds to a field aqmasd reads without being spelled exactly
so (`Domain`, `OriginRequest`, `ſql`, …): 400 `bad_request`. Workers uploads (`PUT S`, `POST
S/versions`, multipart `PATCH S/settings`, Pages `POST …/deployments`) must be
`multipart/form-data` where every part has exactly one parseable `Content-Disposition`
(`form-data`, a unique printable-ASCII `name`, optionally `filename`, no other or RFC 2231
parameters), at most one `Content-Type` and no other header; Workers uploads have exactly one
`metadata` (`settings`) part, spelled exactly, holding such JSON. aqmasd re-encodes the body
from the parts it checked (new boundary, no preamble/epilogue), so Cloudflare receives exactly
what was checked.

Warnings (never refuse): tunnel PUT adds a hostname with no proxied DNS record in a configured
zone or no Access app (best effort, from GETs aqmasd makes after the PUT); DNS write of a
`CNAME` to `*.cfargotunnel.com` with `proxied:false`; an `A` record to an RFC 1918 address;
Access app with `session_duration` above `730h`; a policy with `decision: bypass` or an
`everyone` include; DELETE of an Access app whose domain is a hostname in a tunnel config;
ruleset rule DELETE.

Scope enforcement (the DNS name glob, the Workers script/zone binding and route ownership, data
bindings, D1 body shape and read-only SQL, cache purge `files` only, ruleset phases, R2 custom
domains in configured zones) is not a guard rail: it cannot be overridden, `cf.admin`
simply is not limited by it. A violation answers 403 `no_grant` (audited `cf_refused`) with
`X-Aqmas-Needs-Scope` where one helps (`cf.dns.edit zone=…` without `name`, `cf.d1
access=migrate;db=…`, `cf.admin` for purge-everything).

`X-Aqmas-Override` naming an unknown guard, with a grant other than `cf.admin` or `cf.call`,
with a `cf.call` grant naming a guard its card does not pass, or (where `admin_guard_rails`
keeps them for `cf.admin`) naming a never-overridable one answers 400 `bad_request` before
anything is read or written. Under `cf.admin` without guard rails the header changes nothing:
any known guard is accepted.
**Data bindings** (cf.workers.deploy, cf.pages): the `bindings[]` of a Workers upload's
`metadata` part or settings PATCH, its `tail_consumers[]` and `streaming_tail_consumers[]` (a
tail consumer receives the script's logs; another script's needs `service:<script>`), a
binding's `outbound.worker.service` (the outbound Worker of a dispatch namespace binding,
allowed as `service:<script>` too), its Durable Object `migrations` (every `from_script`, also inside `steps[]`,
must be the script itself or allowed as `durable_object:<from_script>`: a transfer takes over
the other script's objects), the `deployment_configs.{production,preview}` bindings of a Pages
project PATCH, and the `metadata` of the `_worker.bundle` part of a Pages deployment (the
bundle carries the bindings of the project's wrangler config) may only name data listed for that script / project in `[[cloudflare.worker_bindings]]`
(`d1:<configured db name>`, `r2:<bucket>`, `kv:<namespace-id>`, `service:<script>`,
`queue:<name>`, `durable_object:<script or namespace id>`, `hyperdrive:<id>`,
`vectorize:<index>`, `analytics_engine:<dataset>`, `secrets_store:<store>/<secret>`,
`dispatch_namespace:<ns>`, `mtls:<certificate id>`, `workflow:<name>`, `pipeline:<name>`,
`send_email:<binding name>`). Free: `plain_text`, `secret_text`, `json`, `assets`,
`version_metadata`, `ai`, `browser`, `inherit`, `wasm_module`, `text_blob`, `data_blob`,
`images`, `ratelimit`, `media`, `secret_key`, a service binding to itself, Durable Objects and
workflows of the script itself. Unknown binding types, unknown Pages config keys and alias fields
(`database_name`, a D1 `id` and `database_id` that differ, `id` on KV/R2/queue bindings, …)
are refused. So is any key of the `metadata` or settings object that aqmasd does not know
(decision `261224-203239-01`): besides the four it checks (`bindings`, `tail_consumers`,
`streaming_tail_consumers`, `migrations`) these are accepted, as reaching nothing beyond the
script itself: `main_module`, `body_part`, `compatibility_date`, `compatibility_flags`,
`usage_model`, `capnp_schema`, `keep_bindings`, `keep_assets`, `assets`, `logpush`,
`observability`, `placement`, `limits`, `containers`, `tags`, `annotations`. Another key
(a later wrangler's, or one of wrangler's `unsafe.metadata`) answers 403 `no_grant` naming it;
`cf.admin` is not limited. A Pages deployment may only have the parts `wrangler pages deploy` sends
(`manifest`, `branch`, `commit_*`, `_headers`, `_redirects`, `_routes.json`, `_worker.bundle`,
`functions-filepath-routing-config.json`, `wrangler_config_hash`, `pages_build_output_dir`).
No entry = no data bindings. Child tokens cannot
enforce any of this (noted on the card).

**D1 bodies**: exactly `{"sql", "params"?}`, `{"batch": [{"sql", "params"?}…]}` or
`[{"sql", "params"?}…]`; any other key is refused (both access levels) and every `sql` is
checked with `access=read`.

**Workers routes by id** (PUT/DELETE `/zones/{zone}/workers/routes/{id}`): the route in the
before-snapshot must exist and belong to the grant's script.

`tunnel-traefik-sni` and `tunnel-plain-origin` compare services as URLs: scheme, port
(default by scheme, leading zeros dropped) and host, IPs canonicalised (IPv4-mapped IPv6, and
dotted quads with leading zeros read both as decimal and as octal).

`tunnel-version`: a GET of `…/configurations` through any scope (cf.read included, also
cf.admin) records the version for (host, tunnel) in memory; the version in the after-snapshot
of the host's own successful PUT counts as read too. After an aqmasd restart every host reads
again.

### 4.1 Writes: order of operations

1. Normalise (3.1), the owner's deny-list (3), pick the grant (first offered grant whose scope matches),
   rate limit (per host: `rate_per_minute`, writes `write_rate_per_minute`; 429 + `Retry-After`;
   JWT asset uploads count only towards `rate_per_minute`).
2. Read the body (bounded), parse it if the route has guard rails.
3. **Before-snapshot**: GET the object with the parent token; failure → 502, nothing written
   (a 404 counts as "missing" only for ruleset entrypoints; creates have no before GET). It is
   stored only once the guard rails pass (a refused write leaves no snapshot).
4. Guard rails (they see body + before-snapshot).
5. Forward the write. On 2xx: **after-snapshot** (failure → warning only).
6. Audit row `cf_write` (actor `host:<name>`, object `grant:<id>`, detail: method, path and
   query, status, `before=<id> after=<id>`, warnings count, overrides, for tunnel PUTs a
   hostname diff `+a ~b -c`), and an ntfy push `aqmas: <host> <METHOD> <object> [ref <grant
   ref>]`. A hostname in the diff is the caller's text: one that is not a plain DNS name
   (lower-case letters, digits, `.`, `-`, `_`, `*`) is written quoted with everything outside
   printable ASCII escaped, as `+"x y\n[ref z]"`, in the row and in the push, so it cannot
   read as another field, reference or notice. The detail of a `cf_write` and a `cf_refused`
   row is one line of plain text (`docs/API.md` "Plain text"). The push of a refused call
   (`aqmas: <host> REFUSED <METHOD> <path> (<why>)`) quotes at most 120 bytes of the path. A
   **dry run** is a zone ruleset write (the routes with S:ruleset or
   S:ruleset-entrypoint, under any scope) whose query has a `dry_run` parameter, spelled
   exactly so, every value `true` once percent-decoded, as Cloudflare reads it: Cloudflare
   checks the call and writes nothing. Any other spelling such as `Dry_Run` or `dry%5Frun`
   makes the call no dry run, and so does any other route (decision `261224-201923-01`):
   Cloudflare documents `dry_run` on the Rulesets API only and performs every other write
   whatever the query says, so `POST /zones/{zone}/dns_records?dry_run=true`, a tunnel
   configuration PUT or a `cf.admin` call on a path no route names is forwarded with its query
   and reported as the write it is. A real write is never marked as a dry run. A dry run goes
   through every step as a write and is marked: the audit
   detail reads `PUT /zones/…?dry_run=true (dry run) status=…` (also on `cf_refused` rows), the
   push ends `(dry run)`, the log line has `dry_run=true`, the answer carries
   `X-Aqmas-Dry-Run: true` (refusals too), and `aqmas cf env` prints the call with its query
   and, when the answer has that header, `(dry run)`. A ruleset dry run whose before- and after-snapshots differ
   is flagged `dry_run_changed` in the audit row, with a warning and the push
   `… DRY RUN CHANGED IT`; one without an after-snapshot to compare, `dry_run_unconfirmed` and
   the push `… (dry run, unconfirmed: compare the snapshots)`.
   Refusals: audit `cf_refused` with code and guard (deny-list, guard rails, override misuse,
   scope enforcement, and `no_grant` on writes; `no_grant` on reads, `bad_path`, 405 and 429
   are only logged). Writes are audited whatever Cloudflare answered; the push goes out on 2xx
   only, and not for JWT asset uploads or `access=read` D1 queries (audited, not pushed) unless
   an override was used. Reads: not in the audit table; one structured log line each (method,
   path, status, grant, host, duration).
7. Response with `X-Aqmas-Grant-Used`, `X-Aqmas-Snapshot-Before/After`, `X-Aqmas-Warning`, and
   `X-Aqmas-Dry-Run: true` for a dry run (step 6).

Never logged anywhere: the parent token, child-token values, request or response bodies.

### 4.2 Snapshots

| Type | GET used | Object key |
|---|---|---|
| `tunnel-config` | `/accounts/{acct}/cfd_tunnel/{t}/configurations` | `tunnel-config:<tunnel id>` |
| `access-app` | `/accounts/{acct}/access/apps/{id}` (POST: before = missing; after from `result.id`; also for app-scoped policy writes) | `access-app:<id>` |
| `access-policy` / `access-group` | `…/access/policies/{id}` / `…/access/groups/{id}` | `access-policy:<id>` / `access-group:<id>` |
| `access-idp` / `access-org` | `…/identity_providers/{id}` / `…/access/organizations` | `access-idp:<id>` / `access-org` |
| `dns-record` | `/zones/{z}/dns_records/{id}` | `dns-record:<zone id>:<id>` |
| `dns-name` (POST) | `/zones/{z}/dns_records?name=<name>` (before), the new record (after) | `dns-name:<zone id>:<name>` |
| `ruleset-entrypoint` | `/zones/{z}/rulesets/phases/{phase}/entrypoint` (ruleset creation: the body's phase; before = missing) | `ruleset-entrypoint:<zone id>:<phase>` |
| `ruleset` | `/zones/{z}/rulesets/{id}` | `ruleset:<zone id>:<id>` |
| `zone-setting` | `/zones/{z}/settings/{name}` or `/zones/{z}/settings` | `zone-setting:<zone id>:<name>` or `…:all` |
| `email-rules` | `/zones/{z}/email/routing/rules` | `email-rules:<zone id>` |
| `pages-project` | `/accounts/{acct}/pages/projects/{p}` | `pages-project:<p>` |
| `workers-script-settings` | the path written (`…/workers/scripts/{s}/settings` or `…/script-settings`) | `workers-script-settings:<s>` |
| `workers-script-routes` | `…/workers/scripts/{s}/routes` | `workers-script-routes:<s>` |
| `workers-routes` / `workers-domains` | `/zones/{z}/workers/routes` / `…/workers/domains` | `workers-routes:<zone id>` / `workers-domains` |

Creates of policies, groups and IdPs work as `access-app` (before = missing, after from
`result.id`). An after GET answering 404 (a DELETE) stores an after-snapshot with
`missing: true`.

Stored by aqmasd on the bastion under `snapshot_dir` (default
`/var/lib/aqmas/cf-snapshots`; the personal item under `services/<service id>/`, every other
item under `sets/<set id>/`): `<YYYY-MM-DD>/<id>.json` = the GET's `result` after redaction
(3.3), `<id>.meta.json` = `api.CFSnapshot` without content; files 0600, directories 0700.
Retention: hourly prune deletes snapshots older than `snapshot_retention_days` (default and
maximum 7) **except the newest snapshot of each object key**. Include the directory in the
bastion's backups if snapshots should outlive the host.

Agents read snapshots with `aqmas cf snapshot PATH list|get` (API.md 5.3) per item; a host
needs an active grant on that item (cf.read is auto-approved, so this is cheap), and sees only
snapshots of its own writes through that item (another item's snapshot ids answer 404) (`host` = its name; another host's id answers 404). `access-idp`, `pages-project`
and `workers-script-settings` snapshots additionally need an active grant of
`cf.read.private`, of the scope that writes them (`cf.access.idp-org`, `cf.pages`,
`cf.workers.deploy`) or `cf.admin` (core reports the host's active scopes through the optional
`cfproxy.ScopeLister`; without it these types are never served). Reverting = PUT the snapshot's
content back through the proxy with the matching write scope (it is snapshotted again).

## 5. Child tokens (token mode)

- Only for scopes with a template (section 2), never auto-approved, never standing; needs
  `minter_token_*` and `token_ip_condition` in the config.
- A child token does not pass through the proxy: the owner's deny-list (§3), the exact-call-only
  list (§2.2) and the guard rails do not apply to it. Its permission groups are its limit.
- The canonical text signs `mode: "token"` and `ip_condition`; the card shows the template's
  permissions in plain words and its notes (e.g. "can deploy ANY Worker on the account").
- **Minted on delivery**: on the first `GET /v1/requests/{id}` after approval aqmasd marks the
  grant delivered (in one transaction), calls `POST /user/tokens` with the minter parent:
  name `aqmas:<grant id>:<host>`, `not_before` = now, `expires_on` = grant `not_after`,
  `condition.request_ip.in` = `token_ip_condition`, policies from the template (permission
  group names resolved through `GET /user/tokens/permission_groups`, cached), resources
  `com.cloudflare.api.account.<acct>` and/or `com.cloudflare.api.account.zone.<zone id>`.
  It returns the value in that response only and stores just the token id. If minting fails the
  mark is undone and the poll returns 502 (the CLI retries).
- **Deletion**: on grant revoke or when the host ends the grant (`aqmas cf end`; at once, best
  effort) and by the sweeper (every minute) for every token-mode grant revoked, ended or past
  `not_after` whose token is not yet deleted (retries until 2xx or 404). A grant revoked or
  ended while its token is being minted has the token deleted as soon as the mint records it.
  Every 15 minutes the sweeper also lists upstream tokens named exactly
  `aqmas:<grant id>:<host>` (other names, including other `aqmas…` tokens, are never touched):
  one past its expiry, or one aqmasd has no record of, is deleted, audited `cf_token_orphan` and pushed.
- Audit: `cf_token_mint` (grant, token id, permissions), `cf_token_delete`.

## 6. Configuration (`[cloudflare]` in `/etc/aqmas/config.toml`)

On a sealed broker the same section can instead be made on the approval page (§8.1): it lives
in the configuration pin, not in the file, and an enabled `[cloudflare]` in the file always
wins. This section is the **personal item's** only. Every other item's configuration (the same
fields the page edits: zones, tunnels, D1 databases, `worker_bindings`, the guard rails and the
scope overrides) is its own CA-signed chain (§8.2), never this file or the pin; `api_base`,
snapshot, rate and body settings are the file's defaults for every item, and the rate limits
count per host across all items. **The guard rails** (`protected_access_hostnames`,
`protected_dns_names`, `traefik_origin`, `traefik_plain_origins`, `email_forward_allow`) are one
setting of the Cloudflare account, identical in every item on it: the personal item's when it
uses the account, else one setting the account's items share (§8.2).

```toml
[cloudflare]
enabled = true
account_id = "<32 hex>"
# api_base = "https://api.cloudflare.com/client/v4"
proxy_token_credential  = "cf-proxy-token"    # systemd LoadCredential= name (preferred)
minter_token_credential = "cf-minter-token"   # optional: token mode off without it
token_ip_condition = ["203.0.113.7/32"]        # your static egress address(es)
# snapshot_dir = "/var/lib/aqmas/cf-snapshots"; snapshot_retention_days = 7
# rate_per_minute = 600; write_rate_per_minute = 60
# All of the following default to empty (the guards that need them then do not apply):
protected_access_hostnames = ["id.example.com"]   # e.g. the identity provider; aqmasd warns when empty
# protected_dns_names = ["id.example.com"]
# traefik_origin = "https://192.0.2.10:443"
# traefik_plain_origins = ["http://192.0.2.10", "http://192.0.2.10:80"]
# email_forward_allow = ["owner@example.net"]
# The owner's deny-list (§3) and the exact-call-only list (§2.2); all empty by default:
# deny = ["POST /zones/{zone}/rulesets"]          # refused under every grant, cf.admin included
# deny_preset = "on"                              # the former built-in list too ("off": not it)
# exact_call_only = ["POST /zones/{zone}/logpush"] # only a cf.call grant for that call
# no_builtin_exact_call_only = true               # leave the built-in exact-call-only list out
# Guard rails (#25): off for cf.admin and passable on a card for one call, unless set here.
# admin_guard_rails = true                        # keep them for cf.admin (header overrides as before)
# exact_call_only_shapes = true                   # writes in shapes they don't check: own card only
# guards_not_requestable = ["ruleset-protected-hostname"]   # no card may pass these ("*": all)

[[cloudflare.zones]]
name = "example.com"                             # what agents call the zone; the DNS checks ask Cloudflare for its name (§4)
id   = "<zone id>"
[[cloudflare.tunnels]]
name = "home"
id   = "<tunnel uuid>"
[[cloudflare.d1_databases]]
name = "app-db"
id   = "<uuid>"

# Data bindings a Worker / Pages project may have when deployed through aqmas (default: none).
[[cloudflare.worker_bindings]]
script = "hello"
allow  = ["d1:app-db", "r2:assets", "kv:<namespace-id>", "service:auth"]
[[cloudflare.worker_bindings]]
pages_project = "site"
allow  = ["d1:app-db"]

[cloudflare.scopes."cf.read"]
# no_auto_approve = true
[cloudflare.scopes."cf.email"]
# disabled = true
```

Overrides can only narrow: `disabled`, a lower `max_ttl_seconds`, `default_ttl_seconds`,
`no_auto_approve`, `no_standing`, `no_token_mode`, `extra_deny`. Unknown scope names and a
`max_ttl_seconds` above the built-in maximum are start-up errors. `cf.admin` (1 h, never auto,
never standing) and `cf.read.private` (never auto, never standing) are fixed.

Parent tokens: two tokens (without Memberships Write / User Details Write), both
IP-conditioned to the site's egress address: the **proxy parent**
(everything the scopes need, no API Tokens permission) and the **minter parent** (API Tokens
Write only). Each is a root-owned file in `/etc/aqmas/` handed to aqmasd by systemd
`LoadCredential=` (read once at start from `$CREDENTIALS_DIRECTORY/<name>`; `*_token_file` is
the alternative: a file owned by user `aqmas`, mode 0600/0400, refused otherwise). Never logged,
never in the database. Setup: section 8.

## 7. Agent-side tools (API.md 5.6)

`aqmas cf request|api|curl|env|token|snapshot|scopes|end`. `aqmas cf env -- <cmd>` runs a command
with `CLOUDFLARE_API_BASE_URL` pointing at a **local shim** on `127.0.0.1` (random port, random
per-run bearer as `CLOUDFLARE_API_TOKEN`), which forwards to the proxy with mTLS and the grant
list. Unmodified wrangler, curl and scripts work through it. On stderr it prints what the
command's own output would not show: refusals (with the `aqmas cf request` command that would
help), the snapshots of writes and guard-rail warnings, each naming the call with its query; a
dry run (`?dry_run=true`, such as OpenTofu's plan sends) is marked `(dry run)`, e.g. `cf env: PUT
/zones/…/rulesets/…?dry_run=true (dry run): snapshot before …, after …`. The mark is aqmasd's
(`X-Aqmas-Dry-Run: true` on the answer, §4.1 step 6), so only a zone ruleset write gets it: a
`dry_run` parameter on any other call is a real write and is printed as one. A broker before
this header marks nothing.

`aqmas cf end PATH [--grant ID]... [--json]` ends the host's active grants on the item at once,
or only those named, without an owner tap (it only takes access away, as `aqmas gh --end` and
`aqmas fj end` do). It is the owner's revoke otherwise (API.md 5.2): the proxy refuses the grant
on its next call and a token-mode grant's child token is deleted upstream at once (if Cloudflare
fails that delete, the grant has ended all the same and the sweeper retries every minute, as
after the owner's revoke, §5). It never touches another host's grants, grants on other items or
the owner's standing approvals; it is audited `cf_grant_end` (actor the host). Agents end a
grant as soon as the work is done, a `cf.admin` grant above all: `aqmas cf request` prints the
command for each grant it gets.

## 8. Operator setup (generic)

On a **sealed** broker, do it on the approval page instead (§8.1): no file, no shell. The
steps below are for an unsealed broker, and for a broker whose file keeps `[cloudflare]`.

1. **Config values only the operator knows** (all empty by default; the guards that need them
   are off until set, and aqmasd logs a warning at start): `protected_access_hostnames` (the
   identity provider's hostname, at least), `protected_dns_names`, `traefik_origin` /
   `traefik_plain_origins` (if a reverse proxy behind the tunnel needs `originServerName`),
   `email_forward_allow` (if `cf.email` is used), `[[cloudflare.worker_bindings]]` for every
   Worker or Pages project with data bindings (D1, R2, KV, services, queues: without an entry,
   deploys that bind data are refused), and the zones/tunnels/D1 databases agents may name.
2. **Two parent tokens**, created in the Cloudflare dashboard (My Profile → API Tokens), both
   with a client IP filter for the site's egress address and no TTL (rotate yearly):

   | Token | Permissions |
   |---|---|
   | proxy parent | Account: Account Settings Read; Cloudflare Tunnel Write; Access: Apps and Policies Write; Access: Organizations, Identity Providers, and Groups Write; Access: Service Tokens Read; Access: Audit Logs Read; Access: Users Read; Workers Scripts Write; Workers R2 Storage Write; Cloudflare Pages Write; D1 Write; Email Routing Addresses Write (and Email Sending if used); Turnstile Sites Read; Account Rulesets Read; Account Filter Lists Read; Notifications Read. Zone (the zones agents may use): Zone Read; Zone Settings Write; DNS Write; Zone WAF Write; Transform Rules Write; Dynamic URL Redirects Write; Cache Rules / Cache Settings Write; Cache Purge; Workers Routes Write; Email Routing Rules Write; Page Rules Read; Bot Management Read; SSL and Certificates Read |
   | minter parent | User: API Tokens Write only (needed for token mode; Cloudflare lets it create tokens with any permission the user holds, so it must live only in aqmasd's credential) |

   What cf.read's zone snapshot reads (section 2.1) need: DNSSEC, DNS Read (DNS Write covers
   it); tiered caching and Smart Tiered Cache, Zone Settings Read or Zone Read (held above);
   certificate packs, custom hostnames and their fallback origin, **SSL and Certificates Read**
   (read only: the deny-list still refuses custom, client and origin certificates and every
   certificate pack or custom hostname write, also for cf.admin); URL normalisation, which
   Cloudflare's reference files under Sanitize Read: add that only if
   `GET /zones/{zone}/url_normalization` answers an authentication error with the permissions
   above. Without a permission Cloudflare answers that read with an error; nothing else changes.

   The account reads of Forgejo #27 (section 2.1) need **Account Rulesets Read** (account
   rulesets), **Account Filter Lists Read** (lists and their items), **Notifications Read**
   (notification policies and webhook destinations, `cf.read.private`) and Account Settings
   Read (members, `cf.read.private`; already held). Read only: account ruleset, list and
   notification writes stay with `cf.admin`. The token check on the approval page probes each
   of them ("What the token can read").

   Leave out: API Tokens on the proxy parent, Memberships, User Details, Logs/Logpush, SSL and
   Certificates Write, Zero Trust devices/gateway/teamnet, Secrets Store, Hyperdrive, Registrar,
   Billing, Workers Tail, Access: Service Tokens Write. Check the exact permission names in
   `GET /user/tokens/permission_groups`; they drift. Without SSL and Certificates Read, aqmasd
   cannot list a zone's custom hostnames, so `ruleset-protected-hostname` compares every zone's
   rules with every protected hostname (section 4, "Which protected hostnames a zone's rules
   can reach"); adding that one read permission (zones only) lets it compare a zone's rules
   only with the zone's own protected names.
3. **Install** each value as a root-owned 0600 file (`/etc/aqmas/cf-proxy-token`,
   `/etc/aqmas/cf-minter-token`, written from stdin, never on a command line), enable the
   commented `LoadCredential=` lines of `deploy/bastion/aqmasd.service` in a drop-in, fill
   `[cloudflare]` (section 6), restart aqmasd, check the log (Cloudflare enabled, warnings) and
   run `aqmas cf scopes` and `aqmas cf api GET /zones` from an enrolled host.
4. **Verify** with a throw-away write (`cf.dns.edit` with a `name` limited to a test name: create
   and delete a TXT record; check the card, the pushes, the snapshots and the audit rows), and a
   short token-mode grant (the child token appears in the dashboard with expiry and IP filter
   and disappears after expiry).
5. **Cut over**: delete the old account-wide token, revoke tool OAuth grants (wrangler, editor
   plugins) that bypass aqmas, and remove token copies from agent hosts.

### 8.1 From the approval page (sealed brokers)

Decision `261203-141315-01`; wire contract: API.md §5.8. Its guided setup is
`#/vault/new-cloudflare-personal` (Vault → Add item points to it while the personal item is not
set up). This section is about the
**personal item** `personal/dns-cdn/proxy` (its token the record of that set's `cf-proxy`
bucket): hosts admitted to the personal organisation may use it. Items in other organisations
(or other services of the personal one) are §8.2. Only a sealed broker offers it: the token is kept in a sealed bucket, and an unsealed
broker keeps its parent tokens as root-owned files (§6), never in its database.

1. **The token.** The page links to Cloudflare's prefilled token form (Cloudflare's documented
   "API token template URLs", for a user token or an account-owned one) with the permissions of
   §8 that Cloudflare names by a short key ticked, and lists every permission, why aqmas needs
   it and which scopes fail without it, and what to leave out. A user-token link drops keys
   Cloudflare does not know without a word, so tick the rest from the list. Add a client IP
   filter for the bastion's egress address (aqmas cannot see a token's filter, nor its own
   public address); no TTL, or a year.
2. **Paste and check** (no tap). The page encrypts the token to a one-time broker key and clears
   the field; the broker asks Cloudflare (`/user/tokens/verify`, or the account-token
   equivalent) and shows its id, kind, status and expiry and the accounts it reaches. A token
   that is not active, expired or reaches no account is refused. A token that can read API
   tokens or memberships is shown red and going on needs a tick.
3. **The account and discovery.** Choose the account. Using the pasted token, the broker
   lists its zones, tunnels, D1 databases, Workers, Pages projects, R2 buckets and KV
   namespaces (names and IDs only). It also tries one read per permission the scopes need, so
   the page says which scopes would fail. **Every zone, tunnel and D1 database the token
   reaches is offered ticked** (decision `261215-140000-01`), every page of each list and at
   most 200 per list. Each gets the name agents use, which the broker proposes: lower case,
   other characters turned into `-`, and the start of the ID appended when two would clash.
   Names are editable (a zone's name is only what agents call it: the DNS checks of §4 ask
   Cloudflare for the zone's own name). Untick what agents should not name (a tunnel they must never edit, for
   example), or use Untick all and tick a few. A list Cloudflare did not give in full is shown
   as such: what it did list is offered, and the rest can be added by ID. Every scope is
   offered as before. "All by default" applies to what agents may *name*, not to what needs
   no tap: only `cf.read` and `cf.cache.purge` can be approved without one (step 5, §8.2),
   `cf.admin` keeps its limits, and the owner's deny-list (§3) applies to everything.
4. **Guard rails, bindings, limits**: protected hostnames (the approval page's own hostname is
   proposed), the reverse-proxy origins, email forwarding addresses, Worker and Pages data
   bindings (one line each: `worker NAME: d1:app-db r2:assets`), and scope limits that only
   narrow (turn a scope off, no auto-approval, no "approve similar", a shorter longest grant,
   extra deny entries), and the deny-list (§3: the owner's entries, the preset Not set, On or
   Off, with its entries listed) and the exact-call-only list (§2.2: more entries, or the
   built-in list left out), and the guard-rail settings (keep them for `cf.admin`, keep the
   unguarded shapes for a card of their own, guards no card may pass). On a broker upgraded from a release before 0.25.0 the item's page
   asks once, while the configuration does not set the preset, whether to keep the former
   built-in list (one tap either way). The broker checks it all with the file's own rules; the web can set
   nothing the file could not. `api_base`, snapshot settings, rate and body limits keep their
   defaults; token mode (minter) is not available (it is off under organisations).
5. **One tap.** The card shows the text the passkey signs: the token's facts, the account, the
   configuration (old and new) and what the change ends. The tap opens the SSH CA for an
   instant (it signs the configuration's history row); the token is sealed to the new bucket's
   public key, so no bucket is opened. Approve within five minutes of the check.

Afterwards the item shows the token (id, digest, status, expiry, when it was last checked),
the configuration and these actions, each one tap over a text the page checks first:

- **Look up in Cloudflare**: opens the token's bucket for an instant, checks the stored token
  and lists the account for the editor (once every ten seconds at most). A token sealed at
  seal-import gets its facts this way. It also compares the lists with the configuration.
  **New** is what Cloudflare lists that the configuration does not name, under proposed
  names. **Gone** is what the configuration names that Cloudflare no longer lists (judged only
  for lists Cloudflare answered in full; calls to those fail). A Look up changes nothing. New
  objects appear in Configure unticked and marked "new", so they are never added unseen.
  **Add them…** opens Configure with them ticked, and the owner's tap adds them. That is a
  configuration change like any other, so it ends what every change ends (below). This is
  needed because the auto-approved `cf.read` covers every named zone, so adding one widens
  it. aqmas keeps no record of what was unticked, so an object left out on purpose shows as new
  on every Look up, and Add them… ticks it too: untick it again before the tap.
- **Configure…**: the editor above. **Every change ends every Cloudflare grant, every "approve
  similar" rule for Cloudflare, every pending Cloudflare request and every open approval window
  that includes Cloudflare** (as a reviewed file change does); the card says so and how many
  there are. Auto-approval stays: cf.read comes back without a tap while the bucket is open.
- **Replace the token…**: a new token of the same account (make it with "Create Token", not
  "Roll", which changes the old token at once); grants continue. Changing the account means
  removing Cloudflare and setting it up again with a token of the other account.
- **Remove Cloudflare…**: Cloudflare is off, the bucket and its record are deleted; snapshots
  stay in the snapshot directory (delete them by hand if wanted).

Changes take effect at once: the broker rebuilds the catalogue and proxy and swaps them in. What
the proxy keeps in memory starts fresh, as after a restart (rate-limit windows, and the tunnel
configuration versions agents read: GET a tunnel's configuration again before a PUT). If the
new runtime could not be built, the page says so and offers Settings → Setup → Restart aqmasd.
A change waits while Settings → Configuration has a file change to review.

**Where it is kept.** The configuration is a `[cloudflare]` section with `Source = "web"` in
the configuration pin (`config_repins`, each row signed by the SSH CA): a database writer
cannot change it without the CA, and the broker refuses to start on a tampered history. The
token's facts are in `cf_token` (not secret). A binary older than this feature holds Cloudflare
(and everything the pin covers) for review: remove Cloudflare, or move it to the file, before
downgrading.

**Rollback.** The chain of re-pins proves each step, not how many there were: a writer of the
database alone could delete the newest ones. So the broker also keeps the pin's head (how many
re-pins, the newest fingerprint) in `<data_dir>/config-pin.head` and checks it at start (decision
`261203-151653-01`). A pin behind it holds Cloudflare (agents get 409 `config_review`), is
audited and announced, and the item says so: **Confirm this configuration…** (one tap; every
Cloudflare grant, rule, request and window ends), then change it with Configure… if needed. Only
the confirmation clears the hold: other changes wait for it, a change approved in Settings →
Configuration meanwhile leaves it, and the confirmation never waits for such a review. Restoring an older
database backup without the data directory's anchor asks for this once. A writer who can also
rewrite files in the data directory is not stopped by it.

**File and web.** When the file has `[cloudflare] enabled = true` the page shows that
configuration read-only ("set in its configuration file") and offers Replace and Look up only:
Replace is how a sealed file-configured broker rotates its proxy parent. To move from the web to
the file, add `[cloudflare]` to the file, restart and approve the change in Settings →
Configuration. To move from the file to the web, remove `[cloudflare]`, restart, approve the
removal (it ends every Cloudflare grant), then set Cloudflare up on the page.

**Notices.** Every change is announced on ntfy and to every browser with the client address.
When Cloudflare reports an expiry for the token, the broker reminds from ten days before it
(from 09:00 broker time, once a day), like GitHub's (GITHUB.md §1.3).

### 8.2 Items in any organisation

Decision `261205-093808-01`; wire contract: API.md §5.9. Any organisation may hold any number
of Cloudflare items, in any application service (not `personal/dns-cdn`, which is the personal
item's): **Vault → Add item → Cloudflare API token** (`#/vault/new-cloudflare`) asks for the
organisation, the service (a new one is made by the item's own tap) and a name, then the steps of
§8.1, the scopes approved without a tap, and one tap. Each item is one token and one Cloudflare
account, and has its own page in the Vault: its token, holds (Confirm, Confirm all), Look up,
Configure, Replace, Remove, and the account's other items and shared guard rails.

- **The token.** An account-owned token is recommended (Cloudflare binds it to one account). A
  user token is accepted only when Cloudflare shows it reaching one account: `GET /accounts`
  lists only that account and an unfiltered `GET /zones` lists only its zones. Refused
  otherwise, with the fix in words. The broker checks again at every Look up and at most once a
  day while the item's bucket is open; a token found reaching another account **holds** the
  item (requests and the proxy answer 409 `held`, pushed once) until its token is replaced.
- **Where it lives.** The item is an application set with a `cf_items` row (the token's facts,
  never the token) and a `cf-proxy` bucket in its organisation's scope, its record bound to the
  organisation, service, set, API and **the item's own account** (from its chain). The
  organisation needs a tested key (`scope_missing`/`scope_untested` otherwise). It is listed in
  the Vault like a secret, never delivered (`aqmas run`, `get` and `checkout` find no values),
  and removed only on its page (the bin refuses it).
- **Its configuration chain.** `cf_item_configs`: one append-only row per change, the item's
  whole configuration as canonical JSON, signed by the SSH CA over the domain tag
  `aqmas-cf-item-config-v1`, the set, organisation, service and account IDs, the row's number
  and the previous row's and its own SHA-256. The head of every chain is anchored in
  `<data_dir>/cf-items.head` with the rules of the pin's anchor: at start a chain ahead of its
  anchor moves the anchor; a chain behind it or off it, a row that does not verify, a chain
  whose set is gone, an anchored item whose chain is gone, or a missing anchor file while items
  exist **holds** that item (only that item). **Confirm…** (one tap) moves the anchor to what
  the database holds and ends the item's grants, rules, requests and windows; **Confirm all**
  does it for every held item listed. Removing an item appends a final `removed` row.
- **The account's guard rails.** Shared by every item on the account, in any organisation: a new
  item takes them (read-only in its setup); changing them on one item is one tap that appends
  the new rails to every item's chain on the account and ends all their grants (the text lists
  the items in `shared`). When the personal item uses the account, the rails are its own and
  the other items show them read-only; a change of the personal item's rails ends the grants of
  every item on the account, and an item whose rails then differ is held until confirmed
  (which writes the personal item's rails into its chain).
- **What a change ends.** Only that item's (with a rails change: every item's on the account)
  pending requests, grants, "approve similar" rules and approval windows. Replace (same account
  only; another account is another item) ends nothing.
- **Policy.** The setup writes the organisation's policy rows for the item at its current
  revision: durations from the organisation's defaults within each scope's limits, "approve
  similar" where the scope allows it, and without a tap only the scopes left ticked (`cf.read`
  and `cf.cache.purge` by default). The text lists the hosts already admitted that get them.
  Everything the token reaches being ticked (§8.1 step 3) changes none of this: no other scope
  can be approved without a tap, whatever the item names.
- **What it names.** As §8.1 step 3: every zone, tunnel and D1 database of the account the
  token reaches, ticked, under proposed names. Look up and **Add them…** re-sync the list with
  one tap when the token gains more (§8.1, Look up).
- **Holds are per item**: a held item holds no other; the personal item keeps its pin-based
  holds.
- **Downgrading**: a broker before this feature does not know these items (its views do not show
  their requests, so its proxy never serves them with the personal token); remove them first.

