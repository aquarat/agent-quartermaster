# Cloudflare is set up and configured from the web UI

- Date: 2026-12-03
- Decided by: an AI agent (`cf-gui` workstream), on the owner's brief ("Cloudflare must be set
  up and configured entirely from the web GUI, no editing of config files or shell on the
  bastion"); the owner approved the design and answered its open questions (2026-12-03,
  "Owner's answers" below)
- Status: accepted; built on branch `cf-gui`
- Builds on: `261130-103833-03-config-change-review.md`, `261130-112000-01-config-review-held-parts.md`,
  `261130-112000-02-config-review-repin.md` (the re-pin is how a Cloudflare change ends what was
  approved under it), `261130-220718-01-github-guided-setup.md` (the guided Vault flow),
  `261202-142518-01-ntfy-subscribe-address.md` (old/new/revision in a v3 text, announced)
- Amends: BUCKETS.md §3.2 ("treat `api_base` and `account_id` as fixed for the life of a sealed
  store; another account needs a new seal import"): a signed web change may now re-bind the
  proxy parent to another account, with a new token (item 9)

**The problem.** On a sealed broker the Cloudflare proxy parent lives in a `cf-proxy` bucket
that only `seal-import` fills, and the configuration (`[cloudflare]`) only comes from the file.
A broker sealed without Cloudflare has no way to add it: `aqmas cf scopes` answers "Cloudflare
access is not enabled". Even with the file edited and the change re-pinned, nothing ever puts
a token into the bucket.

## Decision

### 1. Sealed brokers only; one Cloudflare account, in the personal organisation

- **The web path exists only on a sealed broker** (which always has organisations). The token
  must be stored encrypted, and only a sealed broker has buckets. An unsealed broker keeps
  the parent tokens as root-owned files handed over by systemd (`LoadCredential=`), never in
  the database (CLOUDFLARE.md §6); putting a token into an unsealed database would be weaker
  than that, and GitHub items are sealed-only for the same reason. Unsealed brokers (with or
  without organisations) keep the file path unchanged; the page says "Cloudflare from the web
  needs a sealed broker" and links to CLOUDFLARE.md §8, as the GitHub page does.
- **Where it lives: the existing catalogue object `personal/dns-cdn/proxy`** (kind
  `cloudflare-proxy`, its deterministic ID derived from the owner handle as at the cut-over),
  with its `cf-proxy` bucket in the personal organisation's scope. No organisation picker. Every
  part of the Cloudflare path resolves through the personal aliases (`PersonalResource(…,
  "cloudflare-proxy", "proxy")`: requests, the catalogue, the proxy's admission check,
  windows, `CFProxySet`, the snapshot directory), and ORGANISATIONS.md's delivery sequence says
  "no second CF account until service scoping and cleanup are tested". Letting the owner pick
  another organisation would mean moving all of that to organisation-scoped resources, a
  separate piece of work (owner, answer 1: personal only for now). Hosts must be admitted to
  the personal organisation to use Cloudflare, as today, and the page says so: "Cloudflare
  belongs to the personal organisation".
- **Token mode stays off** (it is off under organisations): the web never configures a minter,
  `token_ip_condition` or the minter credential.

### 2. File or web: one source at a time

- **The file wins.** When `/etc/aqmas/config.toml` has `[cloudflare] enabled = true`, the broker
  works exactly as now (file configuration, re-pinned through Settings → Configuration). The
  web shows that configuration **read-only**, with "This broker's Cloudflare configuration is
  set in its configuration file; edit the file and review the change in Settings →
  Configuration". On a sealed broker the token can still be **replaced** from the web (item 6):
  rotating a sealed proxy parent has no other route today short of a new seal import.
- **Otherwise the web-managed configuration is the source**, stored as described in item 3.
- **Switching**: from web to file, add `[cloudflare]` to the file and restart; Settings →
  Configuration shows the difference (including `Source` going from `"web"` to unset) and its
  approval pins the file's version. From file to web, remove `[cloudflare]` from the file,
  restart, approve the removal in Settings → Configuration, then Vault → Add item →
  Cloudflare (the existing `cf-proxy` bucket of the restored set gets the new token's record).
  Both are documented in CLOUDFLARE.md; neither happens implicitly.

### 3. The web configuration is stored in the configuration pin

The cut-over pins a fingerprint of the public configuration, `[cloudflare]` included; every
reviewed re-pin appends a row to `config_repins` holding the pinned configuration's JSON,
signed by the SSH CA, and the broker refuses to start if any row does not verify. That is
exactly the integrity a web-managed configuration needs, so it is reused instead of a new
table and a second signature scheme:

- `config.Cloudflare` gains one field, `Source string` with `toml:"-"` and `json:",omitempty"`:
  `""` for the file (so every existing fingerprint is unchanged), `"web"` for the web. The file
  cannot set it.
- **Effective configuration** = the file's, except that when the file has no enabled
  `[cloudflare]` and the pinned configuration's Cloudflare section has `Source = "web"`, that
  section is used. One function computes it, and every place that derives the current plan
  uses it: serve (`verifyPersonalConfig`, before `setupCloudflare`), `configOnDisk`, the seal
  modes and `seal-recover` (which refuse a mismatching configuration and must not refuse a
  web-configured store), and the offline `seal-drill` (which needs `api_base` and `account_id`
  to open the `cf-proxy` record).
- **Every web change is a re-pin**: the broker builds the candidate effective configuration,
  derives its plan, computes the same `organisations.Diff` the file review uses (pinned →
  candidate), and the owner's tap applies it with `organisations.Repin` (catalogue effects, the
  end of what was approved, the CA-signed history row) in one transaction with the web-specific
  writes. So a database writer cannot change the web configuration without the SSH CA: a
  changed row fails the pin's own hash, and a tampered pin chain stops the broker, as today.
- **Non-secret token facts** go in a new table `cf_token(singleton, set_id, revision, kind,
  token_id, digest, account_id, status, not_before, expires_on, checked_at)`, created by the
  first web action, like `ntfy_subscribe`. A store sealed with a token from the file has no row:
  the item shows "imported at sealing; no details yet" until a Replace or a Look up (item 7)
  fills it.
- **Downgrade**: a binary older than this feature decodes the pinned JSON without `Source`, so
  its fingerprint does not match and it holds everything the fingerprint covers until a
  review. It serves nothing wrong; the release notes say to remove Cloudflare (or move it to
  the file) before downgrading.

### 4. What the web may configure: a subset of the file, validated by the same rules

Editable: `account_id` (chosen at the token step, item 9), `zones`, `tunnels`, `d1_databases`
(name and id), `worker_bindings`, `protected_access_hostnames`, `protected_dns_names`,
`traefik_origin`, `traefik_plain_origins`, `email_forward_allow`, and `scopes` overrides
(`disabled`, `max_ttl_seconds`, `default_ttl_seconds`, `no_auto_approve`, `no_standing`,
`extra_deny`; `no_token_mode` is moot). Fixed: `api_base` (the production Cloudflare API; tests
pass a base through `Options`, interop binaries built with `-tags interop` read a loopback
`AQMASD_CLOUDFLARE_TEST_BASE`, as GitHub's `AQMASD_GITHUB_TEST_BASE`), snapshot directory and
retention, rate and body limits (their defaults). Not present: token sources, minter, IP
condition. The broker validates with the file's own rules (`config.Cloudflare.validate`, in a
variant for `Source = "web"` that requires no token source and refuses one) and
`cfscope.NewCatalogue` (unknown scope names and widening overrides are refused): the web can
configure nothing the file could not. The page mirrors the simple rules for immediate feedback;
the broker decides. The deny-list (§3) and every guard rail (§4) are code and stay as they
are. When `protected_access_hostnames` is empty the page proposes the approval page's own
hostname (from `public_base_url`) and warns, as the broker's start-up warning does.

### 5. The token step

- **Prefilled Cloudflare links.** Cloudflare documents API token template URLs
  (developers.cloudflare.com, "API token template URLs"): a user token at
  `https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=<JSON>&accountId=*&zoneId=all&name=…`,
  an account-owned token at `https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=<JSON>&name=…`,
  `permissionGroupKeys` a URL-encoded JSON array of `{"key","type"}`. The page builds both from
  one table (`web/src/cfperms.ts`) of CLOUDFLARE.md §8's proxy-parent permissions with their
  short keys, each checked against Cloudflare's permission reference when the table is written.
  User-token URLs drop an unknown key **silently**, so the page also shows the full checklist
  (permission, why aqmas needs it, which scopes stop working without it) and the "leave out"
  list (API Tokens, Memberships, User Details, Logs, SSL and Certificates, Zero Trust
  devices/gateway, Secrets Store, Hyperdrive, Registrar, Billing, Workers Tail, Access Service
  Tokens Write). The user token is recommended (the route tables were tested with one);
  the account token is offered with a note that some endpoints are not available to
  account-owned tokens (Cloudflare's compatibility matrix).
- **Recommended**: a client IP filter for the broker's egress address (aqmas cannot see the
  token's conditions or its own public address, so the page says so and leaves it to the
  owner), no expiry or one year, and the name the link fills in (`aqmas proxy parent, DATE`).
- **Paste and check (no tap).** The page encrypts the pasted token to a one-time broker key
  (Vault transport encryption, purpose `cf-proxy`, bound to the attempt) and clears the field.
  `POST /api/ui/cloudflare/token/check` opens it and asks Cloudflare: `GET /user/tokens/verify`,
  and when Cloudflare says the token is not a user token, `GET /accounts` then
  `GET /accounts/{id}/tokens/verify`. It answers the token's id, kind, status, `not_before`,
  `expires_on`, the digest (first 8 bytes of SHA-256, hex, as GitHub's) and the accounts it
  reaches (`GET /accounts`, id and name). **Refused** (the step cannot go on): not `active`,
  expired, not yet valid, no account reachable. The opened token stays with the attempt for
  five minutes (as GitHub's check), for discovery and for the tap that names the attempt.
- **Probes** (part of discovery, item 7): one cheap GET per permission group the scopes need
  (zones, DNS records of one zone, tunnels, Access apps, Workers scripts, Pages projects, D1,
  R2, email routing, rulesets): each answers "works" or "Cloudflare refused: the scopes X, Y
  will fail". Missing permissions are **warnings**, never refusals (the owner may want a
  smaller token). Two probes look for what the token should **not** have: `GET /user/tokens`
  and `GET /memberships` answering 200 means it holds API Tokens or Memberships permissions;
  that is shown red and going on needs an explicit tick (the proxy denies those paths to
  agents, but a stolen parent could use them).
- **Never shown back, logged, audited, put into a challenge text or pushed**: only the token
  id, kind, digest and dates are. Sentinel tests cover the database, WAL, logs, audit and every
  response.

### 6. Actions, texts and taps

Owner-only (the global owner's session, as Settings → Configuration), each its own endpoint
pair `POST /api/ui/cloudflare/{challenge,finish}`, never in a window or a batch. Before the
challenge, `POST /api/ui/cloudflare/preview` (no tap, read-only) returns what the change would
be: the normalised new configuration, the `Diff` review, the new fingerprint and a count of
the grants, rules, pending requests and open windows it would end now. The page shows that,
then asks for the challenge with the same inputs and checks the canonical text **byte for
byte** against what it showed (`checkTap`), so the owner signs exactly the shown change.

Every text is a v3 review of object `cloudflare` with `installation` and `epoch`:

| Action | `id` | Signed fields besides the v3 ones | Opens |
|---|---|---|---|
| `setup` | the new fingerprint | `pinned_sha256`, `config_sha256`, `attempt_id`, `recipient`, `token` {kind, token_id, digest, status, not_before, expires_on}, `account` {id, name}, `old` = null, `new` (the web configuration), `review` (the `Diff` JSON as a string), `token_revision` 1, `acknowledged` (the red probe ticks) | SSH CA, instant (it signs the re-pin row) |
| `configure` | the new fingerprint | `pinned_sha256`, `config_sha256`, `old`, `new`, `review` | SSH CA, instant |
| `token-replace` | the set ID | `token_revision` (old + 1), `old_token` {token_id, digest}, `token` {…}, `attempt_id`, `recipient`, `account_id` (unchanged) | nothing (sealed to the bucket's public key) |
| `token-replace` with another account | the new fingerprint | the above plus `pinned_sha256`, `config_sha256`, `old`, `new`, `review` | SSH CA, instant |
| `remove` | the new fingerprint | `pinned_sha256`, `config_sha256`, `old`, `new` = null, `review`, `old_token` | SSH CA, instant |
| `lookup` | the set ID | `account_id`, `token_revision` | the `cf-proxy` bucket, instant |

`old`/`new` are the whole web configuration in one canonical JSON form (sorted keys, lists
sorted by name), so the card can show every change as old → new; `review` is what `Repin`
applies. **Compare-and-swap**: the pin (`pinned_sha256`) and the token revision; the finish
recomputes the candidate inside the transaction, requires the same `Diff` text and fingerprint
byte for byte (as `repinTx` does), and answers 409 when the pin, the token or the file moved
meanwhile. Refused while Settings → Configuration has a review waiting (approve or restore
that first), when the file changed since the start (`configOnDisk`), and on a file-configured
broker for everything but `token-replace` and `lookup`.

Applying `setup`: `Repin` adds `personal/dns-cdn` and `personal/dns-cdn/proxy` (or restores
them, with the default policy) and pins the configuration; in the same transaction the broker
creates the set's `cf-proxy` bucket in the personal scope the way every later bucket is made
(`writableScope` then `insertBucket`: a fresh key pair wrapped to the scope's public key, the
private half wiped; no scope is opened), seals the token as the `cf-proxy` record bound to
organisation, service, set, issuer (`api_base`) and the chosen account, and writes `cf_token`.
If the restored set already has a bucket (the file-to-web switch) the record is sealed to its
public key instead. `token-replace` re-seals to the existing bucket and bumps
`cf_token.revision`. `remove` archives the service and set, deletes the bucket row and its
record and the `cf_token` row (`secure_delete` is on; the WAL is checkpointed), and leaves the
snapshot directory (pruning stops with Cloudflare; CLOUDFLARE.md says to delete it by hand if
wanted).

### 7. Discovery

The owner picks from lists instead of pasting IDs:

- **During setup and Replace it rides on the pasted token**: `POST /api/ui/cloudflare/discover
  {attempt_id, account_id}` uses the token held with the attempt (no tap: the session only
  learns about the account of a token it pasted itself).
- **Later, with the stored token, it costs one tap**: the `lookup` action opens the `cf-proxy`
  bucket for an instant (even when it is open already, so a stolen session without a passkey
  cannot list the account), and its finish returns the lists. The page keeps them in memory
  only. Audited `cf_lookup`, at most one per ten seconds. The same tap re-checks the stored token
  (verify) and fills or refreshes `cf_token` (`checked_at`, status, expiry), which is how a
  token imported at sealing gets its details.

Lists (best effort, each its own result; a refused list says which permission is missing):
zones of the account (`GET /zones?account.id=…`, paged), tunnels (`GET
/accounts/{a}/cfd_tunnel?is_deleted=false`), D1 databases, Workers scripts, Pages projects, R2
buckets and KV namespaces (the last four only feed the binding pickers). The broker returns
names and IDs only, nothing else of the answers (Pages projects carry environment variables),
validates IDs with the configuration's own rules and drops the rest with a note. Names become
configuration names through the page's suggestion (lower case; a tunnel name with characters a
configured name may not have is shown with a proposed one the owner can edit).

### 8. What a change ends

The precedent is the file re-pin: a changed `[cloudflare]` gives `personal/dns-cdn/proxy` a new
revision, and the requests, grants and standing rules bound to the old revision end. The web
uses exactly that (`Repin` with the `Diff` effects), plus one addition the brief asks for:

- **`setup`**: nothing existed; nothing ends.
- **`configure`, `remove`, `token-replace` with another account**: the set is revised
  (archived for `remove`): its pending requests expire, its grants and "approve similar" rules
  end, their bucket holds go at the reconcile right after the commit, and **open approval
  windows that include the set end** (the addition: a window opened under the old
  configuration must not keep approving under the new one). Auto-approval is policy and stays
  (cf.read comes back without a tap while the bucket is open). The preview and the card say how
  many grants, rules, requests and windows that is now.
- **`token-replace` with the same account ends nothing**: grants are approvals of scopes on an
  account under a configuration, none of which changed; only the credential the broker uses
  does. (GitHub's Replace ends grants because a token there is also the identity calls act as.)
- **`lookup`** changes nothing.

Every change ends everything bound to the set, also one that only narrows (adding a protected
hostname, disabling a scope): simple, the same as the file path, at most one tap per grant the
agents still need (owner, answer 2). The texts of `configure`, `remove` and an account-changing
`token-replace` carry a signed `ends` field that says it in words ("every Cloudflare grant,
every "approve similar" rule for Cloudflare, every pending Cloudflare request and every open
approval window that includes Cloudflare"), the card shows it above the tap, and the preview
adds how many of each there are now.

### 9. The account

The account is chosen at the token step from the accounts the token reaches. Changing it is a
`token-replace` with another account (a new token is pasted, checked and its account chosen),
because the `cf-proxy` record binds the account: the broker never re-binds a stored token to
another account without the token being pasted again. Grants end (item 8). On a file-configured
broker the account is the file's and `token-replace` checks that the new token reaches it.

### 10. No restart

After the commit the broker builds the new catalogue and proxy from the new effective
configuration and swaps them in atomically: the Cloudflare runtime (`cfState`, and the parts of
`s.cfg.Cloudflare` read at request time: account, zones, scope overrides, the `Enabled` checks
of the host catalogue and durations) moves behind one accessor that returns an immutable
snapshot. A proxied call in flight finishes on the snapshot it started with. What the proxy keeps
in memory starts fresh, as after a restart: rate-limit windows and the `tunnel-version` reads
(agents GET a tunnel configuration again before a PUT, as after a restart). The candidate was
validated and its catalogue built before the challenge, so the swap cannot fail on input; if it
fails anyway (an I/O error creating the snapshot directory), the pin has moved and Cloudflare
is held with the existing "takes effect when aqmasd restarts" state (`restartCF`), and the page
offers Settings → Setup → Restart aqmasd. `remove` swaps in "no Cloudflare". Nothing in this
feature needs a restart otherwise.

### 11. Audit and notices

Audit actions `cf_setup`, `cf_configure`, `cf_token_replace`, `cf_remove` (detail: account,
token id and digest, old → new fingerprint, the field names that changed, what ended, passkey,
nonce) next to the `config_repin` row the re-pin writes; `cf_lookup` (account, token id,
counts). Every change is announced on ntfy and to every enabled browser (`settingsNotice`) with
the client address and time: "aqmas: Cloudflare was set up for account 0123… (token id …,
digest …) on the approval page from 192.0.2.10 at 14:02. If this was not you, remove it in the
Vault, delete the token at Cloudflare and sign out everywhere."; configure names the changed
keys and what ended; Replace names old and new digests. No token value, no free text.

### 12. What a stolen session without a passkey can do

Paste a token of its own and list that token's account (harmless: nothing is stored, the
broker's own token is not used); read the configuration and the token's id, digest and dates
(as the page shows them today for file configurations); nothing else. Adding, replacing,
removing, re-pointing (account, object IDs) and widening all need the owner's passkey over a
text the page checked; listing the stored token's account needs a tap that opens its bucket.

### 12a. Expiry warnings

When Cloudflare reports an expiry for the stored token (`expires_on` from verify, kept in
`cf_token`), the broker warns as it does for GitHub tokens (owner, answer 3): from 09:00 on its
local clock, once an hour, a token that expires within ten days, or expired at most three days
ago, gets a notice on the existing paths (ntfy and Web Push: `aqmas: the Cloudflare token of
personal/dns-cdn/proxy expires in 4 days (4 Dec 2026): make a new one and Replace it in the
Vault`), at most once a local day, the day kept in `cf_token`. No expiry reported: no notice.

### 13. Where it is on the page

Vault → Add item → **Cloudflare** (also `#/vault/new-cloudflare`, from the Vault's empty pane
and from search while no Cloudflare item exists, and from `aqmas cf`'s "not enabled" message):
1. what it is (one parent token, never on a host, every call checked against a grant and the
   guard rails, sealed in the personal organisation); 2. make the token (links, checklist, IP
   filter); 3. paste and check; 4. the account; 5. what agents may name (zones, tunnels, D1
   from the lists, each with its configuration name); 6. guard rails and Worker/Pages bindings;
   7. scope limits (narrowing only, defaults shown); 8. review and one tap. The Vault item
   `personal/dns-cdn/proxy` then shows the token's facts, the configuration (read-only in file
   mode, with the reason) and **Configure…**, **Look up in Cloudflare (one tap)**,
   **Replace the token…**, **Remove Cloudflare…**. The web mock serves all of it.

## Not doing (this round)

A Cloudflare item in another organisation, or several accounts (answer 1); token mode
and the minter from the web; editing `api_base`, snapshot settings or rate limits from the web;
checking the token's client IP filter (Cloudflare does not show it to the token itself);
an `aqmas` CLI or MCP command for
any of this (the owner does it on the page); turning a file configuration into a web one in
one step (item 2 documents the two-step path).

## Owner's answers (2026-12-03)

1. **Personal organisation only for now**: fine. The page says "Cloudflare belongs to the
   personal organisation"; this record keeps the reason (item 1).
2. **Keep it simple**: every Cloudflare configuration change ends all Cloudflare grants,
   standing rules, pending requests and windows that include the set, as the file re-pin does;
   the review text must say plainly what will end before the tap (item 8, the signed `ends`).
3. **Expiry warnings: yes**, like GitHub's, ten days ahead, through the existing notice paths,
   only when Cloudflare reports an expiry (item 12a).
4. **Keep Replace token on a file-configured sealed broker** (item 2).

The questions as they were asked:

1. **The organisation.** The brief says "for the chosen organisation". This design keeps
   Cloudflare in the personal organisation (`personal/dns-cdn/proxy`), the only place the agent
   path resolves it today. Is that acceptable for now, with organisation-scoped Cloudflare (a
   host admitted to `acme` using `acme`'s Cloudflare item) as a later piece of work?
2. **Narrowing-only changes.** Should a change that only narrows (adds protected hostnames or
   deny entries, disables a scope, lowers a TTL, removes an allowed binding or a zone) keep the
   grants of the scopes it does not touch, instead of ending every Cloudflare grant as the file
   re-pin does? It saves taps on a project day but adds a classification of every key.
3. **Expiry notices.** GitHub warns ten days before a token expires. Cloudflare tokens usually
   have no expiry; add the same notice for one that has (small), or leave it?
4. **Token Replace on a file-configured sealed broker** (item 2): allowed in this design,
   because it is the only rotation path short of a new seal import. Keep it?
