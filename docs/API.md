# aqmas API contract (milestone 1 as built; milestone 2 Cloudflare contract in section 5)

All bodies are JSON (`Content-Type: application/json`), timestamps RFC 3339 UTC, IDs are
opaque ASCII strings (ULID). Go types live in `internal/api` and are the source of truth; the
web UI mirrors them in `web/src/types.ts`. This file describes them.

Errors: non-2xx with `api.Error` `{"error": "<code>", "message": "<human text>"}`. Codes
(`api.Err*`): `bad_request` (400), `unauthenticated` (401), `forbidden` (403), `not_found`
(404), `conflict` (409: already decided, challenge already used, state changed),
`expired` (410), `locked` (423: a sealed bucket is closed, [Buckets](#buckets)),
`rate_limited` (429), `denied`, `internal` (500), `config_review` (409: what was asked for, an
SSH target or Cloudflare, is held until the owner reviews a configuration change; see
[Configuration change review](#configuration-change-review); the CLI exits 3),
`command_unreadable` (400, 0.18.0: the static analysis refused an exec command before the
owner was asked; see [Exec](#exec-command-bound-ssh); the CLI exits 2).

`not_admitted` (404) replaces `not_found` on the agent API for one case only: the calling
host is enrolled but has no active admission to any organisation (the owner admits it under
the organisation's Hosts, or together with the enrolment approval). It describes the
caller's own state. It is sent, for every "not found" answer to that host alike, on the
routes that depend on admission: requests, grants, `ssh-ca`, `ssh-target`, bastion and setup
requests, the Cloudflare catalogue, snapshots and proxy, env sets and signing. So it does
not reveal whether the thing asked for exists. Organisation requests
([Organisation requests](#organisation-requests-a-host-asks-for-an-organisation-0140)) do not
depend on admission: an unadmitted host uses them to ask for one. Routes that do not depend
on admission are unchanged: enrolment, and the release routes (`/v1/releases/...`, whose missing asset is a
plain 404 for any enrolled host). A host that is admitted somewhere and asks for something
it cannot see still gets `not_found`, indistinguishable from a missing object.
The status is 404 so that clients older than the code behave as before and print it.

Statuses (`api.Status*`): `pending`, `approved`, `denied`, `expired`, `revoked`, `cancelled`.

The short **Ref** of an item is the last 6 characters of its id, upper-cased. The UI shows it
on every card and the CLI prints it with every request and enrollment, so the owner can match
a card to the terminal that asked (an agent relays `approve_url`, so a highlighted card alone
proves nothing).

**Plain text** (decision `261224-203937-01`). Text that a host writes and a person or another
agent reads (a reason, an enrolment note, a requester field, a workload label, the text of an
issue to file, a description a host proposes) is plain text: valid UTF-8 without

- control characters (C0, DEL, C1; a line feed and a tab only where the field says lines are
  allowed),
- Unicode format characters (general category Cf: zero-width space, joiner and non-joiner,
  left-to-right and right-to-left marks, every direction embedding, override and isolate, the
  soft hyphen, the word joiner, the byte order mark, interlinear annotation and tag
  characters),
- private-use characters, the line and paragraph separators (U+2028, U+2029),
- variation selectors (U+FE00..U+FE0F, U+E0100..U+E01EF, the Mongolian ones) and the
  characters that draw nothing (U+034F, U+115F, U+1160, U+17B4, U+17B5, U+3164, U+FFA0).

Letters of any script, combining accents and emoji that need none of the above are plain. An
emoji written with a joiner or a variation selector (U+200D, U+FE0F) is not: send the text
without it. One list (`internal/plaintext`; the page's `visibleText` marks every character on
it and, since the page only shows, may mark others too, such as blank characters that are not
the space; `test/vectors/plaintext.json` holds the cases both are checked against) is used
three ways:

- **Refused at input.** The answer is 400 `bad_request`, and its message ends with the first
  such character and where it is, in ASCII: `...; character 9 is U+200D (zero width joiner,
  part of some emoji): only one line without control, format or invisible characters is
  accepted; send the text without it`. Nothing is stored. A CLI of any version prints the
  message; a current one refuses such a `--why` itself, in the same words, for SSH,
  Cloudflare, bastion and exec requests (the commands that already checked it).
- **Written out where a record is kept.** Text that can no longer be refused (a path, a name
  or a hostname of a call that was already forwarded or refused) goes into its audit row on
  one line with each such character as `⟨U+XXXX⟩`, a line feed included. The page shows text
  already stored the same way.
- **Replaced where the text is one short line.** A notice (ntfy, browser push) has a space
  for it (dropped in a browser push), and the CLI prints `?` for it in everything it prints
  that the broker or an upstream sent. The CLI never refuses what a broker sends for this.

Text the owner types where its own rule is given (a refusal reason, a passkey nickname, a
description the owner writes or edits) and the text of an exec command and of a configuration
proposal keep those rules. The owner's fields that go through the broker's shared filter (a
secret's note and link, a browser's label, the ntfy topic and a Forgejo address) follow this
list.

## 1. Agent API (`https://<bastion>:8443`)

TLS 1.3. The server presents **leaf + internal CA**; the leaf has the `serverAuth` EKU only
(SANs from `tls_sans`). Host client certificates are issued by the same CA with `clientAuth`
only, and aqmasd refuses its own server certificate as a client identity. The CLI pins the
CA: pin = `sha256:<hex of SHA-256 over the CA certificate DER>`, printed on the bastion by
`aqmasd tls-fingerprint` (the same as `openssl x509 -noout -fingerprint -sha256`, colons
allowed). It verifies the chain to the pin, the server name (e.g. IP SAN `192.0.2.10`) and the
`serverAuth` EKU. Because the CA (not the leaf) is pinned, renewing the leaf does not break
enrolled hosts.

The client certificate identifies the **host**: its CommonName is the enrolled host name.
Requests are attributed to that host. Only `/v1/enroll` and `/v1/enroll/{id}` work without a
client certificate; every other endpoint returns 401 without one.

Long-polls: `?wait=25s` (or `?wait=25`), capped at 25 s. `poll_after_ms` says how long to wait
before the next poll when an answer comes back early.

### GET /v2/catalogue  (discovery)

What the calling host may ask for, for `aqmas ls`, `aqmas targets` and the MCP listing
tools. It lists the credential sets and SSH targets of the organisations that **admit this
host and have "Hosts may list what they can ask for" on** (the `discovery` field of the
organisation's policy, off by default; section 3, "Organisations"). Every other
organisation contributes nothing: one with listing off cannot be told from one that does not
exist, and the paths of its sets keep answering the uniform `not_found`. A host with no
active admission gets `not_admitted` (404), as everywhere. Before organisations are active
the route answers `not_found`.

    {"discovery": true,
     "credentials": [
       {"path": "acme/infra/tailnet-api-key", "kind": "secret", "title": "Tailnet API key",
        "env": "TAILNET_API_KEY", "note": "...", "url": "https://...", "approval": "owner",
        "use": "aqmas run acme/infra/tailnet-api-key --why \"...\" -- COMMAND"},
       {"path": "acme/billing/staging-env", "kind": "env-set", "title": "Staging env",
        "names": ["APP_SECRET", "DATABASE_URL"], "approval": "owner", "use": "...",
        "file_delivery": {"quote": ["DATABASE_URL"], "process": [], "unknown": []}},
       {"path": "acme/releases/firmware-key", "kind": "signer", "title": "Firmware key",
        "scheme": "ed25519", "approval": "owner", "use": "aqmas sign ..."},
       {"path": "acme/forge/deploy-key", "kind": "ssh-key", "title": "Deploy key",
        "scheme": "ssh-ed25519", "public_key": "ssh-ed25519 AAAA... aqmas:acme/forge/deploy-key",
        "approval": "owner", "use": "aqmas ssh-agent acme/forge/deploy-key --why \"...\" -- COMMAND ..."},
       {"path": "personal/dns-cdn/proxy", "kind": "cloudflare-proxy", "title": "...",
        "approval": "per-scope", "use": "aqmas cf scopes"}],
     "targets": [
       {"name": "web-1", "path": "personal/fleet/web-1", "aliases": [], "address": "192.0.2.61",
        "port": 22, "users": ["alice"], "max_seconds": 0, "approval": "owner-or-standing",
        "use": "aqmas ssh alice@web-1 --why \"...\""},
       {"name": "forge", "path": "personal/fleet/forge", "aliases": [], "address": "192.0.2.50",
        "port": 2222, "users": ["git"], "max_seconds": 3600, "not_address_bound": true,
        "approval": "owner", "use": "aqmas ssh git@forge --why \"...\""}]}

`discovery` is false, and both lists empty, when no organisation that admits the host
allows listing. Names only: an env set's key names, a secret's variable name, a signer's
scheme, an SSH key's type and public `authorized_keys` line (`public_key`; `handout` is
present and true when the owner allows `aqmas ssh-key` for it), a target's address, port and
login users. No value, no private key, nothing about other hosts. An item in the Vault's
bin is not listed and its path answers `not_found`, exactly like a path that never existed. A set with nothing stored yet is left out, and `discovery` is true with empty
lists when listing is on but there is nothing to list. `approval` is `owner` (a passkey tap for
every request, unless a "don't ask again" rule the owner made covers it), `owner-or-standing`
(SSH: a tap unless an auto-approval the owner made covers this host, target and user;
high-risk targets are `owner`) or `per-scope` (Cloudflare: see `aqmas cf scopes`). A target
with `not_address_bound: true` (config `source_address = false`) gets certificates without
`source-address`; it is always `owner`, and `aqmas targets` says so in its APPROVAL column.
An env set or a secret also has `file_delivery` (0.15.0): what `aqmas checkout --file` can
do with its current revision, by key name ("Checkout files" under "Env sets"; absent from an
earlier broker). The listing is not audited; what a host then asks for is.

### POST /v1/enroll  (no client cert)
`EnrollRequest {hostname, class?, csr_pem, ssh_host_key_fingerprints[]?, note?, poll_token}` ->
`201 EnrollResponse {id, status:"pending", approve_url, poll_after_ms}`.

- `hostname`: `[a-z0-9][a-z0-9-]{0,62}`. CSR key: ECDSA P-256 or Ed25519. Only the CSR's key
  and signature are used: its subject and extensions are ignored (the CLI writes the host name
  as the CommonName, the broker does not compare it), and the certificate's CommonName is
  always the approved `hostname`.
- `ssh_host_key_fingerprints`: `SHA256:...` of the host's `/etc/ssh/ssh_host_*_key.pub`
  (best effort; self-reported, anyone can copy them with `ssh-keyscan`: display only).
- `poll_token`: 32-128 random characters the enrolling host keeps. Only polls presenting it
  see the enrollment (below), so someone who learns the id from the approve link or the push
  notification cannot collect the once-only certificate first. The CLI also prints the CSR
  key fingerprint (`client key: SHA256:<hex>`), which the card shows as "Client key".
- `note`: at most 500 bytes of plain text (above; line feeds and tabs allowed).
- `class`: `agent` (default) or `owner-device` (CLI `--owner-device`). The server stores
  the passkey-approved class with the enrollment, never trusting a class on an access request.
- If a host of that name is enrolled, approving the enrollment **replaces** it (old client
  certificate revoked at once, its pending requests expired); the card shows risk `high`.
- Limits (429 `rate_limited`): 20 pending enrollments in total, and 3 per source. A source
  is an IPv4 address or the /64 of an IPv6 address. Its 3 are the enrollments that wait, or
  that were made in the last hour and denied or left to expire: denying one does not make room
  for another from the same source before the hour is over; approved ones do not count. The
  limits are checked before the body is read, and an attempt they refuse writes nothing. They
  do not bound a party with many addresses: seven sources can hold all 20 places until the
  owner denies them or they expire. Undecided enrollments expire after
  `ttl.enrollment_expiry_seconds` (1 h).

### GET /v1/enroll/{id}  (no client cert; long-poll; header `X-Aqmas-Enroll-Token: <poll_token>`)
404 without the right token; 429 `rate_limited` beyond 4 polls of one enrollment at once. ->
`EnrollStatus {id, status: pending|approved|denied|expired, client_cert_pem?, ca_cert_pem?}`.
The certificate is returned once; afterwards `status` stays `approved` without it. The CLI
refuses a certificate whose key is not the CSR's or whose CN is not the requested name, and
checks it against `ca_cert_pem`.

### POST /v1/requests
`AccessRequest {kind, ssh?: SSHRequest, reason, ttl_seconds, requester: Requester}` ->
`201 RequestCreated {id, status, approve_url, poll_after_ms, expires_at}`.

- `kind`: `"ssh"` (M1), `"cloudflare"` (M2, section 5) or `"exec"` (one bound command, "Exec" at the end).
- `SSHRequest {target_host, login_user, public_key}`: `target_host` is a configured name, alias
  or address, optionally `host:port` (`[IPv6]:port`). The server filters by port and login user;
  an ambiguous selector is a 400 listing the candidates. The request records the original
  selector and snapshots the resolved endpoint and principal. `public_key` is an Ed25519 key in
  authorized_keys format (ephemeral, generated per request by the CLI).
- `Requester {tool, session_id?, cwd?, pid?, user}`: self-reported (`tool` = `claude-code` /
  `opencode` / `owner-cli` / `other`); **untrusted, display only**. `session_id` at most 128
  bytes, `cwd` 1024 (`api.Max*Bytes`; the CLI truncates on a UTF-8 boundary). Each is one
  line of plain text (above); the CLI sends its user name, session ID and working directory
  with any other character already written as `⟨U+XXXX⟩`, so that a directory name cannot
  make every request from it fail.
- `reason`: at most 500 **bytes** of plain text (above; line feeds and tabs allowed here, one
  line in every other kind of request); **untrusted, display only**.
- `ttl_seconds`: clamped to `[ttl.min_seconds, min(ttl.max_seconds, target max_ttl_seconds)]`
  (defaults 60 s .. 8 h; 0 means `ttl.default_seconds`, 30 min). A target with
  `source_address = false` has a `max_ttl_seconds` of at most 3600 (3600 when unset); before
  the organisations cutover a request for such a target is refused with 409. The clamped value is the
  card's `ttl_max`: the owner may shorten, never lengthen.
- `status` is already `approved` when a standing approval matched (same host **connecting from
  the same address** as the request the owner approved, same target and login user, TTL within
  the rule's maximum); the CLI then fetches the grant at once.
- At most 5 pending requests per host (429 `rate_limited`). Undecided requests expire after
  `ttl.pending_expiry_seconds` (10 min). Requests from a revoked or replaced host cannot be
  approved and are expired on revoke.
- At most 120 requests an hour from one host that wait for the owner (429 `rate_limited`),
  whatever became of them, counted over SSH, exec, Cloudflare and bastion requests together:
  each one notifies the owner, and a withdrawn request frees its pending slot at once. A
  request approved as it is made (a standing approval, an exec template or rule, an automatic
  Cloudflare scope) is not counted and never refused by this limit.
- `approve_url` = `<public_base_url>/#r=<id>` (the UI scrolls to and highlights that card).

### GET /v1/requests/{id}  (long-poll)
Only the requesting host may read its own requests (others get 404).
-> `RequestStatus {id, kind, status, decided_at?, decision_note?, grant?: Grant}`;
`Grant {id, kind, not_before, not_after, ssh?: SSHGrant}`;
`SSHGrant {certificate, principals[], target_host, target_address, target_port, login_user,
known_hosts_line?}`. `known_hosts_line` is sent whenever the target has `host_key` in the
config (aqmasd warns at start for targets without one: pin them all).

### POST /v1/requests/{id}/cancel
Requesting host only (others 404). Withdraws a pending request -> `RequestStatus` with status
`cancelled`; 409 if already decided, 410 if expired. `aqmas` calls it on Ctrl-C.

### GET /v1/grants?active=1
-> `GrantList {grants: [GrantSummary]}` for the calling host (no certificates, no
`requesting_host`).

### GET /v1/ssh-target

The mTLS `GET /v1/ssh-target?target=SELECTOR&user=USER` returns
`{name,address,port,max_seconds,exec?}` for cache lookup; `max_seconds` is the host-class SSH maximum.
`exec: true` when the target runs bound commands (an `exec_helper` on a cut-over broker); the
deprecated MCP tool `aqmas_ssh_exec` refuses such a target.

### GET /v1/ssh-ca

-> `SSHCA {public_key, fingerprint}`: the SSH user CA (authorized_keys format, `SHA256:...`).
The CLI checks every new grant's certificate signature against it. It reads the key before
it makes the request (`aqmas ssh`, `aqmas cert`, `aqmas exec`, a bastion session) and makes
no request when the key cannot be had or read, so no certificate is kept unchecked and a
failure costs the owner no tap.

### The SSH certificate

| field | value |
|---|---|
| type | user certificate for the request's ephemeral Ed25519 key |
| principals | `["<login_user>@<target>"]`, or the target's `principal` (Forgejo) |
| validity | `approved_at - 1 min` .. `approved_at + ttl` |
| critical options | `source-address` = the requesting host's address as seen on the mTLS connection, as a single-host CIDR (`192.0.2.50/32`); **none** for a target with `source_address = false` |
| extensions | `permit-pty`, `permit-port-forwarding` (no agent or X11 forwarding, no user rc) |
| key id | `aqmas:<grant id>:<requesting host>:<target>` |
| serial | the grant's row id |

**Certificate profile.** The two forms have names, which the owner signs as `cert_profile`
(section 2, canonical v2):

| `cert_profile` | target | certificate |
|---|---|---|
| `source-address;permit-pty;permit-port-forwarding` | default (`source_address` unset or `true`) | as in the table above; usable only from the requesting host's address |
| `no-source-address;permit-pty;permit-port-forwarding` | `source_address = false` ([HOSTS.md](HOSTS.md)) | no critical option: a copy works from any address until it expires |

The per-target config key `source_address` (boolean, default `true`) exists for SSH servers
that refuse a certificate carrying `source-address` (x/crypto `CertChecker.CheckCert` without
`SupportedCriticalOptions`, e.g. stock Forgejo). With `false`:

- `max_ttl_seconds` above 3600 is a start-up error; unset means 3600. A signed `ttl_seconds`
  above 3600 is refused by both parsers.
- The request is `risk: high`: no standing approval (`offers_standing` is false and a
  standing choice is 400), no batch, no approval window.
- aqmasd issues the certificate only when the signed `cert_profile` is the profile of the
  target as configured at that moment (409 otherwise), and never on a v1 canonical, which has
  no `cert_profile`. The approval's audit entry ends its grant details with
  `certificate NOT bound to the source address`.
- The page shows a warning on the card and in the confirmation, both drawn from
  `cert_profile` (the card's from `scoped_facts`, the confirmation's from the signed text).
- Bastion sessions (section on bastion access) have their own profiles and always carry
  `source-address`; `[bastion]` has no such key.

## 2. Web API for the approval UI (`http://127.0.0.1:8080`, behind cloudflared + Access)

Static UI: `web/dist` embedded in aqmasd and served at `/` (`index.html` `no-store`, hashed
assets immutable; extension-less paths get `index.html`). CSP: `default-src 'self';
script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self';
worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self';
frame-ancestors 'none'` (no inline script or style). `/sw.js` (the service worker for Web Push,
[NOTIFICATIONS.md](NOTIFICATIONS.md)) and `/icon.svg` are unhashed and served `no-cache`.

**Guards on `/api/`:** every POST needs `X-Aqmas: 1` and `Content-Type: application/json`; a
present `Origin` must equal `public_base_url`; a present `Sec-Fetch-Site` must be
`same-origin` or `none`. When `access.team_domain` and `access.aud` are set, every request
needs a valid `Cf-Access-Jwt-Assertion` for that app (and `access.owner_email`, if set, must
match); sessions are bound to the Access `sub`. With Access off aqmasd logs a loud warning.

**Session:** cookie `__Host-aqmas_session` (HttpOnly, Secure, SameSite=Strict, Path=/, 8 h);
only its SHA-256 is stored. WebAuthn: RP ID = host of `public_base_url`, origin =
`public_base_url`, user verification required, discoverable credentials; WebAuthn session state
lives on the server, keyed by `challenge_id` (no state in cookies).

| endpoint | body | response |
|---|---|---|
| `GET /api/ui/session` (no session needed) | | `UISession {authenticated, owner: {name, passkeys}}` |
| `POST /api/ui/login/begin` | `{}` | `CeremonyBegin {challenge_id, public_key}`; 409 `conflict` when no passkey exists yet (UI shows the enroll-code form) |
| `POST /api/ui/login/finish` | `LoginFinish {challenge_id, assertion}` | `OK {ok}` + session cookie |
| `POST /api/ui/logout` | `{}` | `OK`; ends the calling session only |
| `POST /api/ui/logout/all` | `{}` | `{ok, sessions}`: "Sign out everywhere" (below); `sessions` is how many ended |
| `POST /api/ui/passkeys/register/begin` | `RegisterBegin`: first passkey `{enroll_code}`; later ones (session) `{challenge_id, assertion}` for a signed `passkey add` | `CeremonyBegin` (creation options; `residentKey` and UV required, `credProps` requested) |
| `POST /api/ui/passkeys/register/finish` | `RegisterFinish {challenge_id, credential, name?}` (`name` = nickname) | `RegisterResult {ok, passkey: PasskeyInfo}` |
| `POST /api/ui/passkeys/challenge` | `{action: "add", nickname?}` | `ChallengeResponse` (object `passkey`, id `new`, `new_nickname` = the nickname) |
| `POST /api/ui/passkeys/{id}/challenge` | `{action: "rename", nickname}` or `{action: "remove"}` | `ChallengeResponse` (object `passkey`, id `{id}`) |
| `POST /api/ui/passkeys/{id}/rename`, `.../remove` | `DecideRequest` | `PasskeyChange {ok, id, action, nickname, signed_out}` |
| `GET /api/ui/state` | | `UIState {owner, pending: [PendingItem], standing: [StandingApproval], grants: [GrantSummary], recent: [AuditEntry], passkeys: [PasskeyInfo]}` |
| `GET /api/ui/hosts` | session | Array of `{id,name,class,address,enrolled_at,not_before,not_after,last_request_at,revoked_at}`; `id` is the enrollment ID; absent times are null |
| `GET /api/ui/help` | session | `{agent_api_url,cli_download_base_url,cli_download_source,release_version?,cli_sha256?,cli_sha256_sources?,ca_pin,owner_max_seconds}`; no secrets, no inferred URLs from request headers. `cli_download_base_url` (no trailing slash) is the configured `cli_download_base_url`, else the public GitHub release of the running version derived from `[updates.github] api` (`https://github.com/OWNER/NAME/releases/download/vVERSION`), else `""`; `cli_download_source` says which: `config`, `github` or `""`. `release_version` is the running release (absent for a development build). `cli_sha256` maps `aqmas-darwin-arm64`, `aqmas-darwin-amd64`, `aqmas-linux-amd64`, `aqmas-linux-arm64` and `aqmas-linux-arm` to the SHA-256 in the verified record of the installed release (the one `GET /v1/releases/latest` serves); it is absent unless that record exists, is valid and names the running version and commit, and `cli_sha256_sources` (1 or 2) is how many published sources agreed on it (1: the hashes are GitHub's own as recorded then). `aqmas-darwin-amd64` and `aqmas-linux-arm` are present only when the record holds them (a record made before that build existed, or by an installer that did not know it, does not). No GitHub address is derived when `[updates.github] token_file` is set (a private repository). The Help page puts these hashes into its one install-and-enroll command (a `case` on `uname -s`/`uname -m` selects the build and its hash), so a new machine checks its download against what the broker verified; a build without a hash falls back, for that build alone, to the checksum file published beside the download (`SHA256SUMS`, `SHA256SUMS.extra` for `aqmas-darwin-amd64`, or `SHA256SUMS.more` for `aqmas-linux-arm`) and the page says so |
| `POST /api/ui/hosts/{id}/challenge` / `revoke` | `{action:"revoke"}` / `DecideRequest` | `ChallengeResponse` / `RevokeResult`; expires pending requests, revokes the host and standing/CF access, audits `host_revoke` |
| `GET /api/ui/requests/{id}`, `GET /api/ui/enrollments/{id}` | | `PendingItem` plus `status` |
| `POST /api/ui/requests/{id}/challenge` | `ChallengeRequest {action: approve\|deny, ttl_seconds?, standing_hours?}` | `ChallengeResponse {challenge_id, canonical, public_key, open?}` (`open`: [Buckets](#buckets)) |
| `POST /api/ui/requests/{id}/decide` | `DecideRequest {challenge_id, assertion, open?}` | `RequestStatus` **without** `grant` (browsers never get certificates) |
| `POST /api/ui/enrollments/{id}/challenge` / `decide` | `{action: approve\|deny, plan?}` / `DecideRequest` | `ChallengeResponse` / `EnrollStatus` without the certificate. With `plan` (approve only; 0.20.0): the host joins **and** is admitted to an organisation in one signature. `plan` is the `org_host` admit `CatalogueChange` without `host`: `{owner_id, organisation, result_revision: 1, auto_access, admitted_services}`, exactly as the catalogue gives it now (Go's field order). The text is then canonical v2: the enrolment's keys plus `plan`. The broker checks the plan at the challenge and again when it applies; in that transaction it creates the host, fills it in from the catalogue, and applies the admission as the catalogue's own `org_host` admit (audited `enroll_approve` and `org_host_admit`, the host's organisation requests resolved). An organisation that changed meanwhile is `409` and neither happens. Without `plan`, the text is the v1 approval it always was (decision `261210-160000-01`) |
| `POST /api/ui/standing/{id}/challenge` / `revoke` | `{action: "revoke"}` / `DecideRequest` | `ChallengeResponse` / `RevokeResult {ok, id, status}` |
| `POST /api/ui/grants/{id}/challenge` / `revoke` | `{action: "revoke"}` / `DecideRequest` | `ChallengeResponse` / `RevokeResult` |

`public_key` is always the **bare** WebAuthn options object (the UI also accepts
`{publicKey: ...}`). `assertion` / `credential` are the browser's PublicKeyCredential JSON
(binary fields unpadded base64url; `userHandle` omitted when absent).

- `PendingItem {id, kind: ssh|exec|cloudflare|bastion|setup|enrollment, created_at, expires_at, requesting_host,
  requesting_address, requester, reason, ssh?: {target_host, login_user, key_fingerprint},
  enrollment?: {csr_fingerprint, ssh_host_key_fingerprints[], replaces_existing}, ttl_requested,
  ttl_max, risk: normal|high, similar_recent, status?}`. For enrollments `requesting_host` is
  the proposed name, `reason` the enroll note, the TTL fields 0, and `risk` `high` when it
  replaces a host. `similar_recent` counts the host's requests for the same target and user in
  the last 7 days. Kind `exec` carries `exec` ("Exec", Web API), `cloudflare` carries
  `cloudflare` (below), `bastion` and `setup` their own objects (BASTION-ACCESS.md). Env
  releases, signing and SSH key requests, env proposals and GitHub requests are not
  `PendingItem`s: they come from the Vault and env views (`/api/ui/seal/vault`,
  `/api/ui/seal/env`).
- `GrantSummary` in `UIState.grants` carries `requesting_host` (active grants, newest first)
  and, for an SSH certificate without the source-address option (a target with
  `source_address = false`, read from the certificate), `not_address_bound: true`.
- `PasskeyInfo {id, nickname, authenticator, icon, aaguid, transports[], backup_eligible,
  backup_state, sign_count, created_at, last_used_at?, current}`: `id` is the hex of the first
  16 bytes of SHA-256(credential ID); `authenticator`/`icon` come from the AAGUID via an
  embedded copy of the community passkey-authenticator-aaguids list (`internal/server/aaguid`;
  "Unknown authenticator" for all-zero or unlisted AAGUIDs: with `none` attestation the AAGUID
  is the authenticator's unverified claim, display only); `backup_eligible` = a synced passkey,
  otherwise device-bound; `current` = the passkey this session signed in with. `last_used_at`
  and `sign_count` update on every assertion (sign-in and signed actions).
- **Nicknames** (`internal/server/nickname`): runs of any Unicode space become one space,
  trimmed; 1-64 UTF-8 bytes; control, format (bidi, zero-width), private-use, separator and
  combining characters refused; unique ignoring case (409 `conflict` for a taken name). A
  nickname chosen when adding a passkey is **signed** with the add action (`new_nickname`) and
  register/finish uses exactly it (a different `name` there is 400); `name` at register/finish
  only names the first, enroll-code passkey. Without a chosen nickname the server uses the
  authenticator's name ("Bitwarden"), or "Passkey N" when unknown, made unique with " 2",
  " 3"... Look-alike letters from other scripts are not detected: the UI warns about non-ASCII
  nicknames and shows the passkey's short id (last 6 hex digits, upper case) on its tile and
  in every rename/remove confirmation. Migration 3 (Go, `fixPasskeyNames`) gives existing
  passkeys valid unique names: valid names are kept, the rest become "Passkey N" (N = the
  position in registration order, or the next free number).
- **Passkey rename/remove** are signed actions like approvals. The endpoint's verb must equal
  the signed `action` (400 otherwise), the challenge is bound to the passkey's id, and on apply
  the passkey must still have the signed `nickname` (409 otherwise). Removing the **last**
  passkey is refused (409) both when the challenge is asked for and inside the apply
  transaction. Removing a passkey ends every web session that signed in with it; when that is
  the calling session, `signed_out` is true and the cookie is cleared. Each change is audited
  (`passkey_register`, `passkey_rename`, `passkey_remove`, object `passkey:<id>`) and pushed
  to ntfy, as is every new passkey.
- **TTL choice:** `ttl_seconds` above the card's `ttl_max` or below `ttl.min_seconds` is
  **rejected with 400**, never clamped (a clamped value in `canonical` would differ from the
  owner's choice). `standing_hours` above the host-class policy -> 400. For owner devices
  `ttl.owner_max_seconds` (86400) replaces the general SSH max, and `ttl.owner_max_standing_hours`
  replaces `ttl.max_standing_hours`. CF scope TTLs and standing prohibitions are unchanged.
  Both are used as written (owner devices: 720 hours unless set; issue #23, decision
  `261217-120000-01`). The kinds of "don't ask again" without a limit of their own (SSH keys,
  signing keys, env sets and secrets, GitHub, Forgejo, Linear, tree reads) have
  `ttl.rule_max_hours` (24 unless set, 1 to 720; every one of them follows it above 24 hours
  since 0.25.0, decision `261217-163555-01`; tree reads stay within the host
  class's standing hours too); signing rules approve at most
  `ttl.signing_rule_per_hour` signatures an hour (30 unless set, 1 to 1000); policy automatic
  approvals stay on for `ttl.auto_approval_hours` after a tap (24 unless set, 1 to 720). The
  three are left out of the configuration's pinned form while unset; setting one is a
  configuration change the owner reviews, like any `[ttl]` change. Each check where a rule is
  made, and the store, reads its kind's setting.
  A standing approval auto-approves later requests from the same host for the same
  target and login user, from the same address, up to its TTL, until it expires or is
  revoked; revoking a grant also revokes the standing approval created with it and the one
  that auto-approved it. Standing approvals are refused (400) for high-risk requests: a
  `high_risk` target, a target with `source_address = false`, login user `root`, or a TTL
  above 4 h (the UI does not offer them there).
- After every decision aqmasd pushes what it **applied** to ntfy
  (`aqmas: approve ssh alice@db-1 for hosta, ttl 300s, standing 1h [ref ABC123]`), so a
  page that showed something else is noticed on the phone. The rule is named in the unit it
  was signed in: `standing 1h` (`standing_hours`), `standing 3600s` (`standing_seconds`),
  `standing INDEFINITE`; `standing 0h` means the approval made no rule. A grant until revoked
  reads `ttl INDEFINITE`. These fields and the Ref are never cut; text whose length the
  requester chose (Cloudflare scope parameters, a command) follows after `: ` and is what is
  shortened (NOTIFICATIONS.md "After a decision: what was applied").
- **Sign out everywhere** (`POST /api/ui/logout/all`, Settings → Sessions; decision
  `261224-202043-01`): ends every web session, the calling one included (its cookie is
  cleared), and with them every approval window, what the sessions staged for the Vault and
  their env drafts. It needs a session and the usual POST guards, no passkey tap: it only takes
  access away, and an owner without a session gets one by signing in. Passkeys, hosts, grants,
  rules, open buckets and notification channels are not touched. Audited `logout_all` (object
  the passkey of the calling session, detail `sessions=N`) and announced on ntfy and to every
  enabled browser with where it came from. It works in every mode `logout` works in. The
  notices that say "sign out everywhere" mean this.

### Notifications (Settings → Notifications)

Session only, no passkey tap (decision `docs/decisions/261130-105500-02-push-subscribe-no-tap.md`),
except showing the ntfy topic URL and changing the address phones subscribe at, each a tap of
its own (below); the usual POST guards apply. Design and payloads: [NOTIFICATIONS.md](NOTIFICATIONS.md).

| endpoint | body | response |
|---|---|---|
| `GET /api/ui/notifications` | | `{ntfy: {configured, host, source, subscribe_at, subscribe_revision}, push: {available, vapid_public_key, max_subscriptions, subscriptions: [PushSubscription]}, apple: {available, channel, max_devices, devices: [AppleDevice]}}` (`apple` below) |
| `POST /api/ui/notifications/push/subscribe` | `{endpoint, keys: {p256dh, auth}, label, replaces?}` (a `PushSubscription.toJSON()` plus a label; other fields are ignored) | `{id, created}`. A re-registration (`created` false, not announced): the same endpoint again (keys and label updated), or a new endpoint with `replaces` = this browser's previous endpoint URL (the entry keeps its id and label). Anything else is a new browser: 429 `rate_limited` beyond 5 additions or removals per 10 minutes |
| `POST /api/ui/notifications/push/{id}/remove` | `{}` | `OK`; 404 when unknown; 429 as above |
| `POST /api/ui/notifications/push/{id}/test` | `{}` | `{ok, status}` (the push service's HTTP status); 502 `push_failed` when the service refused (the message names its answer), 410 `expired` when it no longer knows the subscription (removed), 429 `rate_limited` within 5 s of the last push test (to any browser) |
| `POST /api/ui/notifications/ntfy/test` | `{}` | `OK`; 409 `conflict` without a topic, 502 `push_failed` when the ntfy server refused, 429 within 5 s |
| `POST /api/ui/notifications/ntfy/reveal/challenge` (0.15.0) | `{host}`: the `ntfy.host` the page shows | `{challenge_id, canonical, public_key}`; 409 `conflict` without a topic or when the topic's host is another; 403 for a session that is not the owner's |
| `POST /api/ui/notifications/ntfy/reveal/finish` (0.15.0) | `{challenge_id, assertion}` | `{topic_url, host}` (`Cache-Control: no-store`); 409 when the topic changed since the challenge |
| `POST /api/ui/notifications/ntfy/subscribe-at/challenge` (0.16.0) | `{old, new, revision}`: the `ntfy.subscribe_at` and `ntfy.subscribe_revision` the page shows, and the address asked for (`""` clears) | `{challenge_id, canonical, public_key}`; 400 `bad_request` for an address that is not valid or not in normal form (the message names the normal form) or when nothing changes; 409 `conflict` when the broker has another address or revision, or to set one without a topic; 403 for a session that is not the owner's |
| `POST /api/ui/notifications/ntfy/subscribe-at/finish` (0.16.0) | `{challenge_id, assertion}` | `{subscribe_at, revision}`; 400 for a challenge of another action; 409 when the address or revision changed since the challenge |
| `POST /api/ui/notifications/apple/{id}/remove` (Apple alerts) | `{}` | `OK`: the device registration with that list id, of any channel, and its delivery records are deleted; audited `apple_remove` (detail `channel=… via=settings`) and announced on ntfy and to every browser with the client address; 404 when unknown or without an APNs provider; 429 `rate_limited` as for browsers (the same 5 additions or removals per 10 minutes) |
| `GET /api/ui/mobile/inbox` (Apple alerts) | | `{pending: [{id, host, kind, expires}], channel}`: what the Approvals page lists (`expires` in Unix ms), and `environment:topic` of the APNs provider (`""` without one); 409 when the broker does not serve approvals in this mode |
| `POST /api/ui/mobile/register` (Apple alerts) | `{channel, installation, token}`: the channel from the inbox, 16 random bytes and the APNs device token, both lower-case hex | `{ok}`. The same pair again changes nothing; a new token for a known installation replaces it (audited `apple_reregister`, not announced); a new installation is audited `apple_register` and announced. 400 for a wrong channel or malformed value, 409 without a provider or beyond 16 devices, 429 `rate_limited` beyond 5 browser or device additions or removals per 10 minutes |
| `POST /api/ui/mobile/remove` (Apple alerts) | `{channel, installation}` | `{ok}` (also when not registered); audited `apple_remove` and announced; 429 as above. The owner can also remove any device from Settings → Notifications (`notifications/apple/{id}/remove`, above) |
| `POST /api/ui/mobile/test` (Apple alerts) | `{channel, installation}` | `{ok}` when Apple accepted the alert (not proof of delivery); 409 when not registered or refused (the message names Apple's status and reason), 429 within 5 s of the last test; audited `apple_test` |

The mobile routes take the web page's session, Access identity and POST guards; they decide
nothing. The app approves and denies through the routes the page uses, with the same passkey
challenge ([MOBILE.md](../MOBILE.md)).

- `apple` lists the iPhones and iPads registered for Apple alerts, so the owner can remove one
  without having it in hand (one registered with a stolen session, for instance). `available`
  is false, and `devices` empty, without an `[apns]` provider; `channel` is the provider's
  `environment:topic` and `max_devices` the limit per channel (16). Each `AppleDevice` is
  `{id, ref, installation_sha256, environment, topic, active, created_at?, updated_at?, from?}`:
  `id` is an opaque list id (the handle for Remove); `ref` the installation's last six hex
  digits in capitals, as notices and the audit name it (`apple:ABC123`); `installation_sha256`
  the lower-case hex SHA-256 of the installation id, so the app (which knows its own) can mark
  its row, as `endpoint_sha256` does a browser's; `active` whether it is on `channel` (only those
  get alerts); `created_at` when the installation registered, `updated_at` when its token last
  changed, `from` the address (and Cloudflare's country) it registered from: these three are
  absent for a row an earlier build stored. Neither the device token nor the installation id is
  ever in the view. Remove takes the session and the usual POST guards, no passkey tap, like a
  browser's Remove (decision `261130-105500-02`). The app on a removed device can register again;
  that is a new device (new list id, announced, counted).
- `ntfy.host` is the host name of the topic URL only (without a port, as the URL writes it):
  the URL is a capability and is sent only by `ntfy/reveal/finish`, after a fresh passkey tap
  (decisions `261201-234500-03`, `261202-001254-01`). The challenge takes this same string and
  the signed text and the finish check use it too (one helper on the broker). The signed text
  is a v3 review: `{"v":3,"object":"notifications","action":"ntfy-reveal","id":"ntfy",
  "host":HOST,"issued_at","nonce"}`, plus `installation` and `epoch` on a sealed broker. Which
  topic the tap is for is kept in the broker's challenge record (the SHA-256 of the whole topic
  URL, in its object ID), never in an answer: a topic changed since the challenge, on the same
  host too (`aqmasd notice-topic`), is refused at finish (409). Nothing about the topic but its
  host reaches the page before the tap, so a stolen session cannot take a hash away to guess a
  short topic offline. The page checks the text against the host it shows before offering the
  tap, keeps the result for the host it sent, and forgets it at the next reload of the view. It opens no bucket and is never part of a window or batch. Each reveal is audited
  (`ntfy_reveal`, object `ntfy`, detail `host=… passkey=…`) and announced on ntfy and to every
  enabled browser with the client address and time, like a browser added. Before organisations
  every passkey is the owner's; with them the signer must be the owner. `source` is `config` (`[ntfy] topic_url`), `database` (a sealed broker's `notice_channel`) or
  `""`.
- `ntfy.subscribe_at` (0.16.0) is the address phones subscribe at, `""` when not set (phones
  then use the publish server), and `ntfy.subscribe_revision` the number of changes so far (0 =
  never set); both are present whether or not a topic is configured. The address is an ntfy
  server base URL in normal form: http or https, a host name or IPv6 literal, an optional port
  (never the scheme's default), an optional path prefix of `A-Za-z0-9._~-` segments, no
  trailing slash, no user name or password, no query, no fragment, printable ASCII, at most 256
  characters, and no host a browser would read as another (a numeric host that is not dotted
  IPv4, an IPv4-mapped IPv6 address) (decision `261202-142518-01`). It is not secret. The page uses it for the server
  and both links of the revealed subscription; the broker keeps publishing to its topic URL.
  A change is a v3 review: `{"v":3,"object":"notifications","action":"ntfy-subscribe-at",
  "id":"ntfy","old":OLD,"new":NEW,"revision":N,"issued_at","nonce"}`, plus `installation` and
  `epoch` on a sealed broker, where `revision` is the one the change makes (the shown revision
  plus one). The finish applies it only over exactly `old` at `revision - 1` (stored in the
  `ntfy_subscribe` table, compare-and-swap), so a stale or replayed tap changes nothing.
  The page checks the text before offering the tap; never part of a window or batch; owner
  only, as for the reveal. Audit `ntfy_subscribe_at`, object `ntfy`, detail
  `old=… new=… revision=… passkey=… nonce=…` (`none` for empty); every change is announced on
  ntfy and to every enabled browser with the client address and time.
- `push.available` is false while the broker runs without Web Push (seal staging, migration
  required, personal cutover, recovery); the POSTs then answer 404.
- `PushSubscription {id, label, service, endpoint_sha256, created_at, last_success_at?,
  last_failure_at?, last_error}`: `service` is the push service's host name; the endpoint URL
  itself is not returned (a page recognises its own browser by the lowercase hex SHA-256 of its
  endpoint). `last_error` is short (`HTTP 403`, `timeout`, `connection failed`).
- Subscribe checks: `endpoint` is an `https` URL on port 443 without user information or
  fragment, at most 2048 bytes, whose host is a public DNS name or a public IP address
  (loopback, private, link-local, shared, documentation and NAT64 ranges refused); every
  delivery checks the resolved address again at connect time and follows no redirect.
  `p256dh` is an uncompressed P-256 point (65 bytes), `auth` 16 bytes (base64url, padding
  allowed). `label` is 1-64 printable characters. At most 10 subscriptions (409 `conflict`).
- Audit: `push_subscribe`, `push_resubscribe`, `push_remove`, `push_test`, `push_expired`
  (system, after a 404/410), `ntfy_test`, `ntfy_reveal`, `notice_topic_set`, `notice_topic_clear` (object
  `push:<id>` or `ntfy`; the detail has the label and the service or ntfy host, never a URL).
  Apple alerts: `apple_register`, `apple_reregister`, `apple_remove` (from the app, detail
  `channel=…`; from Settings → Notifications, `channel=… via=settings`), `apple_test`,
  `apple_expired` (system), object `apple:<ref>`, never a token or installation id.
  A new or removed subscription, and one dropped after a 404/410, is also announced on ntfy
  and by Web Push to the other browsers, with the client address and country as the broker
  sees them (`Cf-Connecting-Ip`/`Cf-Ipcountry` behind Cloudflare, else the TCP peer) and the
  time (decision `261130-120000-01-notification-review-fixes.md`).
- Push payloads (decrypted JSON): requests `{v: 1, title, body, url, total, items: [{id, ref,
  host, kind}], test: false}`, a snapshot of everything waiting (`total`) with the newest four
  items; channel notices `{v: 1, title, body, url: "/#/settings", items: [], notice: true}`;
  tests `{..., test: true}`.

### Approval challenge (the security boundary)

The WebAuthn challenge for an action is `SHA-256(canonical)` (go-webauthn `WithChallenge`;
on a sealed installation an action that opens buckets binds an open descriptor too, see
[Buckets](#buckets)),
where `canonical` is UTF-8 JSON with keys sorted (bytewise; all keys ASCII), no whitespace, no
HTML escaping, values only strings, integers and booleans, and **exactly** this key set per
object (a missing or extra key cannot be built by the server and is refused by the UI):

| object | actions | keys besides `v` (1), `action`, `object`, `id`, `nonce` (32 random bytes, base64url), `issued_at` |
|---|---|---|
| `request` | `approve`, `deny` | `requesting_host, address` (source IP), `kind, target, target_address, target_port, principal, login_user, key_fingerprint, ttl_seconds, standing_hours` |
| `enrollment` | `approve`, `deny` | `requesting_host, address, class, kind` (`"enrollment"`), `key_fingerprint` (CSR key), `replaces, replaces_id` (incumbent enrollment ID or empty), `ttl_seconds` (0), `standing_hours` (0) |
| `host` | `revoke` | `requesting_host` (host name), `address` (enrollment address), `class`; `id` identifies the particular enrollment, not just its reusable name |
| `standing` | `revoke` | `requesting_host, kind, target, login_user, ttl_seconds` (the rule's max TTL), `standing_hours` |
| `grant` | `revoke` | `requesting_host, kind, target, login_user, ttl_seconds` (0), `standing_hours` |
| `passkey` | `add`, `rename`, `remove` | `nickname` (the passkey's current nickname; `""` for add), `new_nickname` (rename: the new one; add: the chosen nickname or `""`; remove: `""`). For add `id` is `"new"`, otherwise the passkey's id |
| `update` | `approve` | `from_version, from_commit, to_version, to_commit, daemon_sha256, darwin_arm64_sha256, linux_amd64_sha256, linux_arm64_sha256`. `id` equals `to_commit`. Versions are stable numeric semver, Git IDs are full lowercase hex, hashes are SHA-256 in lowercase hex. |

Updates: session-authenticated `GET /api/ui/updates` returns running `current`/`commit`, `candidate` (`{version,commit,github,second?,sources}`), `sources` (the published sources compared, by name: `"GitHub"`, and `"second source (HOST)"` when one is configured), local `stat` and `diff`, `binary`, `error` and updater `status`. `binary` (absent from brokers before this field, `null` when there is none) lists the changed files git treats as binary in either release, in git's order: `[{"path","was","now","shown"}]`, `path` escaped like a line of the diff, `was` and `now` one of `text`, `binary`, `absent`. `shown: true` means the file's change is in `diff` as text (unprintable bytes escaped); those files come first in `diff`, in the order of the list. `shown: false` is an image that is text on neither side: `diff` has git's "Binary files differ" line for it. A client shows the list outside any collapsed part of the diff, and a file with `text` on one side and `binary` on the other as a warning ([UPDATES.md](UPDATES.md) "Approval, install and recovery"). `POST /api/ui/updates/{to_commit}/challenge` (`{"action":"approve"}`) and `.../decide` (standard assertion) use the ceremony below. A successful decision queues the proof (`{"ok":true}`); it does not mean installation succeeded.

On the agent listener, enrolled hosts may `GET /v1/releases/latest` for the latest installed and verified `{version,commit,github,second?,extra?,more?,sources,forgejo}`. `github` maps the four fixed asset names to their hex digests; `extra` maps `aqmas-darwin-amd64` (from `SHA256SUMS.extra`, 0.9.3 on) and `more` the builds of `SHA256SUMS.more` (0.18.0 on: `aqmas-linux-arm`) that the bastion knows, and either is absent from a record made without it. A reader ignores names in `more` it does not know; `second` is the identical map from the configured second source and is absent without one; `sources` is 1 or 2 accordingly. `forgejo` repeats `github` for CLIs of 0.8.1 and earlier, which read the verified digests there (they predate the optional second source); current readers ignore it because `sources` is present, and a record without `sources` is read as the 0.8.1 form `{version,commit,forgejo,github}`. `GET /v1/releases/{version}/{asset}` serves only the CLI binaries (`aqmas-darwin-arm64`, `aqmas-darwin-amd64`, `aqmas-linux-amd64`, `aqmas-linux-arm64`, `aqmas-linux-arm`), `SHA256SUMS`, `SHA256SUMS.extra` or `SHA256SUMS.more` from root-managed cache (the cache's `SHA256SUMS.more` lists the builds the bastion recorded). Missing releases return 404. See [UPDATES.md](UPDATES.md) for trust and setup.

The `passkey` object gained `nickname`/`new_nickname` (for `add` too) without a version bump:
a page from before this change refuses the new add text (unknown keys), which fails safe.

The key sets above are for `kind` `ssh`. For `kind` `cloudflare` (M2) the `request`,
`standing` and `grant` objects carry a different set (section 5.4); the parser picks the set
from (`object`, `kind`).

Migration 5 defaults existing enrollments to `agent`. SSH requests pending at upgrade
expire; old SSH standing rules without a signed destination cannot auto-approve new requests.
Request again to create a rule bound to the resolved address, port and principal.

Fingerprints: SSH keys `SHA256:<base64>` (OpenSSH style), CSR keys `SHA256:<hex>` of the PKIX
public key. Deny and revoke carry `standing_hours` 0.

**A reason with a refusal (decision `261211-090000-01`).** The body of `decide` (and of the
seal `finish` routes for vault, env, env groups and SSH targets) may carry `note`: the
owner's reason for a refusal, shown to the agent that asked. It is not part of the canonical
text. Only a refusal may carry one: `deny` of a request, an enrolment or an organisation
request; `sign-deny`, `github-deny`, `describe-discard`, `item-delete-deny`; env `deny`,
`proposal-discard` and a group `deny`; a target proposal `deny`. `POST /api/ui/setup-requests/{id}/dismiss` takes
`{"note": …}` too (an empty body is none). At most 500 characters and ten lines, no control or
bidirectional characters; otherwise 400 before the challenge is used. Agent status responses
(`/v1/requests/{id}`, `/v1/bastion/requests/{id}`, `/v1/enroll/{id}`,
`/v1/setup-requests/{id}`, `/v2/sign/requests/{id}`, `/v2/github/requests/{id}`,
`/v2/env/requests/{id}`, `/v2/env/groups/{id}`, `/v2/env/proposals/{id}`,
`/v2/describe/proposals/{id}`, `/v2/target-proposals/{id}`, `/v2/org-requests/{id}`,
`/v2/items/deletions/{id}`) carry it
as `owner_note` once the request is `denied` or `discarded`.

The server stores `canonical` with the challenge (valid 2 min, single use, bound to the
session), and on `decide` verifies the assertion (user verification required, origin, RP ID,
sign count) against exactly that challenge, re-parses the stored text and applies exactly it.
For enrollments it refuses (409) if `replaces` no longer matches whether a host of that name
exists.

Before calling `navigator.credentials.get` the UI (`web/src/canonical.ts`, `flows.ts`) checks
that `canonical` re-serialises byte for byte, has only the known keys for its object, that
`SHA-256(canonical)` equals the options' challenge, and that every field equals what the owner
chose and the card showed (action, object, id, host, kind, target, login user, key/CSR
fingerprint, `replaces`, TTL, standing hours, passkey nickname and new nickname). The text
shown at confirmation (the sheet's, or "What your passkey signs" on a card approved in one
click, which itself is drawn from the request) is rendered from the canonical fields only (each value isolated in
`<bdi>`, invisible/bidi characters shown as `⟨U+XXXX⟩`, names outside `[A-Za-z0-9._-]`
flagged). The markers are not particular to the confirmation: every string the page draws
goes through the same filter (every character of category Cf, control and private-use
characters, variation selectors and fillers, and the characters that draw as blank but are
not the space), except a revealed value, which is drawn exactly.

## 3. CLI (`aqmas`)

### For agents: guide, discovery, MCP (0.10.0)

* `aqmas guide` prints the agent guide ([AGENTS.md](AGENTS.md), embedded in the binary, so
  it describes the installed version). `aqmas guide --json` prints `{version, rule,
  commands:[{name, usage, summary, approval}], exit_codes, errors, mcp, guide}`; `approval`
  is `none`, `owner` or `sometimes`. `aqmas help` stays the terse reference and points to it.
* `aqmas ls [--json]` (alias `catalogue`) and `aqmas targets [--json]` print
  `GET /v2/catalogue` (section 1). With listing off they say so in plain words and exit 0;
  `--json` prints `{"discovery": false, ...}`. An unadmitted host gets the usual
  "enrolled but not admitted" message; a broker without the route is named as such.
* `aqmas run PATH --why R [--env NAME] -- COMMAND`: `--env` delivers a secret (or a one-key
  set) under another variable name; it must pass the same name rules as a stored key.
* `aqmas get PATH --why R [--ttl D] [--print]` prints one secret's value and a newline to stdout
  (delivery mode `get`, "Env sets" below). Refused for a set with several keys before any
  request is made, and by the broker for a set that is not a secret or when the
  organisation's policy has `deny_get`. When stdout is a terminal it is refused before any
  request is made unless `--print` is given (as `aqmas cf token` prints a token to a terminal
  only with `--print`); and a value, or a file entry's text, that holds a control character
  other than a line break or a tab is never written to a terminal, with or without
  `--print` (the release is used up by then: capture or redirect such a value).
* `aqmas ssh-agent PATH --why R [--ttl 10m] [--count N] -- COMMAND` runs COMMAND with
  `SSH_AUTH_SOCK` set to a private agent socket that offers one SSH key held by aqmas, and
  `aqmas ssh-key PATH --public | --why R [--out FILE] [--force]` prints its public line or,
  where the owner allows hand-out, writes the private key to a file ("SSH keys" under
  "Vault" below; [SSH-KEYS.md](SSH-KEYS.md)).
* `aqmas mcp` serves the Model Context Protocol on stdin/stdout: JSON-RPC 2.0, one message
  per line, protocol versions `2025-06-18`, `2025-03-26` and `2024-11-05` (the client's is
  echoed when known). Implemented: `initialize`, `notifications/initialized`, `ping`,
  `tools/list`, `tools/call`, `notifications/cancelled` (withdraws a waiting request) and,
  when the call carries `_meta.progressToken`, `notifications/progress` with the lines the
  CLI prints while it waits (the Ref). Anything else is `-32601`. A `tools/call` whose id
  belongs to a call that is still running is refused with `-32600` (the id is what
  `notifications/cancelled` names); the id is free again once that call is answered. When stdin ends, calls
  already running get five seconds to finish; requests still waiting for the owner are then
  withdrawn. Tools:

  | Tool | Arguments | Needs the owner |
  |---|---|---|
  | `aqmas_guide` | none | no |
  | `aqmas_status` | none: enrolment, admission, listing on/off, cached certificates, active grants | no |
  | `aqmas_list_credentials`, `aqmas_list_targets` | none: `GET /v2/catalogue`; with listing off the result is the sentence "discovery is disabled by the owner ..." (not an error) | no |
  | `aqmas_run` | `why, command[]` and `path`, or `sets[]` and/or `set_regex` for several sets of one organisation ("Multi-set env releases"); optional `env, only[], files, cwd, ttl_seconds, timeout_seconds, approval_timeout_seconds` (`env`, `only` and `files` go with `path` only) | yes |
  | `aqmas_sign` | `path, why`, `files[]` or `digest`, optional `force, approval_timeout_seconds` | yes |
  | `aqmas_with_ssh_key` | `path, why, command[]`, optional `cwd, ttl_seconds, count, timeout_seconds, approval_timeout_seconds`: the command runs with the agent socket of `aqmas ssh-agent` | unless a login grant for the key is still open |
  | `aqmas_store_env` | `path, file, why`, optional `create, title, approval_timeout_seconds`: an import proposal ("Env proposals") | yes |
  | `aqmas_describe` | `path, why`, optional `text, url, facts[{label, value}], approval_timeout_seconds`: a description proposal, as `aqmas describe` | yes |
  | `aqmas_delete_item` | `path, why`, optional `env_set_only, approval_timeout_seconds`: a deletion request, as `aqmas item delete` (`env_set_only`: as `aqmas set delete`) | yes |
  | `aqmas_propose_target` | `name, address, users[], why`, optional `port, aliases[], host_key, exec_helper, high_risk, max_ttl_seconds, approval_timeout_seconds`: an SSH target proposal, as `aqmas target propose` | yes |
  | `aqmas_propose_config` | `file, why`, optional `base, approval_timeout_seconds`: a configuration proposal ("Configuration proposals") | yes |
  | `aqmas_tree_read` | `path`, optional `before, limit` (audit only): a branch of aqmas's own data, as `aqmas tree get` | no (needs a live read grant) |
  | `aqmas_tree_request` | `path, why`, optional `ttl_seconds, approval_timeout_seconds`: a read grant for one branch | unless a "don't ask again" rule covers it |
  | `aqmas_tree_propose` | `writes[{path, value, old?}], why`, optional `approval_timeout_seconds`: narrowing changes to settings, applied together or not at all | yes |
  | `aqmas_tree_end` | `id`: ends this host's read grant | no |
  | `aqmas_workload_propose` | `role, name, why`, optional `organisations[], projects[], audiences[], resources[], operations[], max_ttl_seconds, max_uses, audience, approval_timeout_seconds`: a workload principal, as `aqmas workload propose` | yes |
  | `aqmas_workload_create` | `organisation, project`, optional `label, launcher`: a fresh workload of this host's launcher | no |
  | `aqmas_workload_grant` | `workload, audience, resource, operation, why`, optional `ttl_seconds, uses, approval_timeout_seconds` | unless that part of the launcher's ceiling is automatic |
  | `aqmas_workload_end` | `workload` | no |
  | `aqmas_workload_status` | none: this host's workload principals, workloads and grants; key files by path only | no |
  | `aqmas_list_orgs` | none: `GET /v2/orgs` ("Organisation requests"): `organisations` (with `admitted`), `others_hidden` and a note saying whether other organisations are listed | no |
  | `aqmas_request_org`, `aqmas_create_org` | `org, why`, optional `approval_timeout_seconds` (and `title` for create): an organisation request ("Organisation requests") | yes |
  | `aqmas_exec` | `target, why, command[]`, optional `cwd, env[], stdin, timeout_seconds, approval_timeout_seconds`: one command, bound into the certificate ("Exec") | unless a command template or a standing rule covers it |
  | `aqmas_ssh_exec` (deprecated; removed in a later release) | `target, why, command`, optional `ttl_seconds, timeout_seconds, approval_timeout_seconds`: a login certificate and the remote login shell. Refused (usage error, pointing to `aqmas_exec`) for a target whose `GET /v1/ssh-target` answer has `exec: true`, and when the broker cannot be asked | unless a cached certificate or auto-approval covers it |
  | `aqmas_with_github` | `why, command[]`, optional `item, repositories[], access, caps[], cwd, ttl_seconds, timeout_seconds, approval_timeout_seconds`: the command runs as under `aqmas gh` ("GitHub proxy"); the result adds `grant {ref, until, repositories, level, caps}` | unless an open grant covers it |
  | `aqmas_with_linear` | `why, command[]`, optional `item, access, caps[], cwd, ttl_seconds, timeout_seconds, approval_timeout_seconds`: the command runs as under `aqmas linear` ("Linear proxy"); the result adds `grant {ref, until, level, caps}` | unless an open grant covers it |
  | `aqmas_forgejo_issue` | `repository, title, body, why`, optional `labels[], item, approval_timeout_seconds`: files the issue as under `aqmas fj issue create`; the result is `{number, url, repository, ref}` | always (one card per issue) |
  | `aqmas_forgejo_api` | `path, why`, optional `method, body, repositories[], access, caps[], item, ttl_seconds, approval_timeout_seconds`: one call as under `aqmas fj api`; the result is `{ok, body, truncated, note?}` | unless an open grant covers it |

  A tool that needs the owner blocks until the decision or `approval_timeout_seconds`
  (default 600, at most 3600), then withdraws the request; its description says so. Results
  are one text item; a failure has `isError: true`, the CLI's message, `exit code: N` and
  what to do. The failure is "the owner did not decide within the approval timeout" only
  when the wait itself was ended by that timeout; an error that arrives after it (the
  command ran past it and failed) is reported as itself. `aqmas_run` and `aqmas_exec` return `{exit_code, stdout, stderr,
  truncated?, timed_out?, note}` with each stream cut at 64 KiB, as does
  `aqmas_with_ssh_key`. A command run on this host (`aqmas_run`, `aqmas_with_ssh_key`,
  `aqmas_with_github`, `aqmas_with_linear`, `aqmas_ssh_exec`) leads a session of its own,
  without a controlling terminal: at `timeout_seconds`, or when the call is cancelled, its
  whole process group is killed (`timed_out: true`, `exit_code: -1`), not the first process
  only. A command that has ended while a process it started still holds its stdout or stderr
  five seconds later is a completed call: the result carries its exit code, the output until
  then and `warning`; that process is left running. **No tool returns a secret's value or a private key** (there is no
  `get` tool and no hand-out tool); the output of a command is returned as printed,
  so a command that prints the secret puts it in the result, and the result says so.

### Organisation cutover and canonical v2

`GET /api/ui/migration` (owner session) returns `null` in ordinary operation and
`{id,plan,recovery_sha256}` in supervised maintenance. `POST /api/ui/migrations/{id}/challenge`
takes `{"action":"activate"}`. `.../activate` takes only the usual challenge ID and assertion.
The v2 `migration:activate` canonical adds exactly `plan` and `recovery_sha256` to the common
keys; `id` is the allocated personal org ID. `plan` is compact Go JSON in the fixed declaration
order of `organisations.Plan` (with the typed nested records in `web/src/migration.ts`, nil
lists/map encoded as null unless omitted by `omitempty`). The UI parses, checks key sets, order
and scalar types, reserializes and renders the signed records. The SHA-256 is over the actual
closed recovery DB bytes. No authority or plan is accepted from the decision body.

After activation, legacy request approvals/denials and standing/grant revocations use **v2**
even for a v1 CLI. They retain the kind's v1 key set, plus `org_id,org_slug,org_title,service_id,
service_slug,service_title,set_id,set_slug,set_title,set_revision,service_revision,policy_revision,
admission_generation,host_id,class,address,profile_revision,max_standing_hours`. `host_id` is
the immutable enrollment ID; `profile_revision` the SHA-256 of the reviewed public catalogue.
SSH also always signs `ssh_ca,host_key,cert_profile,principal,target_address,target_port,key_fingerprint`
(no pin: `host_key="unpinned"`). `cert_profile` is one of the two profiles in "The SSH
certificate" (section 1); any other value is refused, and so is the unbound profile with
`ttl_seconds` above 3600, `offers_standing` or a standing choice. Shared vectors:
`web/test/fixtures/ssh-profile-vectors.json`. CF also signs `account_id,resource_ids,ip_condition` (`resource_ids`
uses sorted `db|tunnel|zone=id` pairs joined by `;`, empty for no named resources; mode proxy only).
Duplicate keys where sets overlap appear exactly once. All v2 nonces are 32 bytes encoded as
unpadded base64url. Source and destination are separate; a scoped page must refuse v1 and a v1
page refuses the extra fields. Enrollment, login, passkeys, release distribution and updates stay global.

Positive interop vectors: the signed `migration:activate` followed by `request:approve` for
`personal/fleet/testhost` in `test/interop/run.sh`; the CF cutover in `run-cf.sh`. Negative
cases include rewriting `v` alone, stripping any signed binding, adding an unknown plan field,
or changing an enrollment generation between review and apply. None is a v2 approval.

### Organisations (Vault, Hosts, Settings) and duration choices

After activation, `GET /api/ui/catalogue` returns the owner's organisations, services,
sets, effective policy rules, eligible enrollments (including current generation), and
the exact auto-approved accesses. It requires an owner session. Create operations only
add public metadata: application services and empty revision-zero sets have no issuer.

`POST /api/ui/catalogue/{object}/{id}/challenge` takes `{action,plan}`; `.../decide`
takes `{challenge_id,assertion}`. `plan` is one scalar JSON string, encoded in the
declaration order of `api.CatalogueChange` and its typed records, using compact Go JSON
escaping. The browser constructs its expectation from the form and current catalogue,
validates the exact nested schema and displays decoded rows. All actions are canonical
v2: the common keys plus exactly `plan` (no unsigned replacements at decide).

| Object : action | Plan fields in order (besides the leading `owner_id`) |
|---|---|
| `organisation:create` | `organisation,new_policy,result_revision` |
| `service:create` | `organisation,service,kind,result_revision` |
| `credential_set:create` | `organisation,service,set,kind,result_revision` |
| `org_policy:replace` | `organisation,old_policy,new_policy,old_rules,new_rules,result_revision` |
| `org_host:admit` / `remove` | `organisation,host,result_revision,auto_access,admitted_services` |

A host's organisation request is decided over the same routes with object `org_request`
(`create`, `deny`; plans in "Organisation requests" below), and every `org_host:admit` also
answers the admitted host's pending requests for that organisation.

A node contains `id,slug,title,revision`. For create, the new node has expected revision
zero and an allocated random ID. The owner becomes the initial approver in the creation
transaction. Host row ID, enrollment, name, fingerprint, class, prior membership and
generation are signed. `result_revision` on host actions means the next admission
generation. `auto_access:[]` means **none**. A policy (`old_policy`, `new_policy`) is
`default_seconds, soft_cap_seconds, indefinite, standing_default_seconds,
standing_soft_cap_seconds, standing_indefinite` and then, **only while true**, `discovery`
("Hosts may list what they can ask for": `GET /v2/catalogue` lists this organisation for
its admitted hosts) and `deny_get` (`aqmas get` is refused for this organisation's secrets;
`aqmas run` is unchanged). Both are omitted while false, so a plan that uses neither is
byte-identical to one signed before 0.10.0, and the page refuses a switch out of that order.
The confirmation states what a change of either switch means in words, from the signed
plan. They are stored per policy revision in `org_flags`, a table of its own that an older
binary ignores (a policy it replaces has both switches off again). Policy rules are sorted by `(set_id,scope)`;
they bind policy-auto, standing eligibility, and explicit proxy-duration relaxation.
A policy replacement expires pending work and ends active grants/standing in that org.
Removal does so for that enrollment only. Re-admission never resurrects old bindings.

**Admitting with the enrolment approval (web UI).** Approving an enrolment and admitting the
new host stay two signed actions with unchanged canonical texts: `enrollment:approve`, then
`org_host:admit`. The page joins them into one flow. "Let it join…" offers "Also admit to
ORGANISATION": preselected when the catalogue holds exactly one organisation, a choice (or
"Not now") when it holds several. After the enrolment approval is applied, the page reads the
catalogue again, proposes the `org_host:admit` plan for the new host row and shows its own
confirmation (host, class, certificate fingerprint, organisation, the services it may then
ask for and what is granted without asking, all read from the text to be signed). Both need
an individual passkey confirmation: neither enrolment nor admission is eligible for an
approval window. When the admission goes through, the sheet closes by itself and the page's
notice says the host has joined and is admitted (there is no result screen to dismiss, see
`docs/decisions/261130-233338-01-no-confirm-modal.md`). If the admission fails or is
cancelled, the enrolment stays approved; the
sheet says "Joined, but not admitted" with the reason and "Try the admission again", and
Hosts marks the host "Not admitted" with Admit next to each organisation. Until it is
admitted the host's CLI is told `not_admitted` (above).
See `test/interop/catalogue.ts` for cross-language vectors including a stale signed replace.

Scoped access canonicals also carry `soft_cap,hard_cap,standing_soft_cap,standing_default`
(seconds), `offers_indefinite,offers_standing,offers_standing_indefinite`, and the signed
choices/consequences `indefinite,standing_indefinite,beyond_soft_cap,standing_beyond_soft_cap`.
`standing_seconds` is an exact sub-hour-capable alternative to `standing_hours`; at most
one can be nonzero, neither for indefinite standing. Both are checked against the host class.
Indefinite is a boolean, not a user-entered TTL of zero. An agent can explicitly ask for
it with `aqmas cf request SCOPE ... --ttl indefinite` (`POST /v2/personal/requests`,
`indefinite:true`, zero/absent `ttl_seconds`). The approval card defaults to a finite
duration. Only an explicitly signed indefinite choice uses the reserved UTC deadline
`9999-12-31T23:59:59Z`; active summaries also carry `indefinite:true`. All uses still
check admission, policy revision, peer and revocation. No indefinite auto-grant, no
indefinite minted token, and no indefinite SSH certificate. Every affected standing
exception ends on revocation or policy change regardless of duration.

The migrated proxy ceilings remain binding unless that exact ordinary scope has signed
`relax_proxy_duration:true`. Even then a configured `max_ttl_seconds` remains a hard
ceiling and prevents indefinite. `cf.admin` is capped at 3600 seconds and `cf.read.private`
at 7200 seconds, or less if configured. Neither admits relaxation or standing. Finite
duration inputs are bounded to ten years; SSH always intersects class, target and org
soft caps. Policy-auto never approves beyond the soft cap; standing matches only within
the original signed finite grant TTL. An indefinite standing rule (Cloudflare only) is
offered where the organisation's policy has `standing_indefinite`; a new organisation starts
with it off. (A pre-release build of 0.24.0 refused it and ended such rules at start-up; the
owner reversed that on 2026-12-17, decision `261217-120000-01`.)

- Config `~/.config/aqmas/config.toml` (`server`, `server_ca` + `server_ca_sha256` pin,
  `host_name`, `client_cert`, `client_key`, `client_ca`, `default_ttl`); key and certificate
  in the same directory (0600, directory 0700). Overrides: `AQMAS_CONFIG_DIR`,
  `AQMAS_CACHE_DIR`.
- `aqmas enroll [--name HOST] --server URL [--ca-pin sha256:HEX] [--note TEXT] [--force] [--owner-device]`:
  without `--name` the host name is the machine's hostname up to its first dot, lowercased
  (`Web-1.example.com` → `web-1`), and the CLI prints it before sending anything; a hostname
  that is not then a valid name (lowercase letters, digits, `-`, at most 63) is refused with
  a request for `--name`, never rewritten; so is `localhost` (and `localhost-*`). aqmasd
  replaces an enrolment by name, so where this configuration is already enrolled under
  another name (a configuration copied from another machine, say) the CLI refuses and offers
  `--name OLD` (replace that enrolment) or `--name NEW` (enrol this machine as a new host).
Creates the client key
  + CSR, prints the approve URL and Ref, waits. Without `--ca-pin`, the
  CA is trusted only after the user confirms its fingerprint at a terminal. `--server` is the
  agent API (`https://HOST:8443`), not the web UI's address; the web UI's Help page shows the
  exact command with the pin. An address that is not the agent API is said to be so: before
  any prompt when its certificate chain is one the public web trusts (the agent API uses the
  bastion's private CA; an explicit `--ca-pin` is still honoured), and after the pinned
  handshake when the answer is a redirect or a web page.
- `aqmas ssh [USER@]HOST [--ttl 30m] [--why "..."] [--fresh] [-- COMMAND...]`: reuses a cached
  certificate for (user, host) from `$XDG_RUNTIME_DIR/aqmas/` (or `~/.cache/aqmas/`) while at
  least 2 min remain, whichever aqmas process of the same Unix user requested it (the owner
  approved access for the host, not for one agent session), after asking the server that its
  request is still `approved` (a revoked grant is not reused, and its key and certificate are
  removed from the cache then; if the server is unreachable the
  cached certificate is used with a warning; a server that answers with a certificate the
  pinned CA does not vouch for is not an outage: the command fails with exit 5, says that the
  certificate was refused, and does not use the cache); otherwise generates an Ed25519 key,
  `POST /v1/requests`, prints the approve URL and a one-line summary with the Ref, long-polls
  (Ctrl-C cancels the request), checks the grant (target, user, address, port, certificate
  key, validity, signer = `GET /v1/ssh-ca`), saves it (0600, one directory per grant, `current`
  swapped atomically) and execs
  `ssh -F none -o IdentitiesOnly=yes -o IdentityAgent=none -o PreferredAuthentications=publickey
  -i KEY -o CertificateFile=CERT -o UserKnownHostsFile=<grant's known_hosts>
  -o StrictHostKeyChecking=yes -p PORT -- user@address command...`. The CLI writes its own
  known_hosts patterns from `known_hosts_line`'s key (`address` / `[address]:port` and
  `aqmas.<target>`); without the line it falls back to ssh's normal known_hosts files.
  `--ttl` outside 1 min .. the class maximum is refused locally. `--why` is required when stdin is not a
  terminal.
- `aqmas cert [USER@]HOST [...] [--quiet]`: like `ssh` but only makes sure a certificate is
  cached and prints its paths (used by the `ssh-config` snippet).
- `aqmas mosh [USER@]HOST [--ttl D] [--why TEXT] [-- MOSH-OPTIONS...]` uses the same cache
  and strict SSH bootstrap. Supports `-4`, `-6`, `--no-init`, `--predict=MODE`, `--port=N[:N]`
  (also `-p N[:N]`); executable overrides, local mode and alternate destinations are refused.
- `aqmas ssh-config [USER@]HOST...` prints an opt-in `Match exec` snippet.
- `aqmas status [ID]`, `aqmas list [--json]`, `aqmas version`.
- Exit codes: 0 / ssh's own, 1 error, 2 usage, 3 denied or revoked, 4 expired, 5 server
  unreachable / TLS failure / HTTP 502-504, 130 cancelled (Ctrl-C, or the request was cancelled).
  Transient network errors while waiting are retried 5 times with backoff, then exit 5. A
  server certificate that the pinned CA does not vouch for is exit 5 too, but it is a
  failure of trust, not an outage: it is not retried, no cached certificate is used in its
  place (`aqmas ssh`, `aqmas cert`, the bastion's inspect session), and the message says
  "the server's certificate was refused".
- Requester context: tool from env (`CLAUDECODE` -> `claude-code`, any `OPENCODE*` ->
  `opencode`, a terminal -> `owner-cli`, else `other`); `session_id` from `CLAUDE_SESSION_ID`,
  `CLAUDE_CODE_SESSION_ID` or `AQMAS_SESSION_ID`; `pid` is aqmas's own pid.

## 4. aqmasd commands (on the bastion, as user `aqmas`)

`serve`, `passkey-enroll-code` (one-time code, 15 min, single use, for the first passkey),
`print-ssh-ca` (for `TrustedUserCAKeys`), `print-client-ca` (internal CA PEM),
`tls-fingerprint` (the `--ca-pin` value), `revoke-host NAME` (revoke a host's client
certificate at once; also available on the Hosts tab), `version`.

`notice-topic [--clear]` (sealed broker only) prompts for the ntfy topic URL of approval
notices and stores it in the database's notice channel (an unsealed broker reads
`[ntfy] topic_url` instead); `--clear` turns ntfy notices off. The old topic is told about the
change first; a running broker picks it up within a sweep. See
[NOTIFICATIONS.md](NOTIFICATIONS.md).

`vet serve|replay|compare|export|purge` is the LLM vetting service and its operator commands,
run as the vetting service's own user, not as `aqmas`
([LLM vetting](#llm-vetting-shadow-mode), "Operator commands").


`setup-facts` prints the schema version and the public passkey records as JSON for the
maintenance runner. As **root**: `aqmasd maint-init [--repin]` installs the runner and
`aqmasd maint-run` (started by `aqmas-maint.path`) runs one owner-approved request. The
Setup web API and the canonical `setup` object are in [SETUP.md](SETUP.md).

`inspect` is the forced command of the bastion's read-only account
([BASTION-ACCESS.md](BASTION-ACCESS.md) §8): sshd runs it for every session of
`aqmas-inspect`; it reads `SSH_ORIGINAL_COMMAND`, never the configuration.

Sealed stores ([Buckets](#buckets), [SEAL-OPERATIONS.md](SEAL-OPERATIONS.md)):
`seal-import` and `bucket-migrate` are the staging modes the runner starts;
`seal-drill BACKUP.db RECIPIENT <identity` opens every scope key, bucket and record of a
standalone backup offline and prints only counts and the manifest digest;
`seal-recover DIRECTORY <identity` is isolated recovery when every passkey is lost.

## 5. Cloudflare (milestone 2 contract)

Design, scope catalogue, deny-list, guard rails, snapshots and config: `docs/CLOUDFLARE.md`.
Types: `internal/api/cloudflare.go`. Everything in sections 1-4 still applies; this section only
adds.

### 5.1 Requesting: POST /v1/requests with kind "cloudflare"

`AccessRequest {kind: "cloudflare", cloudflare: CloudflareRequest {scope, params?, mode?,
item?}, reason, ttl_seconds, requester}`.

- `item` (decision `261205-093808-01`): the Cloudflare item's path `org/service/name`,
  resolved within the organisations that admit the host (uniform `not_found` otherwise; two
  organisations may each have `cloudflare/main`). Without it, the host's only Cloudflare item
  (the personal item counts while it is set up); none or several answer 404 `not_found` with
  "name the item: aqmas cf PATH ... (aqmas cf items lists those you may see)", never listing
  paths. The 201 `RequestCreated` carries `item`, the resolved path; a client that sent `item`
  refuses an answer without it (an older broker ignores the field and would serve its personal
  item). Token mode is the personal item's only. A held item answers 409 `held` (its reason in
  words). `POST /v1/requests`, `GET /v1/requests/{id}`, its cancel and `GET /v1/grants` need an
  admission to some organisation; SSH and exec requests still need the personal organisation's.

- `scope`: a catalogue name (`cf.read`, `cf.dns.edit`, ... `cf.admin`), or `cf.call` with
  `params {method, path, override?}` for one exact call (CLOUDFLARE.md 2.2: never automatic,
  never standing, proxy only, at most 3600 s; a call the owner's deny-list refuses answers 400
  naming the entry). `override` names guard rails the grant passes for that write, `+`-joined
  (canonical: lower case, sorted, no repeats); unknown, non-requestable
  (`guards_not_requestable`) or on a GET -> 400; with it the request's `ttl_seconds` is cut to
  900. Unknown or disabled -> 400. `params`: exactly the scope's keys (`zone`, `tunnel`, `script`, `project`, `db`,
  `bucket`, `access`, `phase`, `name`), required ones present; zone/tunnel/db are **names**
  configured in aqmasd. `mode`: `proxy` (default) or `token` (only scopes with a token
  template, and only when aqmasd has a minter token and `token_ip_condition`).
- `ttl_seconds`: 0 = the scope's default; clamped into `[ttl.min_seconds, min(scope max, ttl.max_seconds)]`
  (`cf.admin` max 3600). The clamped value is the card's `ttl_max`.
- **Auto-approval**: `cf.read` and `cf.cache.purge` in proxy mode are approved at once
  (status `approved` in the 201), audited `cf_auto_approve`, no push; at most 4 such active
  grants per host and scope+params (then 429 `rate_limited`: reuse one). Otherwise a matching
  standing approval (same host connecting from the same address, kind, scope, **identical**
  `scope_params`, mode `proxy`, TTL within the rule's max) approves it. Otherwise `pending`,
  pushed as `aqmas: <host> wants <scope> <scope_params> (<ttl>)` (an item outside the
  personal organisation: `aqmas: <host> wants <path> <scope> <scope_params> (<ttl>)`) (token mode: `aqmas: <host>
  wants a Cloudflare token <scope> <scope_params> (<ttl>)`; `cf.admin`:
  `aqmas: BREAK-GLASS cf.admin for <host>`).
- The same pending limits as SSH (5 per host) apply. `similar_recent` counts the host's
  requests for the same scope in 7 days.
- Per item: auto-approval needs **that item's** bucket open, the cap of 4 counts that item's
  grants, and a standing rule approves only requests bound to its own item's set (and
  revision): a rule made for one item never approves another's request.

### 5.2 Grants

`GET /v1/requests/{id}` -> `RequestStatus.grant` with `kind: "cloudflare"`,
`cloudflare: CloudflareGrant {scope, params, scope_params, mode, account_id, item, proxy_path,
token?, token_id?, token_delivered?, ip_condition?, permissions?}`. `account_id` is the grant's
own item's account and `item` its path.

- Proxy mode: no secret. Use the proxy (5.5) with `X-Aqmas-Grant: <grant id>`.
- Token mode: the **first** poll after approval mints the child token and returns `token`
  (never stored by aqmasd); later polls return `token_id` and `token_delivered: true` only. A
  failed mint answers 502 (`upstream`) and can be retried by polling again. The token expires at
  `not_after` and works only from `ip_condition`; aqmasd deletes it upstream at expiry or
  revoke.
- `GET /v1/grants?active=1`: `GrantSummary` gains `scope`, `scope_params`, `mode` and `item`
  (the path) for Cloudflare grants (`target_host`/`login_user` empty).
- Revoking a proxy grant (web UI) stops it at the next call; revoking a token grant deletes the
  child token upstream at once. Revoking or replacing a host (`aqmasd revoke-host`, re-enrollment)
  revokes its Cloudflare grants too (their child tokens are then deleted by the sweeper).
- `POST /v1/cf/grants/{id}/end[?item=PATH]` (body `{}`): the host ends one of its own
  Cloudflare grants early (`aqmas cf end`). No owner tap, as `POST /v2/github/grants/{id}/end`
  and `POST /v2/forgejo/grants/{id}/end`: it only takes access away. It is otherwise the
  owner's revoke: the grant and its request read `revoked`, the proxy refuses the grant on the
  next call, `GET /v1/grants?active=1` no longer lists it, and a token-mode grant's child token
  is deleted upstream at once. Standing approvals ("approve similar") are the owner's and stay.
  Any address of the host may end its grants. -> `CFGrantEnded {id, item, scope, scope_params,
  mode, token?}`; `token` (token mode only) is `deleted` (deleted at Cloudflare now), `pending`
  (not deleted yet: the delete failed, or the token was being minted at that moment; the grant
  has ended all the same, and the broker deletes the token, the sweeper retrying every minute
  until Cloudflare confirms) or `none` (never collected, so nothing was minted). 404 `not_found` for
  another host's grant, an unknown id, a grant the host may no longer see, or one on another
  item than `item` names; 409 `conflict` for a grant that has expired or was ended or revoked
  already; 400 for an `item` that is not a path. Audit: `cf_grant_end` (actor `host:<name>`,
  object `grant:<id>`, detail `cloudflare <scope> [<params>] mode=<mode> item=<path> — ended by
  the host: ...`), and `cf_token_delete` when the child token is deleted.
- Before the proxy sees a call, a missing/invalid client certificate gets a Cloudflare-shaped
  401/403 body (no `X-Aqmas-Error`).

### 5.3 Catalogue and snapshots (agent API, client certificate required)

- Every route takes `?item=PATH` (without it: the host's only item, as 5.1).
- `GET /v1/cf/items` -> `CFItemList {items: [CFItemInfo {path, title, account_id,
  account_name?, zones[], tunnels[], d1_databases[] (names), held?, description?}]}`
  (`description` as on a credential, marked untrusted: "Descriptions on Vault items"): the items of the
  organisations that admit the host **and** list (`Hosts may list what they can ask for`), the
  personal item included while it is set up; nothing of other organisations. 404 from a broker
  before this version. `GET /v2/catalogue` lists the same items as `HostCredential {kind:
  "cloudflare-proxy", use: "aqmas cf scopes PATH; aqmas cf request PATH SCOPE ...",
  cloudflare: CFItemInfo}`.
- `GET /v1/cf/catalogue[?item=PATH]` -> `CFCatalogue {item, account_id, zones[], tunnels[], d1_databases[],
  scopes: [CFScopeInfo {name, title, description, params[{key, required, values?}], risk,
  auto_approve, standing_allowed, modes[], default_ttl_seconds, max_ttl_seconds}], call?:
  CFScopeInfo}`. `call` describes `cf.call` (one exact call, CLOUDFLARE.md 2.2) when the item
  offers it; it is kept out of `scopes`, whose form the configuration pin fingerprints (a broker
  before 0.25.0 leaves it out). Any enrolled host. 404 when Cloudflare is not enabled.
- `GET /v1/cf/snapshots?object=<object key>&type=<type>&grant=<id>&limit=<n>` ->
  `CFSnapshotList {snapshots: [CFSnapshot]}` newest first, without `content` (limit default
  50, max 500).
- `GET /v1/cf/snapshots/{id}` -> `CFSnapshot` with `content` (the object as Cloudflare
  returned it, redacted as proxied reads are).
- Both need the calling host to hold an active Cloudflare grant on that item (any scope or
  mode), else 403; another item's snapshot ids answer 404 (each item has its own directory).
  On a sealed store (format 2) both also need the Cloudflare proxy parent's bucket open, else
  423 `locked` ("… is closed: waiting for the owner to reopen it"), as v0.4.1 required unlock.

### 5.4 Canonical approval text for kind "cloudflare"

Same scheme as section 2 (sorted keys, no whitespace, strings/integers/booleans only,
`SHA-256(canonical)` is the WebAuthn challenge, exactly this key set):

| object | actions | keys besides `v`, `action`, `object`, `id`, `nonce`, `issued_at` |
|---|---|---|
| `request` (kind `cloudflare`) | `approve`, `deny` | `requesting_host, kind, scope, scope_params, mode, ip_condition, ttl_seconds, standing_hours` |
| `standing` (kind `cloudflare`) | `revoke` | `requesting_host, kind, scope, scope_params, mode, ttl_seconds` (the rule's max TTL), `standing_hours` |
| `grant` (kind `cloudflare`) | `revoke` | `requesting_host, kind, scope, scope_params, mode, ttl_seconds` (0), `standing_hours` (0) |

- `scope_params`: the canonical parameter string, `k=v` pairs with keys sorted bytewise,
  joined by `;` (`name=*.example.com;zone=example.com`), `""` when none. Values never
  contain `;` or `=` (validated). Zone/tunnel/db values are the configured **names**.
- `mode`: `proxy` or `token`. `ip_condition`: `""` in proxy mode; in token mode the token's
  CIDRs sorted and joined by `,`.
- `standing_hours` must be 0 when the scope does not allow standing approvals, in token mode,
  and for deny/revoke; the server refuses (400) otherwise. `ttl_seconds` follows the M1 rules
  (shorten only; refused, not clamped).
- On `decide` the server re-checks that the stored request still has this scope, scope_params
  and mode, and that `Reparse` of them still succeeds against the current config (a zone
  removed from the config since → 409).
- The UI checks every one of these fields against the card before signing (as in section 2)
  and describes the scope in its **own** words (`web/src/cfscopes.ts`): it refuses to sign a
  scope it has no description for, shows `cf.admin` as break-glass, and shows each
  `scope_params` pair separately.

### 5.5 The proxy: ANY /cf/client/v4/{cloudflare path}

On the agent API listener (`:8443`, mTLS client certificate required).

- **One item per call** (decision `261205-093808-01` item 8). Request header `X-Aqmas-Item:
  <path>` (optional): the item. The offered grants must all belong to one item, and to the
  named one when the header is there; otherwise 400 `mixed_items` ("upgrade aqmas, or end the
  other item's grants": an older CLI offers every grant). Without grants the named item, else
  the host's only one. The answer carries `X-Aqmas-Item: <path>`. The parent token comes from
  that item's bucket, `{acct}` is its account, names resolve in its configuration, the guard
  rails are its account's; `GET /zones` is forwarded with `account.id` set to its account; a
  `cf.admin` call on a zone the item does not name needs Cloudflare to confirm (with the item's
  token) that the zone is in the item's account. A held item answers 409 with `X-Aqmas-Error:
  held`. Rate limits are per host across all items; tunnel versions are per item, host and
  tunnel.
- Request header `X-Aqmas-Grant: <id>[,<id>...]` (at most 8): the grants the caller offers.
  aqmasd uses the first one that is the caller's, kind `cloudflare`, mode `proxy`, active,
  requested **from the same address as this connection**, and whose scope allows the call.
- Path, query, method and header rules: `docs/CLOUDFLARE.md` 3.1. Forwarded to the fixed
  `api_base` with the proxy parent token; the caller's `Authorization` is dropped (except on
  JWT-passthrough upload routes).
- Responses are Cloudflare's (status, body after redaction, whitelisted headers) plus
  `X-Aqmas-Grant-Used`, and for writes `X-Aqmas-Snapshot-Before`/`-After` and repeated
  `X-Aqmas-Warning`. `X-Aqmas-Dry-Run: true` (answers and refusals) marks a call aqmasd treated
  as a dry run: a zone ruleset write whose query asks Cloudflare for one (`docs/CLOUDFLARE.md`
  4.1). A `dry_run` parameter on any other call does not set it; the CLI marks `(dry run)` from
  this header only.
- aqmasd's own refusals are Cloudflare-shaped so tools print them:
  `{"success":false,"errors":[{"code":10403,"message":"aqmas <code>: <text>"}],"messages":[],"result":null}`
  with `X-Aqmas-Error: <code>`: `no_grant` (403: no offered grant covers the call, "no grant
  covers it: ask with …"; with `X-Aqmas-Needs-Scope: <scope> <scope_params>` when a grant
  could: a named scope, `cf.admin`, or `cf.call method=…;path=…` for a call only a grant for
  that call may make), `guard_rail` (403, or 409 for a stale tunnel config: a guard rail
  refused the write; `X-Aqmas-Needs-Scope: cf.call method=…;override=<guard>;path=…` when a card
  may pass it), `denied` (403: the owner's deny-list has the call, "the owner's
  deny-list has this: entry \"…\"" or "preset entry \"…\" (reason)", or another account; no
  grant can make it), `bad_path`/`bad_request` (400), 405, 413,
  `rate_limited` (429, `Retry-After`), `upstream` (502).
- Synthetic: `GET /user/tokens/verify`, `GET /user`, `GET /memberships`, `GET /accounts`
  (CLOUDFLARE.md 3.2).
- Overrides: `X-Aqmas-Override: <guard>[,...]` with a `cf.admin` grant, naming overridable
  guards when the item sets `admin_guard_rails` (a never-overridable one then answers 400 with
  the card to ask for in `X-Aqmas-Needs-Scope`, or without one when no card can pass it:
  `ruleset-phase`, or a guard `guards_not_requestable` lists); without it `cf.admin` runs no guard rail at
  all, and any known guard is accepted and changes nothing. With a `cf.call` grant it may name only guards the grant passes (it
  changes nothing); with any other grant the header is refused (400).

### 5.6 CLI (`aqmas cf ...`)

Every subcommand takes the item's path as its first argument (`aqmas cf request
acme/cloudflare/main cf.dns.edit zone=acme.example`), or `--item PATH`; a path is three
`[a-z0-9-]` segments without a leading `/` (scopes start with `cf.`, API paths with `/`, methods
are upper case). Without it the host's only item, as before. `aqmas cf items [--json]` lists the
items (404: the broker is older). `env`, `curl` and the shim serve one item per run (its grants,
its `CLOUDFLARE_ACCOUNT_ID`); without a path and with grants on several items the CLI refuses
locally ("name the item"). Cached child tokens are keyed by item. `held` and `mixed_items`
exit 3. The forms below show the personal item without a path.

- `aqmas cf scopes [--json]`: the catalogue.
- `aqmas cf request SCOPE [key=value...] [--mode proxy|token] [--ttl 2h] [--why TEXT] [--json]`:
  request, print approve URL + Ref, wait; prints the grant id and validity. `--why` is
  required when stdin is not a terminal (as for `ssh`).
- `aqmas cf api METHOD PATH [--data @FILE|@-|TEXT] [-H 'Name: value'] [--grant ID]...
  [--override GUARD] [--raw] [--why TEXT]`: one call through the proxy. PATH is relative to
  `/client/v4` (a full `https://api.cloudflare.com/client/v4/...` URL is accepted). Without
  `--grant` it offers all of the host's active proxy grants. A GET with no grant at all
  auto-requests `cf.read`. On `no_grant` it prints the `X-Aqmas-Needs-Scope` hint as a ready
  `aqmas cf request ...` command line. Body to stdout (pretty JSON unless `--raw`), aqmas
  headers (grant used, snapshots, warnings) to stderr. Exit 0 on 2xx, 1 on an upstream non-2xx,
  3 on an aqmas refusal (`no_grant`, `denied`, `guard_rail`), 5 unreachable.
- `aqmas cf env [--grant ID]... [--request SCOPE [k=v...]]... [--ttl D] [--why T] -- CMD...`:
  starts the local shim on `127.0.0.1:<random>` and runs CMD with
  `CLOUDFLARE_API_BASE_URL=http://127.0.0.1:<port>/client/v4`, `CLOUDFLARE_API_TOKEN` and
  `CF_API_TOKEN` = a random per-run bearer, `CLOUDFLARE_ACCOUNT_ID`/`CF_ACCOUNT_ID`, `CF_API_BASE`
  = the base URL; unsets `CLOUDFLARE_API_KEY`, `CLOUDFLARE_EMAIL`, `CF_API_KEY`, `CF_API_EMAIL`.
  The shim accepts only requests with that bearer and `Host: 127.0.0.1:<port>` (JWT-passthrough
  upload paths excepted, where the upload JWT is forwarded), forwards them to the proxy with
  mTLS and the grant list, and exits with CMD. Exit status = CMD's.
- `aqmas cf curl [aqmas flags] [--] [curl args...]`: `aqmas cf env -- curl` with every
  `https://api.cloudflare.com/client/v4` URL argument rewritten to the shim and the shim bearer
  added from a 0600 header file (`-H @file`, never on the command line).
- The shim also refuses requests carrying a browser `Origin` header, and adds `127.0.0.1` to
  CMD's `NO_PROXY`.
- `aqmas cf token SCOPE [key=value...] [--ttl D] [--why T] [-- CMD...]`: a token-mode grant.
  With CMD: runs it with `CLOUDFLARE_API_TOKEN`/`CF_API_TOKEN` = the child token and the
  account id (never printed). Without CMD: prints the token to stdout only when stdout is not a
  terminal or with `--print`. The token is cached 0600 under the cache dir for reuse by the same
  Unix user until 2 min before expiry, then deleted.
- `aqmas cf snapshot list [--object KEY] [--type T] [--grant ID] [--json]`,
  `aqmas cf snapshot get ID [-o FILE]` (content as pretty JSON).
- `aqmas cf end [--grant ID]... [--json]`: end this host's active grants on the item at once
  (`POST /v1/cf/grants/{id}/end` for each), or only the grants named; no owner tap. Without a
  path and with grants on several items it refuses locally ("name the item"). Prints one line
  per grant (`ended ...`, with what happened to a child token; `skipped ID: ...` for one that
  was no longer active or not found) and drops ended token grants from the local token cache.
  `--json`: `{item, ended: [CFGrantEnded], not_ended: [{id, reason: not_active|not_found}]}`.
  Exit 0 when every grant asked about has ended or was no longer active, 1 when a named grant
  is not found (not this host's, or not on the item; the others are still ended), 2 usage. An
  older broker (the route answers a plain 404) is an error saying to ask the owner to revoke.
  `aqmas cf request` prints the `aqmas cf end PATH --grant ID` line for every grant it gets,
  and for `cf.admin` a reminder on stderr to end it as soon as the work is done.
- `aqmas list` shows Cloudflare grants (scope, params, mode, validity).

### 5.7 Web API additions

- `PendingItem` of kind `cloudflare` carries `cloudflare: PendingCloudflare {scope, params,
  scope_params, mode, ip_condition, title, description, risk (low|medium|high|admin),
  standing_allowed, permissions?, notes?, item, account_id, account_name?, token_digest?}`
  (`item` and `account_id` are also in the signed scope binding; `account_name` and
  `token_digest` are context, not signed); `ssh` is absent; `risk` is `normal` for low/medium,
  `high` for high/admin. `ttl_requested`/`ttl_max` as for SSH.
- `StandingApproval` and `GrantSummary` carry `scope`, `scope_params`, `mode` for Cloudflare,
  and `item`, the path of the Cloudflare item (also signed in the scope binding, `scoped_facts`).
- Challenges/decisions use the same endpoints (`/api/ui/requests/{id}/challenge|decide`,
  `/api/ui/standing/{id}/...`, `/api/ui/grants/{id}/...`) with the 5.4 canonical text.
- After every Cloudflare decision aqmasd pushes what it applied:
  `aqmas: approve cloudflare cf.dns.edit (proxy) for hosta, ttl 7200s, standing 0h [ref ABC123]: zone=example.com`.
  The scope parameters come last and are the only part that is shortened
  (NOTIFICATIONS.md "After a decision: what was applied").
- Audit entries for Cloudflare: `cf_auto_approve`, `cf_write`, `cf_refused`, `cf_token_mint`,
  `cf_token_delete`, `cf_token_orphan` (object `grant:<id>` or `request:<id>`).

### 5.8 Cloudflare from the web

Decision `261203-141315-01`; how-to: [CLOUDFLARE.md](CLOUDFLARE.md) §8.1. Sealed brokers only
(every route but the view answers 404 unsealed); the global owner's session; the item is
`personal/dns-cdn/proxy`, its set ID derived from the owner handle (`set_id` in the view).
Everything in this section is the personal item's: what its changes end ("every Cloudflare
grant ...", the counts) is the personal item's grants, rules, requests and windows only; the
other items' are §5.9. A change of the personal item's account or guard rails also ends the
grants of every other item on that account, and an item whose rails then differ is held
(§5.9). Wire
types: `internal/api/cloudflare_web.go`.

- `GET /api/ui/cloudflare` → `CFWebView {available, reason?, mode: off|file|web, organisation,
  path, set_id, pinned_sha256, review_waiting, restart_required, config: CFWebConfig|null,
  token: CFStoredToken|null, bucket_open, warnings[], scopes: CFScopeInfo[] (built-in, no
  overrides; `cf.call` last), token_revision, rollback?: {anchor_repins, anchor_sha256, repins,
  pinned_sha256, reason}, lists?: CFDenyLists {legacy_preset, preset[], exact_call_only[],
  guards?[]}}`.
  `lists` (0.25.0): the preset's entries, the built-in exact-call-only entries and every guard
  rail (`guards`: entry its name, reason what it protects) as `{entry, reason, kind?}`, and
  `legacy_preset`, true on a broker upgraded from a release with a
  built-in deny-list (a configuration that does not set `deny_preset` keeps the preset there).
  `GET /api/ui/cloudflare/items` carries the same `lists`. `token` is present whenever the `cf-proxy` bucket holds a
  record; `known: false` for one sealed at seal-import that no Look up has checked yet.
- `CFWebConfig {account_id, zones[], tunnels[], d1_databases[] ({name,id}), worker_bindings[]
  ({script, pages_project, allow[]}), protected_access_hostnames[], protected_dns_names[],
  traefik_origin, traefik_plain_origins[], email_forward_allow[], scopes: {name:
  {disabled, max_ttl_seconds, default_ttl_seconds, no_auto_approve, no_standing, extra_deny[]}},
  deny?[], deny_preset?, exact_call_only?[], no_builtin_exact_call_only?, admin_guard_rails?,
  exact_call_only_shapes?, guards_not_requestable?[]}`
  in one canonical form: lists sorted (objects by name, bindings by script then project),
  hostnames and addresses lower case without a trailing dot and without duplicates, scope
  entries with nothing set dropped, every list present except the seven deny-list and guard-rail fields
  (0.25.0), which are left out when empty or false, so that configurations stored before them
  keep their form. The broker's `normalCFWeb` is the
  rule; `web/src/cfweb.ts normalConfig` mirrors it.
- `POST /api/ui/cloudflare/token/check {attempt_id, enc, ciphertext}`: the pasted token
  `{"token": "..."}` sealed to a Vault attempt (`POST /api/ui/seal/vault/attempt`, purpose
  `cf-proxy`, target the set ID). The broker asks Cloudflare (`GET /user/tokens/verify`, else
  `GET /accounts` and `/accounts/{id}/tokens/verify`) and answers `CFTokenCheck {kind:
  user|account, token_id, digest, status, not_before, expires_on, accounts[], dangerous[],
  warnings[]}`; 400 for a token Cloudflare does not accept, one not `active`, expired, not yet
  valid or reaching no account. `dangerous` lists `api-tokens` and `memberships` when
  `GET /user/tokens` or `GET /memberships` answer 200. The check stays with the attempt for
  five minutes.
- `POST /api/ui/cloudflare/discover {attempt_id, account_id}` → `CFDiscovery {account_id,
  zones[], tunnels[], d1_databases[], scripts[], pages_projects[], r2_buckets[],
  kv_namespaces[], probes[] ({key, title, ok, status, scopes[]}), notes[], new, gone,
  partial[]}` with the pasted token (no tap). Names and IDs only; entries with IDs the
  configuration would refuse are left out and counted in `notes`. Zones, tunnels and D1
  databases are read page by page, at most 200 each. `new` and `gone` are `{zones[],
  tunnels[], d1_databases[]}` of `{name, id}` (decision `261215-140000-01`). `new` holds what
  Cloudflare lists that the configuration compared with does not name, each under the name the
  broker proposes (valid, and unique beside the names configured). `gone` holds what that
  configuration names that Cloudflare no longer lists. `partial` lists the lists (`zones`,
  `tunnels`, `d1_databases`) Cloudflare did not answer in full; nothing in them counts as
  gone. The comparison is with the personal item's configuration while Cloudflare is on (and
  of the same account), else with nothing, so everything is new. A Look up's `lookup`
  (`CFApplied`, `CFItemApplied`) carries the same fields, compared with the item's
  configuration. Neither changes it.
- `POST /api/ui/cloudflare/preview` and `.../challenge`, body `CFChange {action, pinned_sha256,
  token_revision, attempt_id?, account_id?, config?, acknowledged?}`. The preview answers
  `CFPreview {action, repin, pinned_sha256, config_sha256?, old, new, review?, ends?, counts
  {grants, standing, requests, windows}, warnings[]}` (no tap, nothing changes); the challenge
  must carry `config` exactly as the preview returned it (400 otherwise) and answers a
  `ChallengeResponse` whose `open` names the SSH CA (re-pin actions, instant) or the
  `cf-proxy` bucket (`lookup`, instant). `POST /api/ui/cloudflare/finish {challenge_id,
  assertion, open?}` → `CFApplied {ok, action, pinned_sha256, restart_required, lookup?,
  token?}`.
- Actions: `setup` (mode off; a checked attempt; `config.account_id` = `account_id`;
  `acknowledged` = the check's `dangerous`), `configure` (mode web; another configuration of
  the same account), `token-replace` (mode web or file; a checked attempt reaching the
  configured account; with another account and a `config` on a web broker it re-pins too),
  `remove` (mode web), `lookup` (mode web or file; `account_id` the configured one; at most one
  per ten seconds, 429; it holds no lock across its upstream calls), `confirm` (only while
  `rollback` is set: the configuration pin was found behind its anchor at start, decision
  `261203-151653-01`; `pinned_sha256` the pin; it ends every Cloudflare grant, rule, request and
  window and serves the pin's own configuration, the one `config` shows while held; it is accepted
  while a configuration review waits or a restart is due, and is the only change accepted while
  `rollback` is set besides `lookup`; when that configuration cannot be built at once it is
  committed anyway and `restart_required` asks for a restart).
  The token revision only grows: a removal keeps it. A check, discovery or Look up has an overall
  90-second deadline. A successful setup or Replace spends its attempt (discovery with it then
  answers 409). Refused with 409 while Settings → Configuration has a review waiting,
  while a change waits for a restart, when the configuration file changed since the start, or
  when `pinned_sha256` or `token_revision` is not the broker's.
- The text: a v3 review of object `cloudflare` (`v, object, action, id, installation, epoch,
  issued_at, nonce`) plus, as present for the action: `attempt_id`, `recipient`, `token` (the
  `CFTokenFacts` as a canonical-JSON string), `account` (`{"id","name"}` as a string),
  `acknowledged`, `old_token` (`{"digest","token_id"}` as a string), `account_id` (lookup),
  `token_revision` (the revision the change makes; lookup: the current one; not for
  configure and remove), `ends` (not for lookup), and for a re-pin `pinned_sha256`,
  `config_sha256`, `review` (the configuration review JSON the re-pin applies), `old` and
  `new` (the configuration as canonical-JSON strings, `""` for none). `id` is the new
  fingerprint for a re-pin, else the set ID. `confirm` signs instead `pinned_sha256`, `repins`,
  `anchor_repins`, `anchor_sha256`, `reason`, `config` (canonical-JSON string, `""` for none)
  and `ends`, with `id` the pin. `ends` is one of:
  `nothing: Cloudflare was not set up` (setup),
  `nothing: grants continue, and the broker's calls use the new token` (same-account Replace),
  `every Cloudflare grant, every "approve similar" rule for Cloudflare, every pending Cloudflare
  request and every open approval window that includes Cloudflare end` (every other change).
  The finish rebuilds the text from the state at that moment and applies only when it is
  byte-identical.
- Audit: `config_rollback` (at start), `cf_confirm`, `cf_setup`, `cf_configure`, `cf_token_replace`, `cf_remove` (account, token id and
  digests, old and new fingerprint, changed keys, what ends, passkey, nonce), `cf_lookup`;
  each re-pin also appends its `config_repins` row. Every change is announced on ntfy and to
  every browser.

### 5.9 Cloudflare items in any organisation (web)

Decision `261205-093808-01`; how-to: [CLOUDFLARE.md](CLOUDFLARE.md) §8.2. Sealed brokers
only; the global owner's session. Wire types: `internal/api/cloudflare_items.go`; the page's
verifier: `web/src/cfitems.ts` (vectors shared with Go:
`web/test/fixtures/cf-item-vectors.json`).

- `GET /api/ui/cloudflare/items` → `CFItemsView {available, reason?, items: [CFItemView],
  organisations: [{id, slug, title, scope: ready|untested|missing, services: [{id, slug,
  title}]}], personal_account, personal_path, scopes: CFScopeInfo[]}`. `CFItemView {set_id,
  path, org_id, organisation, service_id, service, name, title, account_id, account_name,
  chain_n, chain_sha256, config: CFWebConfig|null, token: CFStoredToken, token_revision,
  bucket_open, held, held_kind: ""|anchor|chain|token|rails, shared_with[] (the other items on
  the account by path, the personal item included), rails_from (the personal item's path when
  it is on the account: the rails are its, read-only), auto[] (scopes without a tap now),
  counts {grants, standing, requests, windows}, warnings[]}`.
- `POST /api/ui/cloudflare/items/token/check {set_id, attempt_id, enc, ciphertext}`: as 5.8
  (`purpose` `cf-proxy`, target `set_id`: an item's, or a new 32-hex ID the page chose that no
  catalogue object has), plus the one-account rule: 400 when `GET /accounts` lists more than
  one account, or, for a user token, an unfiltered `GET /zones` lists a zone of another
  account (the fix in words). → `CFTokenCheck`.
- `POST /api/ui/cloudflare/items/discover {set_id, attempt_id, account_id}` → `CFDiscovery`
  (a setup: compared with nothing, so `new` is everything listed).
- `POST /api/ui/cloudflare/items/preview` and `.../challenge`, body `CFItemChange {action,
  set_id, chain_sha256, token_revision, attempt_id?, account_id?, config?, acknowledged?,
  org_id?, service?, service_title?, name?, title?, auto?, set_ids?}`; the preview answers
  `CFItemPreview {action, set_id, path, org_id, service_id, new_service, service_title, title,
  chain_n, chain_sha256, config_sha256, token_revision, old, new, shared: [CFItemRef],
  shared_with[], auto[], hosts[], items: [CFItemRef], ends, counts, warnings[]}` with `CFItemRef
  {set_id, path, chain_n, chain_sha256, config_sha256, reason?}`. The challenge must carry
  `config` exactly as the preview returned it; its `open` names the SSH CA when the change
  appends chain rows (setup, configure, remove, a confirm that rewrites rails) and the item's
  bucket for `lookup`. `POST /api/ui/cloudflare/items/finish {challenge_id, assertion, open?}`
  → `CFItemApplied {ok, action, set_id, path, chain_sha256, lookup?, token?}`.
- Actions:
  - `setup`: `org_id` (any organisation), `service` (an existing application service's slug,
    or a new one with `service_title`; never `personal/dns-cdn`), `name`, `title`, a checked
    attempt for `set_id`, `account_id` (the token's only account), `acknowledged`, `config`
    (that account; its guard rails must be the account's: the personal item's when it is on the
    account, else those of its items), `auto` (a subset of `cf.read`, `cf.cache.purge`, not
    disabled by the configuration). The organisation needs a tested key (`scope_missing`,
    `scope_untested`). Writes the set (and service), the `cf_items` row, the `cf-proxy` bucket
    with the token sealed to it, the policy rows at the organisation's current revision and
    chain row 1.
  - `configure`: `chain_sha256` = the head; another configuration of the same account. When
    the guard rails change, every other item on the account gets a row with the new rails
    (`shared`) and its grants end too; refused when the personal item is on the account (change
    them there) or another item there is held for its anchor or chain.
  - `token-replace`: `token_revision`; a checked attempt reaching the item's account (only);
    ends nothing; clears a token hold.
  - `remove`: `chain_sha256`; appends the `removed` row, deletes the bucket and the
    `cf_items` row, archives the set under a tombstone slug (the path is free again).
  - `lookup`: `token_revision`, `account_id` the item's; at most one Look up per ten seconds
    (shared with 5.8); a token found reaching another account holds the item.
  - `confirm`: `set_id` and/or `set_ids` (Confirm all): items held for their anchor (the anchor
    moves to the chain's head) or their rails (a row with the personal item's rails is
    appended); ends what they had. Items held for their chain cannot be confirmed (remove
    them); a token hold ends with Replace.
- The text: a v3 review of object `cloudflare-item` (`v, object, action, id, installation,
  epoch, issued_at, nonce`), `id` the set ID (`held-items` for confirm), plus: `set_id, path,
  org_id, service_id` (not for confirm) and per action — setup: `title, new_service,
  service_title, attempt_id, recipient, token, account, acknowledged, token_revision (1), new,
  config_sha256, shared_with[], auto[], hosts[] (the hosts admitted to the organisation that
  get the automatic scopes at once), ends`; configure: `chain_n, chain_sha256, old, new,
  config_sha256, shared (CFItemRef[] as canonical JSON), shared_with[], ends`; token-replace:
  `attempt_id, recipient, token, account, acknowledged, old_token, token_revision, ends`;
  remove: `chain_n, chain_sha256, old, old_token, ends`; lookup: `account_id,
  token_revision`; confirm: `items` (CFItemRef[] as canonical JSON), `ends`. Nested values are
  canonical-JSON strings as in 5.8. `ends` is one of `nothing: the item is new`, `every grant,
  every "approve similar" rule, every pending request and every open approval window of this
  item end`, `... of every item listed in shared end, and this item's`, `... of every item
  listed end` (confirm), and the 5.8 same-account Replace words. The finish rebuilds the text
  from the state at that moment and applies only when it is byte-identical.
- Chain rows: `cf_item_configs(set_id, n, prev_sha256, config, sha256, org_id, service_id,
  account_id, signed, signer, assertion, signature, at)`, the SSH CA's signature over
  `aqmas-cf-item-config-v1 ‖ set ‖ org ‖ service ‖ account ‖ n (uint64) ‖ prev ‖ sha256`
  (each field length-prefixed, as the re-pin message); the anchor `<data_dir>/cf-items.head`
  is `{set_id: {n, sha256}}`.
- Audit: `cf_setup`, `cf_configure`, `cf_token_replace`, `cf_remove`, `cf_lookup`,
  `cf_confirm` (object `set:<id>`, detail with the path), `cf_held` (an item held: anchor,
  chain or token; pushed once for a token), `cf_item_end` (the personal item's rails or account
  changed). Every change is announced on ntfy and to every browser.

# Buckets

Seal format 2, schema 9 ([BUCKETS.md](BUCKETS.md); procedures in
[SEAL-OPERATIONS.md](SEAL-OPERATIONS.md)). Session, CSRF and Access requirements are
unchanged. There is no unlock: format 1's `/api/ui/seal/unlock/*`, the `lock` control action
and the combined `unlock-window` ceremony are gone. Binary values are unpadded base64url;
`raw` below means the decoded bytes. Context strings:

    T2(role, f1, …, fn) = F("aqmas-seal") ‖ F(u64be(2)) ‖ F(role) ‖ F(f1) ‖ … ‖ F(fn)
    F(x) = u32be(len(x)) ‖ x

Routes under `/api/ui/seal/` answer 404 on an unsealed installation, 423 `locked` on a
format-1 store awaiting migration, and 409 while a stage is in progress (except status,
drill, stage and the `activate` control action). An operation that needs a closed bucket
answers **423 with error code `locked`**: agents get "*label* is closed: waiting for the owner
to reopen it" and keep their deadline; an approval that must open a bucket but carries no
`open` gets "this approval must open *labels*" (for a passkey that opens only from remembered
browsers: "… this browser is no longer remembered for this passkey …"). At most 60 open
attempts a minute and 64 pending (429 `rate_limited`).

## Open descriptor and bound challenge

A challenge whose action needs buckets returns `ChallengeResponse {challenge_id, canonical,
public_key, open: {descriptor, browsers?}}`; its finish takes `open` next to `challenge_id`
and `assertion` (`browsers`: [Remembered browsers](#remembered-browsers)):

| Challenge | Actions that carry `open` | Finish |
|---|---|---|
| `POST /api/ui/requests/{id}/challenge` | `approve` (SSH; Cloudflare proxy mode) | `POST /api/ui/requests/{id}/decide` |
| `POST /api/ui/enrollments/{id}/challenge` | `approve` | `POST /api/ui/enrollments/{id}/decide` |
| `POST /api/ui/seal/batch/challenge` | a batch with an approval | `POST /api/ui/seal/batch/finish` |
| `POST /api/ui/seal/windows/open/challenge` | sets with SSH or Cloudflare proxy | `POST /api/ui/seal/windows/open/finish` |
| `POST /api/ui/seal/env/challenge` | `approve` | `POST /api/ui/seal/env/finish` |
| `POST /api/ui/seal/vault/challenge` | `reveal`, `sign-approve` | `POST /api/ui/seal/vault/finish` |
| `POST /api/ui/seal/control/challenge` | `renew-leaf`, `reopen`, `rekey` | `POST /api/ui/seal/control/finish` |
| `POST /api/ui/seal/passkeys/challenge` | `register`, `enable`, `remember` (scopes that already have a key) | `POST /api/ui/seal/passkeys/authorize` |

Every other challenge keeps `challenge = SHA-256(canonical)`. The descriptor is canonical JSON
(sorted keys, no whitespace, no HTML escaping) with exactly these keys:

    {"attempt_id","buckets":[{"hold","id","kind","label","scope","until"}…],"epoch",
     "installation","object":"bucket-open","purpose":"approve","recipient","scopes","v":1}

* `attempt_id`, `epoch` (this boot), `installation`, each bucket `id`: 32 bytes.
* `recipient`: a fresh 65-byte P-256 point (uncompressed SEC1) for this ceremony only: single
  use, bound to the session and purpose, two minutes.
* `scopes`: one or two, `installation` first, then organisation IDs sorted. An action needing
  buckets of three scopes is refused (400): split it.
* `buckets`: sorted by raw ID. `kind` is `ssh-ca`, `internal-ca`, `cf-proxy`, `env-set` or
  `signer`; `label` the display path; `hold` the card text of what keeps it open afterwards
  (`; `-joined); `until` the latest RFC 3339 end, or `""` for an event (revoke, collect,
  restart). Every bucket's `scope` is in `scopes`. `buckets` is `[]` when the tap opens only
  scope keys (passkey enable, rekey of an empty scope).
* `rekey_salt` (seal-control `rekey` only, and then always): a fresh 32-byte salt. The
  descriptor then names exactly one scope; every `evalByCredential` entry is
  `{"first": salt(scope), "second": rekey_salt}`, and the packet carries
  `F(KEK_1) ‖ F(KEK_rekey)` where `KEK_rekey` is derived as below with the same scope and
  `rekey_salt` as the salt. The broker opens the old scope key with `KEK_1` and wraps the new
  one under `KEK_rekey` (BUCKETS.md §7). The page accepts `rekey_salt` only on a rekey card
  and refuses a rekey descriptor without it or a `second` input that differs.

The WebAuthn challenge is

    SHA-256(T2("open-challenge", SHA-256(canonical), SHA-256(descriptor)))

`public_key.extensions.prf.evalByCredential` maps each owner passkey that has wraps for
**all** the descriptor's scopes to `{"first": salt(s1), "second": salt(s2)}` (32-byte salts,
descriptor order; `second` only for two scopes), even when the buckets are open.
`allowCredentials` lists those passkeys, plus every other owner passkey when every needed
bucket is open at challenge time (a window open lists only its chosen credential). With no
passkey able to open them the challenge is refused (423).

The page parses the descriptor (exact key set, `v` 1, 32-byte IDs, 65-byte recipient starting
`0x04`, one or two scopes), checks its re-serialisation equals the string, recomputes the
bound challenge and compares it with the options, checks every `evalByCredential` entry has
exactly one 32-byte salt per scope, and shows the buckets (label, hold, until) on the card.
After the tap, with `getClientExtensionResults().prf.results.first` (and `.second` for two
scopes), for each scope *i*:

    KEK_i = HKDF-SHA256(ikm = PRF result_i, salt = raw installation,
                        info = T2("scope-kek", raw installation, utf8(rpId),
                                  raw credential ID, utf8(scope_i), raw salt_i), 32)

and sends `open: {attempt_id, enc, ciphertext}`: RFC 9180 base mode,
DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM, to `recipient`, with

    info      = T2("hpke-open", raw installation, utf8(purpose))
    aad       = T2("open-aad", raw attempt ID, raw epoch, bound challenge (32 bytes), raw credential ID)
    plaintext = F(KEK_1) ‖ F(KEK_2 or "")

`enc` is 65 bytes. The page wipes PRF results and KEKs and never puts PRF results in the
assertion's `clientExtensionResults` (the broker refuses extension output it does not
expect). If the passkey returned no PRF results the page sends no `open`; the broker then
succeeds only when every needed bucket is already open. An `open` on a challenge without a
descriptor is refused (400); a packet sent while everything was open is consumed and
discarded only when it names this challenge's own `attempt_id` (another pending tap's attempt
is left alone).

The broker verifies the assertion over the bound challenge, consumes the attempt, opens the
packet, unwraps the signing passkey's scope wraps (marking them tested), re-reads each closed
bucket and refuses (409, "changed since the review") one whose key pair changed since the
challenge (a rekey in between), unwraps exactly the descriptor's closed buckets, wipes scope
keys and KEKs, holds the buckets for the apply, then keeps the descriptor's holds (or releases
them on failure). A failure anywhere opens and applies nothing.

**Scope-enrol descriptors** (passkey enable and test, recovery enrolment, staging) have the
same keys plus `credential_id` (the only allowed credential) and `salts` (one 32-byte salt per
scope, aligned), with `object` `"scope-enrol"`, `buckets` `[]` and `purpose` `enrol`, `test`,
`stage` or `migrate`. Their options carry `extensions.prf.eval {first, second?}` (not
`evalByCredential`) and `allowCredentials` = that credential. The bound challenge, KEK and
packet are as above with the descriptor's `purpose` in `info`. `migrate` adds
`legacy {installation, mk_version, prf_salt}` and exactly one scope (`installation`): PRF
`first` is `legacy.prf_salt`, `second` is `salts[0]`, and the packet's first slot carries the
format-1 KEK (HKDF over the first PRF output, salt = raw legacy installation, info = the
suite-1 tuple `mk-kek`, legacy installation, rpId, credential ID, `mk_version`, `prf_salt`),
the second the scope KEK.

## Seal status

`GET /api/ui/seal/status` (session):

    {"mode", "installation", "epoch",
     "scopes":   [{"scope","title","buckets","has_key","tested"}],
     "buckets":  [{"id","kind","label","scope","scope_title","open","opened_at"?,
                   "holds":[{"kind","ref","reason","until"?,"since"}],
                   "paused":[{"kind","ref","reason"}]}],
     "passkeys": [{"id","name","current","prf","had_prf","mode","scopes":[{"scope","tested"}],"opens","of","missing",
                   "browsers":[{"id","key","label","created_at","last_used_at"?,"scopes":[{"scope","tested"}]}]}],
     "active_windows"?, "profiles"?, "verified_access"?, "leaf_expires"?, "leaf_repair"?,
     "stage"?}

* `mode`: `unsealed` (only the empty lists), `buckets` (format 2 serving),
  `migration-required` (a schema-8 format-1 store under this binary: sign-in, queueing,
  deny/revoke and Setup only), `setup` (seal import or bucket migration staging) or
  `activated` (staging committed, the process is about to exit). Scopes, buckets and passkeys
  are filled in mode `buckets` for an owner session.
* `scopes`: the installation and every organisation, with or without a scope key.
* Hold `kind`: `instant`, `grant` (Cloudflare proxy grant), `env` (release until collected,
  at most 10 minutes), `sign` (signing grant), `standing`, `auto` (Cloudflare auto-approval:
  added only by a tap whose card said "re-arms Cloudflare auto-approval"; ends at restart,
  Close all, or when the set's policy no longer auto-approves any scope) or `window`. `paused` lists live users of the bucket (grants, env releases,
  signing grants, standing rules) without a hold on it: they wait for a **Reopen**.
* Per passkey: `id` as in `PasskeyInfo`; `prf` true when it holds any PRF scope wrap; `opens` the
  number of buckets in its scopes, `of` all buckets; `missing` the scopes it has no wrap for.
  `had_prf`: it has, or once had, a PRF wrap (sticky until the passkey is removed; such a
  passkey is refused the remembered-browser path).
  `mode` says how it opens buckets: `prf` (its own secret), `browser` (only from the
  remembered browsers in `browsers`; `scopes` is then the union over them, `tested` when some
  browser's wrap is) or `""` (nothing). `browsers[]`: `id` the key's fingerprint
  (`hex(SHA-256(public key)[0:16])`), `key` its public half (65 bytes, base64url), `label`,
  `created_at`, `last_used_at` (the last tap that opened from it), and the scopes it has a
  wrap of.
* `stage` (mode `setup`, owner session): `{source: "unsealed"|"format-1", scopes:[{scope,
  title, buckets, wrapped, tested}], drilled, drill_key, manifest?, legacy_unlocked,
  dropped?, choices:[{id, name, credential_id, legacy?: {mk_version, prf_salt,
  installation}}]}`. `manifest` appears once every scope is wrapped and tested and the drill
  passed; `choices` are the passkeys that may take the next step (for `format-1`, before the
  old store is open, only format-1 unlock passkeys).

## Seal control

`POST /api/ui/seal/control/challenge {action, buckets?, scope?}` → `ChallengeResponse`;
`POST /api/ui/seal/control/finish {challenge_id, assertion, open?}` → `{ok}`.

| `action` | Input | Signed fields | Opens | Effect |
|---|---|---|---|---|
| `close-all` | nothing | `open_buckets` (count) | nothing | Wipes every open bucket and hold, ends every window, drops pending attempts and capability stages |
| `renew-leaf` | nothing | `repair` (JSON string: `ca_pin`, `configured_sans`, `effect`) | `internal-ca`, instant | Renews the agent TLS leaf; the broker then restarts (everything closes) |
| `reopen` | `buckets`: 1–16 sorted, unique bucket IDs | `buckets` `[{id, label}]` | those buckets | Keeps each open with the holds of its live users |
| `rekey` | `scope` (with a key) | `scope`, `scope_title`, `bucket_count` | every bucket of the scope (an empty scope: its key alone) | New scope key and bucket keys, records re-encrypted, drafts dropped, the scope's buckets closed, only the tapping passkey keeps a wrap (a remembered browser: only that passkey with that browser key): of the new key, at the descriptor's `rekey_salt`, **untested** until it next opens (test it: `test` below). Requires `open` with both KEKs; returns `{ok, buckets}` |
| `activate` | nothing (mode `setup`, stage ready) | `manifest` (the format-2 manifest JSON string) | nothing | Commits the stage; the process exits. A plain signature: challenge `SHA-256(canonical)`, `open` refused, a passkey not pinned by the runner refused |

## Passkey capabilities

Session routes under `/api/ui/seal/passkeys/` (BUCKETS.md §7):

1. `challenge {action, nickname, capability, credential_id, scopes}`: `action` `register`,
   `enable`, `disable` or `test`; `capability` `unlock` (one or two `scopes`, installation
   first) or `approve-only` (none); `credential_id` the target's raw ID, `""` for register;
   `nickname` the target's current nickname or the new one. Register/enable: the canonical
   carries an open descriptor (purpose `approve`, `buckets` `[]`, the listed scopes that
   already have a key), so the approving passkey must already open them; with none, a plain
   challenge. Test: a scope-enrol descriptor (purpose `test`) at the target's own salts.
   Disable: plain. `enable` of a scope the target already opens with a **tested** wrap is
   refused (409): a tested wrap is never replaced.
2. `authorize {challenge_id, assertion, open?}` → register: `{registration_id, public_key}`
   (creation options, PRF requested); enable: `{registration_id}`; disable: `{ok}` (deletes
   the target's wraps for the listed scopes, or all; refused when no other passkey has a
   **tested** wrap of such a scope); test: `{ok, scopes}` (marks the wraps tested).
3. `create {registration_id, credential}` → `{ok}` (register only; an approve-only
   registration is committed here).
4. `evaluate {registration_id}` → `ChallengeResponse` with canonical object `passkey-enrol`
   and a scope-enrol descriptor (purpose `enrol`, the target credential, fresh salts). A
   listed scope without a key gets one now (fresh key pair and recovery wrap).
5. `finish {registration_id, challenge_id, assertion, open}` → `{ok, scopes}`: the broker
   wraps each open scope key under the target's KEKs and wipes it.

Repeat from step 1 for further scopes, two per round. A stage is bound to the session,
expires after five minutes (its opened scope keys are wiped then, by its own timer and by the
15 s reconcile pass) and is lost on restart (at most 16 pending). **Create** (Security → Buckets, or Vault → Add item)
for a new organisation's scope is `enable` of the signed-in passkey for that scope (two
taps). Until some passkey's wrap of a new scope has opened once (`test`, three taps in all),
creating its first bucket is refused (409 "test the new scope first").

## Remembered browsers

A passkey without PRF opens buckets from a browser profile that holds a key of its own
(BUCKETS.md §13). The browser key is a P-256 key pair whose private half never leaves the
browser; `browser_key` below is its public half (65 bytes, uncompressed SEC1, base64url) and
`browser_key_id` its fingerprint, lowercase hex of the first 16 bytes of its SHA-256.

**Passkey-capability actions** (the routes of [Passkey capabilities](#passkey-capabilities);
`challenge` takes two more fields, `browser_key` and `browser_label`):

| `action` | Input | Canonical adds | Tap | Effect |
|---|---|---|---|---|
| `remember` | `capability: "unlock"`, one or two `scopes`, `browser_key`, `browser_label` (1–64 printable characters, single spaces; it replaces the label of a browser already remembered for that passkey) | `browser_key`, `browser_key_id`, `browser_label` | as `enable`: open descriptor for the scopes that have a key, signed by a passkey that opens them | `authorize` → `{registration_id}`; then `evaluate` and `finish` as for `enable` |
| `test` with `browser_key` | the scopes that browser has a wrap of | `browser_key`, `browser_key_id` | scope-enrol descriptor, purpose `test`, with `browser_key`; `salts` are the wrap IDs | `authorize` → `{ok, scopes}` after a [release](#release) by the same tap |
| `forget` | `capability: "unlock"`, `scopes: []`, `browser_key` | `browser_key`, `browser_key_id` | plain (`SHA-256(canonical)`), any passkey | `authorize` → `{ok}`: deletes the browser key record and its wraps |

The canonical of the three, in full (sorted keys; `browser_label` only for `remember`):

    {"action","browser_key","browser_key_id","browser_label","capability":"unlock",
     "credential_id","epoch","id","installation","issued_at","nickname","nonce",
     "object":"passkey-capability","scopes":[…],"v":3}

`evaluate` for a `remember` returns canonical object `passkey-enrol` with `browser_key` and
`browser_key_id` added, and a scope-enrol descriptor (purpose `enrol`) that carries
`"browser_key"`; its `salts` are the new wrap IDs. The PRF inputs are still sent: a passkey
that answers them has PRF and the page stops (BUCKETS.md §13.4). `finish` takes `open` with
one fresh random 32-byte KEK per scope in the usual packet; the broker stores the scope key
wrapped under it and the KEK sealed to `browser_key`.

Refusals: `remember` for a passkey that has, or ever had, a PRF wrap (409; the mark is
sticky, status `had_prf`), with a label another browser of that passkey has (409), or naming
a scope that browser already opens with a tested wrap (409); `enable` for a passkey that has remembered browsers
(409); `forget` of the only tested wrap of a scope (409); a malformed key or label, a
`browser_key` on another action, a label on anything but `remember` (400).

**Offer.** `open.browsers` on a bucket-open challenge: `[{credential_id, key_id, label}]`, the
passkeys (raw credential ID) and browser keys (fingerprint) that have a wrap of every scope
of the descriptor. Not signed: a hint for the card. Such passkeys are in `allowCredentials`.

### Release

`POST /api/ui/seal/browser/release {challenge_id, assertion, browser_key}` →
`{wraps: [{scope, id, sealed_kek}]}`, in the descriptor's scope order.

* `challenge_id`: a pending challenge of this session that carries an open (bucket-open, or
  a scope-enrol of purpose `test` naming this `browser_key`). It stays pending.
* `assertion`: the tap's assertion, as the finish will send it. It is verified against the
  tap's bound challenge like a finish (signature, origin, user verification, owner session),
  but nothing is consumed and no sign count or last use is recorded.
* The wraps returned are those of the **asserting passkey** and `browser_key`: `id` the wrap
  ID (32 bytes), `sealed_kek` (113 bytes) = HPKE base mode to the browser key,
  `info = T2("browser-kek", raw installation, rpId, raw credential ID, scope, raw wrap ID,
  raw browser key)`, empty AAD, plaintext the 32-byte KEK.
* Errors: 409 for an unknown, expired, finished or already released tap, for a tap of
  another session, for a tap whose challenge is no longer pending, and for a step that
  releases nothing (an `enrol` tap, a PRF `test` tap); 403 for an
  assertion that does not verify; 423 `locked` when this browser is not remembered for the
  asserting passkey or for one of the scopes; 429 after three attempts on one tap.

The finish that follows takes the usual `open` packet: `F(KEK1) ‖ F(KEK2 or "")` with the
KEKs opened from `sealed_kek` (a rekey: the old KEK, then a fresh random one). A browser-key
passkey's packet without a release on the same tap is refused (423), as is a finish signed
by another passkey than the release was for (403).

## Recovery (Security tab, rare path)

1. `POST /api/ui/seal/recovery/key {}` → `{attempt_id, recipient}`: a fresh broker key (two
   minutes, single use). The page seals the pasted identity text to it: HPKE base mode,
   `info = T2("hpke-open", raw installation, "recovery")`,
   `aad = T2("open-aad", raw attempt ID, raw epoch, "", "")`; `packet` =
   base64url(`enc ‖ ciphertext`).
2. `POST /api/ui/seal/recovery/challenge {mode, attempt_id, packet_sha256, credential_id?,
   scopes?, browser_key?, browser_label?}`: `mode` `drill` (plain challenge) or `enrol` (target `credential_id`, one or two
   `scopes` with a key; scope-enrol descriptor, purpose `enrol`, fresh salts, the target
   taps). `packet_sha256` is the lowercase hex SHA-256 of the raw packet. With `browser_key`
   and `browser_label` the enrol is for a passkey without PRF from that browser
   ([Remembered browsers](#remembered-browsers)): the canonical adds `browser_key`,
   `browser_key_id` and `browser_label`, the descriptor carries `browser_key`, and the wraps
   written are browser wraps. Refused (409) for a passkey that has or ever had a PRF wrap, and for a label another browser of that passkey has; an enrol
   without `browser_key` is refused (409) for a passkey that has remembered browsers.
3. `POST /api/ui/seal/recovery/finish {challenge_id, assertion, packet, open?}` →
   `{ok, scopes, buckets}`: drill opens every scope key from its recovery wrap and every bucket
   and record, then wipes them; enrol wraps the recovered scope keys for the target.

`aqmasd seal-recover` serves its own steps on a private socket only (`POST /recovery/{step}`,
header `X-Aqmas-Recovery`: the ticket for `begin`, then the session it returns): `begin
{name}` → `{public_key, session, registration_id, installation, epoch, scopes}`; `create
{credential}` → `{credential_id, scopes}`; `evaluate {}` → `{canonical, public_key, open}`
(scope-enrol, purpose `enrol` until every scope is wrapped, then `test`); `finish {assertion,
open}` → `{next: "evaluate"}` or `{next: "replace", canonical, public_key}`; `replace
{assertion}` → `{ok}`. The scope keys the replacement passkey is wrapped for are **new**:
`replace` rekeys every scope and bucket and re-encrypts every record in the same transaction
that retires the old passkeys (its `effects` text says so).

## Stage

Seal import and bucket migration (status `mode` `setup`):

* `POST /api/ui/seal/stage/challenge {step, credential, scopes}`: `step` `open-legacy`
  (format-1 source, first step: exactly `["installation"]`, a format-1 unlock passkey),
  `create` (scopes without a wrap; fresh salts) or `test` (wrapped, untested scopes; their
  salts); `credential` the passkey's `id`; one or two scopes, installation first. The first
  step fixes the passkey and session. → `ChallengeResponse` with a scope-enrol descriptor of
  purpose `migrate`, `stage` or `test`.
* `POST /api/ui/seal/stage/finish {challenge_id, assertion, open}` → `{ok}`. A passkey
  without PRF results cannot be used.
* `POST /api/ui/seal/drill {packet}` → `{ok, scopes, buckets}`: the recovery identity sealed
  to `stage.drill_key` (HPKE base mode, empty AAD, info `aqmas-seal-drill-v1\0` followed by
  the 32 raw installation bytes; see [SETUP.md](SETUP.md)). It opens every staged scope key,
  bucket and record.
* Then the `activate` control action.

## Canonical key sets (v3)

Common keys: `v` (3), `object`, `action`, `id`, `nonce`, `issued_at`; most objects also carry
`installation` and `epoch` (this boot). Values may be strings, integers, booleans, arrays and
nested objects as listed.

| `object` | `action` | `id` | Further keys |
|---|---|---|---|
| `seal-control` | `close-all`, `renew-leaf`, `reopen`, `rekey`, `activate` | installation | `epoch` and the action's signed fields above (no `installation` key) |
| `passkey-capability` | `register`, `enable`, `disable`, `test` | fresh registration ID | `installation, epoch, credential_id, nickname, capability, scopes` |
| `passkey-enrol` | `enrol` | registration ID | `installation, epoch, credential_id, scopes` |
| `recovery` | `drill`, `enrol` | attempt ID | `installation, epoch, packet_sha256`; enrol adds `credential_id, nickname, scopes` |
| `recovery-enrol` (seal-recover) | `enrol`, `test` | registration ID | `installation, epoch, credential_id, nickname, scopes` |
| `recovery` (seal-recover) | `replace` | registration ID | `installation, epoch, credential_id, nickname, scopes, effects, manifest_sha256, backup_sha256, serial_high_water` (decimal string), `retire_credentials` (comma-joined IDs); challenge `SHA-256(canonical)` |
| `seal-stage` | `open-legacy`, `create`, `test` | installation | `epoch, credential, scopes` (no `installation` key) |

The batch, window, env and vault objects below keep their key sets; their challenges are
bound to a descriptor when they open buckets.

# Batch and window profiles

On a sealed installation, `/api/ui/seal/batch/{challenge,finish}` commits to
1–10 complete scoped canonicals, max 32 KiB, same org, sorted by request ID.
The flat v3 `batch/decide` profile adds `installation,epoch,org_id,org_title,
count,items` to the common keys. `items` is a canonical JSON array of strings.
The tap opens the union of the members' buckets (at most two scopes). Finish
accepts only the challenge ID, the UV assertion and `open`. Any stale member rolls
back all changes (including serials/signatures); the outer assertion and each
member and outcome are linked in audit. Only ordinary finite SSH requests (not root, not
high risk, not a target with `source_address = false`), ordinary-tier exec requests without
stdin, and low-risk proxy requests (`cf.read`, `cf.cache.purge`) qualify; the same rule
(`ordinaryRisk`) decides what an approval window may confirm. Individual taps remain available.

**Env releases in a Batch (0.15.0).** The challenge also takes `env: [{id, action,
ttl_seconds}]`: env releases of **one host** and the batch's organisation, at ordinary risk
only: approve with a finite duration no longer than the request's and the set's soft cap, or
deny; never `aqmas get` (`mode: "get"`), an indefinite request or a "don't ask again" (the
choice has no field for it). Each such item in `items` is the complete v3 `env` text that
release's own card signs (`v,object:"env",action,id,installation,epoch,issued_at,nonce,
metadata,ttl_seconds`, metadata with the reason blank); requests and env releases are sorted
together by ID. Finish re-resolves every item against the store (`envOrdinaryItem`) and
compares it but for nonce and time; any changed member fails the whole batch. The page checks
each env item against the card it was ticked on (`checkEnvItem`). An env release is still
never confirmed under an approval window (a window click is not a signature; a Batch item is
signed). A broker before 0.15.0 refuses the `env` field (unknown field), and the page offers
env releases in a Batch only from 0.15.0.

**Description proposals in a Batch (0.18.0).** The challenge also takes `describe: [{id,
action: "describe-accept", ttl_seconds: 0}]`: pending description proposals of the batch's
organisation (any host), accepted as proposed; at most one per item (accepting one ends the
item's others, so two are refused up front with 400). Each such item in `items` is the complete v3
`vault` `describe-accept` text its own card would sign with `new` equal to `proposed` and
`edited` false ("Descriptions"); it is sorted with the others by ID and re-derived at finish
like an env item. Editing a proposal before accepting it, and discarding one, are individual
taps. A broker before 0.18.0 refuses the field, and the page offers proposals in a Batch only
when the Vault state has `describe_proposals`.

`/api/ui/seal/windows/policy/{challenge,finish}` signs a `window-policy/replace`
profile with the org as id, `installation,epoch,old,new`; old is the complete
reviewed profile and new the settings JSON. Limits: 5–60 minutes absolute,
15 seconds to the absolute duration idle. Defaults: personal enabled for known
ordinary sets, 10 minutes / 2 minutes idle, other orgs disabled. An open
window signs the explicit eligible set/scope list, path and per-action ceiling
(at most 30 minutes). No standing, root, high-risk (unbound SSH targets included),
high-tier or stdin-carrying exec, indefinite, token, env or beyond-soft-cap decision. See [SEALED.md](SEALED.md#window-delegate-clicks-not-signatures).

Windows require verified Access. `windows/open/{challenge,finish}` uses
`window/open`, `installation,epoch,terms` with a new public window ID. Only
the chosen credential is offered. The tap opens the buckets the window's sets
need (SSH CA, the org's Cloudflare proxy parent) with a window hold. An open
returns `{id,token,expires_at}`. The tab retains a non-extractable
P-256 key and token only in memory. `windows/prepare` re-resolves an ordinary
decision and returns a one-use proposal; `windows/confirm` requires a raw
P1363 ECDSA-SHA256 proof over the suite-1 tuple `window-confirm`, installation,
window ID and proposal ID (UTF-8 base64url), canonical digest (raw bytes).
`presence` every 10s renews only the 30s presence lease; only applied decisions
advance idle. Close/reload drops secrets, logout ends that session's windows,
and a signed authority change fences old windows in SQLite. Security → Buckets can close
from another live owner session. A forwarded HTTP request or issued grant is
not recalled by closing a window. A window click is not a passkey signature.
Each applied click, and each member of an applied batch, is announced on ntfy with what was
applied, as a tap's decision is, and with its window or batch
(NOTIFICATIONS.md "After a decision: what was applied").
# Env sets: immutable revisions and collection

The sealed runtime resolves `GET /v2/env/set?path=org/service/set` only for
the authenticated host's current admission. Vault (an env set's “More”)
issues a one-use, five-minute upload ticket bound to session, enrolled
owner-device, operation, immutable path IDs and base revision. Give the
ticket to the CLI with `--ticket` (hidden prompt) or `--ticket-fd N` (a
protected input stream); without either the edit is a proposal (next section).
`aqmas set import PATH --from FILE` replaces the **entire** set. `set put PATH
KEY` reads a hidden prompt or exact stdin bytes; `set unset PATH KEY` removes
one key. Imports accept UTF-8 literal assignments, whole-line comments and
blank lines, and quoted values that may span lines ("Dotenv import" below);
no interpolation, duplicate names or NUL. Compare the CLI's Ref and
commitment to the card before signing. The web form and reveal are described
under "Vault" below.

Upload (`POST /v2/env/upload`) stores only metadata and a per-draft encrypted
blob. SHA-256 commitment input is u32be-length-prefixed components: UTF-8
`aqmas-env-edit-v1`, secret random 32-byte salt, org/service/set IDs, base
revision as u64be, operation, then sorted triples of operation/name/exact
value bytes. Commit recomputes the commitment and key changes before atomically
publishing a fresh revision: one record per entry, sealed to the set's bucket
public key (nothing needs to be open). The store runs `secure_delete`; earlier
WAL frames, snapshots and backups can still retain old ciphertext.

Session-only `/api/ui/seal/env/{state,ticket,challenge,finish}`. V3 `env`
signs `action,id,installation,epoch,issued_at,nonce,metadata,ttl_seconds` and
the common `v,object`, plus `standing_seconds` when the owner chose "don't ask
again" (absent otherwise, so an approval without it reads as it always did).
Metadata is the complete reviewed draft or release
record (immutable IDs, path/title, revisions, admission, identity, manifest,
mode, address and policy limits); the untrusted free-form reason is blank
in the signed release. Approving a release opens the set's bucket until the
values are collected (10 minutes at most). Every decision is a fresh tap, including
denials: an individual one, or since 0.15.0 one Batch tap over the complete signed texts of
several ordinary releases of one host ("Env releases in a Batch" above); no approval window
decides an env release. Rotation
means replacing the value at its provider as well as importing the new set.

**Delivery modes.** `process` (`aqmas run`), `file` (`aqmas checkout`), `shell`
(`aqmas checkout-shell`) and, since 0.10.0, `get` (`aqmas get`: the value is printed by
the requesting process). `get` is accepted only for a secret (below) and only while the
organisation's policy does not have `deny_get` (403 otherwise). The mode is part of the
signed release record, and the card for `get` says that the value is handed to the
requesting process and has then left aqmas. Collections are audited as
`env_collect_<mode>`. (The `env_releases.mode` column's CHECK predates `get`; such a row
stores `process` there and `get` in the added `delivery` column.)

**Don't ask again (standing rules for env sets and secrets, 0.10.0).** Until 0.10.0 every
release needed its own tap. The owner relaxed that on purpose: an approval may carry
`standing_seconds` (the page offers 3600, 21600 and 86400; "just this once" is the
default and nothing is preselected), at least 60 and at most the set's **longest don't
ask again** (`standing_cap_seconds`: one hour unless the owner changes it with the vault
action `standing-cap`, 0 turns it off, the most is `ttl.rule_max_hours`, 24 hours unless
set), and only with a finite TTL.
The approval then also records a rule, under the ID of the approved release. A later
`POST /v2/env/requests` is approved without a tap when all of this holds:

* the same enrolment, connecting from the address the approved request came from;
* the same delivery mode (`get` matches only `get`);
* the **exact binding** the owner approved: organisation, service and set IDs, the set's
  revision and key names, the service and policy revisions and the admission generation.
  A new value is a new revision, so it ends the rule (the owner approved that value; the
  next request asks again, and the owner can choose "don't ask again" again);
* a finite requested TTL (the release is capped at the TTL the owner signed; a request for
  an indefinite release always asks);
* the rule is live: not expired, not revoked, the set's limit not 0;
* **the set's bucket is open.** A rule issues without a tap only while its bucket is open,
  like every standing rule ([BUCKETS.md](BUCKETS.md) §5): its hold keeps the bucket open
  until the rule ends, but after a restart or Close all the next request waits for one tap,
  and that tap re-arms the rule.

The `--why` text may differ. Each such release is still its own once-only collection with
its own grant ID; it is audited as `env_auto_approve` (actor `system`, naming the rule,
host, mode, TTL and address) followed by the usual `env_collect_<mode>`. It does not
count against the host's pending-request limit (that limit is about cards waiting for the
owner) but has limits of its own, each answered with 429 `rate_limited`: at most 4
releases a rule approved may be waiting to be collected, and a rule approves at most 60
releases an hour. Ending a rule (revoke, limit change, or any of the events below) also
revokes the releases it approved that nobody collected yet. The `POST` answers `pending` as for every
new release (every CLI, including earlier ones, expects that of a request it just made);
the first poll finds it approved. A rule ends at its time, with a tap on
`{"id": RULE, "action": "standing-revoke"}` (the signed metadata is the rule record with
`uses` 0), when the release that created it or a release it approved is revoked, when the
host's admission to the organisation ends or the host is revoked, when the organisation's
policy is replaced, when the set's revision changes and when the set's limit changes.
Nothing else is relaxed: signing has its own time-boxed grants, and minted Cloudflare
children, `cf.admin` and `cf.read.private` keep their exclusions.

`GET state` → `{drafts, releases, standing, standing_caps}`: `standing` are the live
rules (`path ... offers_indefinite` as in a release, then `id, mode, address,
max_ttl_seconds, created_at, expires_at, uses`), `standing_caps` maps the set ID of each
listed release to its limit in seconds, which is what the card may offer.

`POST /v2/env/requests`, `GET /v2/env/requests/{id}`, `POST .../{id}/cancel`,
`GET /v2/env/grants/{id}`, `POST .../{id}/checkin` return metadata only.
`POST /v2/grants/{id}/collect` returns values **once**, after commit, only to
the live issuing enrollment and peer with matching mode, revision, admission
and policy. A 423 `locked` (bucket closed) does not consume the grant. A response lost after
commit requires a new release. TTL bounds collection, not upstream validity.

* `aqmas run PATH --why REASON -- COMMAND ...` resolves COMMAND first and
  replaces aqmas with a process inheriting a small baseline environment and
  the approved entries. Collisions and process-control names are refused.
* `aqmas checkout PATH --why REASON [--file .env] [--quote]` (`co`) uses a private
  0700 Linux tmpfs `XDG_RUNTIME_DIR` and an exclusive link in the trusted
  current directory: `--file` is a file name there, not a path (cd to the directory
  first). `checkin PATH` (`ci`) removes it and ends the grant.
  What the file can hold is under "Checkout files" below; a set it cannot hold is
  refused before the owner is asked. A detached holder polls for
  revocation, expires locally and cleans up on loss of contact. It is started with
  `HOME`, `USER`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `AQMAS_CONFIG_DIR` and
  `AQMAS_CACHE_DIR` only, not with the environment of the shell that ran the checkout
  (it lives as long as the checkout and would keep a copy of what was exported there). A killed
  holder leaves its target until a subsequent checkout reaps it or the mount
  disappears. Exclude that mount from backups; disable persistent swap,
  hibernation and core dumps. macOS file mode refuses and points to `run`.
* `eval "$(aqmas cos PATH --why REASON)"` exports shell-quoted values;
  `eval "$(aqmas cis PATH)"` unsets them. Both refuse terminal stdout. Never
  tee, log, trace or redirect these exports to disk. Every subsequent child
  inherits them until checkin; same-uid processes may inspect them. Expiry
  and revocation cannot remove environment variables from another process.

**Checkout files (0.15.0; decisions `261201-234500-01`, `-02`).** Programs read `.env` files
differently, so `aqmas checkout --file` writes a value in one of two forms, and refuses the
rest (`envset.FileClass`, `envset.FileBytes`):

| class | value | written as | read alike by |
|---|---|---|---|
| `bare` | letters, digits and `_./:@%+,=-` only (or empty) | `NAME=value` | every reader, `docker run --env-file` included |
| `quote` | anything else without a line break, `'`, `\`, `$` or another control character than tab | `NAME='value'`, **only with `--quote`** | Node's `dotenv`, Ruby's `dotenv`, `python-dotenv`, Bun, `docker compose` `env_file`, systemd `EnvironmentFile`, a POSIX shell; **not** `docker run --env-file`, which keeps the quotes as part of the value |
| `process` | holds a line break, a single quote, a backslash, `$` or a control character | refused | (`aqmas run` and `aqmas checkout-shell` deliver it unchanged) |

Without `--quote` a set holding a `quote` value is refused, and the message says to add
`--quote` if the program reading the file parses dotenv quotes. A value import accepts
(single-quoted, as `aqmas set check` advises) is written by `checkout --file --quote` exactly
when it is in the `quote` class; ParseFile reads every file the writer produces back to the
same values. Never tell anyone to source the file: a shell reads it, but that is not what
it is for.

The class is recorded **where the broker sees the plaintext**: when it seals a value (a
proposal arriving, an owner-device ticket upload, the Vault form, a secret, the seal
staging), as field `f` (`bare`, `quote`, `process`) of the value's record in the revision's
record list, beside its name and outside what is sealed. It is a fact about the characters
of the value, never the value; a rename keeps it. A record sealed before 0.15.0 has none:
its name is `unknown` (and so is a record whose `f` this broker does not recognise: the class
is advisory and never refuses a delivery, a release or a rekey), and a file checkout of such a revision is not refused up front; the
CLI still checks after collecting, exactly as before, and the release card says that the
check comes after the approval. Re-storing the value (any edit that sends it) records it.

`FileDelivery` is `{"quote": [...], "process": [...], "unknown": [...]}` (key names, sorted;
a name in none of them is `bare`; always all three lists). It is in:

* `GET /v2/env/set` as `file_delivery` beside the Binding's fields (not part of the Binding:
  the CLI echoes the Binding back in requests and cards sign it). Withheld (blocked) names are
  left out: they are never delivered.
* `GET /v2/catalogue` credentials (`aqmas ls --json`), the same.
* `GET /api/ui/seal/env/state` as `file_delivery`, a map from card ID to `FileDelivery`: for
  a release its revision's, for a pending proposal and a staged draft the values it sends
  (every name as sent, blocked ones included).

`POST /v2/env/requests` with `"mode": "file"` takes `"file_quote": true` from a CLI run with
`--quote` (absent: bare values only, which is what an earlier CLI writes). The broker refuses
before anything is created, notified or audited: `409 needs_process_delivery` when the
revision has `process` names, else `409 needs_quote` when it has `quote` names and
`file_quote` is not true; the message names the keys and says that `aqmas run` delivers
them. The CLI makes the same check from `file_delivery` before it asks. `checkout-shell`
quotes every value for Bash (`'...'` with `'\''`) and delivers all of them, multi-line ones
included; `aqmas get` prints the value and a newline (note that `$(aqmas get ...)` drops
every trailing newline of a value).

**File entries and releasing some keys only (0.19.0; decision `261208-130000-01`, issue
#9).** A key of a set can hold a *file*: exact bytes (binary too), 1 byte to 64 KiB, under a
file name matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (not `.` or `..`, unique in the set).
Text values keep their limits; a set holds at most 64 keys and 256 KiB in all (names, text
values, file names and files). Bodies of the routes that carry values (`POST
/v2/env/upload`, `POST /v2/env/proposals`, the Vault form) may be up to 512 KiB.

* **Wire form.** An entry is `{"name","value"}` for text (as before) or
  `{"name","file","data"}` for a file, `data` being the bytes in canonical standard base64
  and no `value`. Anything else is refused.
* **Commitment.** For a file entry the sorted triple becomes operation/name/`"\x00file"`/file
  name/exact bytes: two more length-prefixed components between the name and the value. A
  text value never holds NUL, so this cannot be read as a text entry, and every text-only
  commitment is unchanged. An older broker ignores `file`/`data`, computes another
  commitment and refuses the upload.
* **Record.** A file entry's record carries `fn` (its file name) and no `f`; its ciphertext
  is sealed under role `env-file` whose context fields are set ID, entry ID, name and file
  name (SEALED.md §3.2). Changing `fn`, adding it to a text record or removing it from a
  file record makes the record fail authentication: nothing is delivered.
* **Discovery.** `GET /v2/env/set`, `GET /v2/catalogue` credentials (`aqmas ls --json`) and
  the Vault state list a revision's file keys as `files` (the Vault state as
  `[{name, file, size}]`, never bytes). A file is never in `file_delivery` (it is not written
  into a `.env`).
* **Requests.** `POST /v2/env/requests` takes `"only": [names]` (sorted, distinct, at least
  one, each a key of the revision; 400 otherwise) and `"files": true` from a CLI that delivers
  files as files. If the keys it would release include a file and `files` is not true, it is
  refused before anything is created, notified or audited: `409 needs_files`, naming them.
  An older CLI never sends `files`, so it can never receive a file as an environment value.
  `get` takes `only` with exactly one key (any set, under the same `deny_get` policy).
  Multi-set requests refuse a member set that holds files (release it on its own).
* **The release record** gains `only` and `files` (the released keys that are files), both
  after `consumed` and both absent when not used, so the signed text of every other release
  is unchanged. A page older than 0.19.0 refuses a card with the new keys. Collection
  delivers exactly the keys in `only` (all without it) and refuses (409) if the revision's
  file keys among them differ from `files`; the CLI checks the same. The audit detail and
  the ntfy notice add `only=...` and `files=...` (names).
* **Don't ask again** remembers the approval's `only`; a later request matches the rule only
  if it asks for some of those keys (a rule without `only` covers every request, as before).
* **Proposals** (`envset.Proposal`) gain `files`, the proposed keys that are files, after
  `renamed` (absent when none), so the card says which keys are files.
* **Delivery.** `aqmas run --files` writes each file under the private RAM directory
  (`$XDG_RUNTIME_DIR/aqmas-env/grant-…/files/<file name>`, mode 600) and puts its path in the
  variable; the command runs as a child (aqmas waits, exits with its status, then removes the
  files and checks the grant in). `checkout --files` writes them beside the checkout's
  `values` file, whose lines carry the paths; `checkout-shell --files` exports the paths and
  starts a holder for the files. Check-in, expiry, revocation and `aqmas reap-checkouts`
  remove them as they remove a checkout's `.env`. `aqmas get` of a file writes its bytes and
  nothing else.

Shell delivery is for Bash: the generated guard checks for **all** existing
destination variables (including unset-but-declared integer, nameref and
readonly attributes) before the first export. Disable command tracing. Use
`aqmas reap-checkouts` on login to remove RAM-file remnants from a killed
holder; checkout runs the same reaper and waits for holder readiness before
reporting success. Window-open audit stores the exact opening canonical
and the public WebAuthn verification fields when signed authenticator data
has no extensions. When it carries extensions, audit records that the opener
was verified live; the assertion cannot later be independently reverified
from the audit alone. No PRF/KEK or decrypted finish packet is persisted.

# Multi-set env releases (0.15.0)

One request names several env sets of **one organisation**, so one tap opens only that
organisation's scope (decision `261202-003000-01-env-groups`).

`POST /v2/env/groups` `{paths, globs, regex, mode, reason, ttl_seconds, name_rules: 2,
file_quote}`:
`paths` exact `ORG/SERVICE/SET`; `globs` `ORG/SERVICE/SET` patterns with `*` and `?` inside the
service and set segments only (the organisation is literal; a wildcard never crosses `/`;
runs of `*` count as one, and a segment takes at most 4); `regex` one RE2 expression (Go
`regexp`), at most 256 bytes, no control or direction characters, which must start (after
an optional `^`) with the literal `ORG/`. The rest (REST) is parsed on its own and the
expression is built as a tree, begin-text, the literal `ORG/`, REST, end-text, never by
pasting text: nothing in REST can close a group, add an alternative around the organisation or
change its case, so it matches whole paths of that organisation only. A program of more than
2000 instructions is refused. At most 16 paths and globs. All of this is checked and compiled
before the broker's write transaction; inside it the paths are only matched (globs
iteratively, never exponentially). A host at its pending limit is refused (429) before any
scan, even a request that "don't ask again" rules would approve in full (a single set's
request under a rule is not counted against the limit; a group's is).
Every selector must name the same organisation (400 otherwise, a syntax check: no oracle).
`mode` is `process`, `file` or `shell` (never `get`). The organisation is resolved like a
single path: one this host is not admitted to answers `not_found` / `not_admitted`.

The broker resolves the selectors at request time to the env sets the host may ask for
(admitted organisation, not archived, an env set, something deliverable in the mode) and
records each match's exact binding (set ID, revision, admission) as `members`. One function,
`deliverableAs`, decides "deliverable in the mode" for every member before the card: for
`mode: "file"` it is the revision's `FileDelivery` ("Checkout files"): a set with a value a file
cannot carry, or one that needs quotes when `file_quote` (`checkout --quote`) is not set, is not
a member. With listing on the request is refused as for one set (409 `needs_process_delivery` /
`needs_quote`, naming the set); with listing off it is listed in `undeliverable` for the owner's
card only. Names sealed before 0.15.0 (unknown class) are checked after the approval, as for
one set.

- **Listing off** (the organisation does not let hosts list): the answer is the same pending
  group whatever matched — `id`, `ref`, the selectors as sent, `members: []` — and the CLI
  says only "a request for N selector(s)" and the Ref. Nothing matched, more than 16, or key
  names that two sets share (run and checkout-shell put every set into one environment) reach
  only the owner's card, who denies. An exact-path list gets the same uniform answer
  (`GET /v2/env/set` for one path is unchanged).
- **Listing on**: those three are refused at once (400 no match / too many, 409 clash, by key
  and the sets that hold it), and `members` lists the matches; the CLI prints them.

`GET /v2/env/groups/{id}` polls (only the requesting host and address); `POST
/v2/env/groups/{id}/cancel` withdraws. Statuses `pending`, `approved`, `denied`, `cancelled`,
`expired`. After an approval `releases` lists one ordinary approved release per approved set
(the env release record, with its `grant_id`): each is collected once with `POST
/v2/grants/{grant}/collect`, audited per set, and checked by the CLI as a single release is.
A group counts against the host's pending limit.

The group record, in signed order: `id, ref, org (the slug as named), host, enrollment, address,
selectors {paths, globs, regex}, mode, reason, ttl_seconds, members [bindings], over_limit,
clash, undeliverable, listed, status, created_at, deadline, releases`. The owner's
`file_delivery` map (env state) carries each member's FileDelivery under `GROUP/SET`, and the
card shows the same lines as a single release's.

**The owner's decision.** `/api/ui/seal/env/state` gains `groups` (pending), and
`standing_caps` covers their members. `POST /api/ui/seal/env/group/challenge` `{id, action:
approve|deny, sets, ttl_seconds, standing_seconds?}` → a v3 `env-group` review: the common
keys plus `metadata` (the group as made, reason blank, `releases: []`), `sets` (the approved
set IDs, a non-empty subset of the members in the card's order; `[]` for a denial),
`ttl_seconds`, and `standing_seconds` only when chosen. Revisions are bound through the
metadata: a member whose set, revision, admission or policy changed is refused at challenge
and again at finish (409, nothing applied); the owner may untick it and approve the rest.
The tap opens the union of the approved sets' buckets (one scope) with one env hold per
release. `POST .../group/finish` creates the releases (approved, the host's reason kept on
each), one "don't ask again" rule per set when chosen (each within its set's limit), and
audits `env_approve` per set and `env_group_approve` with the canonical. A deny ends the
group. Go and the page agree on the canonical through
`web/test/fixtures/env-group-vectors.json`.

**Don't ask again.** A request whose every member has a matching live rule (mode, address,
binding, within each rule's limits) is approved without a tap, member by member; if any
member lacks one, the whole request is one card (simpler than a card for the remainder, and
the owner sees the stack as asked).

**CLI and MCP.** `aqmas run --set P [--set P ...] [--set-regex RE] -- CMD` (a positional path
counts as a selector; a single exact path is the classic single-set request);
`aqmas checkout P P ... [--set-regex RE] [--file-dir DIR] [--quote]` writes one RAM file per set,
`SET.env` (`SERVICE.SET.env` when two sets share a name), in DIR or the working directory under
the rules `--file` uses, each preflighted before anything is collected; `aqmas checkout-shell`
takes the same. `aqmas checkin` each path. The CLI refuses an approval that names a path that is
not `ORG/SERVICE/SET`, a set outside
the selectors' organisation or not matched by them, or in a mode it did not ask for; for run and
checkout-shell it refuses key names two sets share before collecting. `aqmas checkout-shell`
also refuses a set that is still checked out to a shell (`aqmas checkin-shell` it first): one
named outright before the request is made, any other before the first collection. MCP `aqmas_run` takes
`sets` and/or `set_regex` instead of `path`.

**Mixed versions.** A broker before 0.15.0 answers `POST /v2/env/groups` with 404: the CLI says
so (one path at a time still works). A CLI before 0.15.0 never sends a group. The page shows
groups only from a broker that lists them.

# Env proposals: a host asks to store values (0.11.0)

Until 0.11.0 only an enrolled **owner device** could write env values from the CLI, with a
one-use upload ticket copied from the Vault. A **proposal** lets any host admitted to an
organisation ask to store values; the owner sees an ordinary approval card and commits or
discards it with one tap. The ticket flow stays for owner devices (`--ticket-fd FD`, or
`--ticket` for the hidden prompt).

**What a host may propose.** `import` (replaces the whole set), `put` (one key) or `unset`
(one key) on an existing `env-set` of an organisation the host is admitted to, at the set's
current revision; secrets are refused as in the ticket flow ("a secret is replaced in the
Vault"), and so is an edit that changes nothing. With `create`, `import` or `put` may also name
a set that does not exist yet, and a service that does not exist yet, inside an existing
organisation that has a tested scope key; the host chooses the new IDs (32 lowercase hex, like
the Vault form), slugs follow the usual name rules and the title rules of the catalogue. The one
`title` is the new set's (default: its slug); a new service takes its slug as its title. A new
organisation is never proposed.

**Values.** As in the ticket flow, the CLI computes the edit commitment
(`aqmas-env-edit-v1`, see "Env sets" above; for a new set over the IDs it chose, base revision
0) and the server recomputes it, seals each entry to the set's bucket at once (nothing is
opened) and keeps no plaintext. A set that has no bucket yet (a new set, or one never written)
gets the bucket it will have: its key pair is made when the proposal arrives, and its public
half and the wrap of the private half to the organisation's scope key wait **in the proposal
row**; the bucket row is inserted at commit. The sealed entries and that bucket material are
erased in the same statement that ends a proposal, whatever ends it (a CHECK on the table says
so), so a discarded, cancelled, expired or superseded proposal leaves no bucket, sealed record,
service or set row behind. The row itself (metadata only) is forgotten a day after it expired.

**Host API** (sealed runtime, like the other `/v2/env` routes; metadata only, never values):

* `GET /v2/env/set?path=P&create=1` → the set's Binding when it exists, exactly as without
  `create`; otherwise the **base** of a set to be created at P: the Binding the host would have
  (`org`, policy and admission fields, `host`, `class`), `service` and `service_revision` of the
  service when it exists (else `""` and 0), `set` `""`, `revision` 0, `names` `[]`, `title`
  "Organisation / Service". The CLI needs it to compute the commitment over the real service
  ID. 404 when the host is not admitted to the organisation, 409 when the path cannot be
  created (the service is archived or not an application service, or another kind of item has
  the name). Accepted trade-off: an admitted host can tell from these answers (and from the
  409s of the POST) whether a service or set name exists in its own organisation, also while
  the organisation's listing is off. Organisations it is not admitted to stay 404.
* `POST /v2/env/proposals` body
  `{"path","reason","edit":{operation,salt,entries},"commitment","create":null|{"service_id":""|HEX32,"set_id":HEX32,"title":""}}`
  → a Proposal, status `pending`. `reason` is required (the `--why`, 1-500 characters, one
  line, shown as unverified). `create.service_id` is empty when the service exists. Errors: 404
  for a path the host may not see (as `GET /v2/env/set`; also a missing set without `create`),
  409 for an existing path given with `create`, a taken ID, a `service_id` for a service that
  exists, or an organisation that cannot take a first write yet (no scope key, or an untested
  one), 400 for a bad commitment, operation, name, ID, title or reason, a secret, an edit
  that changes nothing, a `put` of an empty value (a ticket upload may still store one), or a
  result that would not fit an env set (64 keys, 8192 bytes a value, 24 KiB together; checked
  against the set as it is, so a `put` onto a full set is refused at once), 429 when the host
  already has five things pending (proposals count with requests, env releases and signing
  requests). The request body is limited to 512 KiB, as on the other routes that carry a
  set's values (`POST /v2/env/upload`, the collect); every other agent route takes 64 KiB.
* `GET /v2/env/proposals/{id}[?wait=SECONDS]` → the Proposal (long-poll like
  `GET /v1/requests/{id}`: it answers as soon as the proposal is no longer pending), only to
  the proposing host at the address it proposed from; 404 otherwise. The host can read the
  outcome even after its admission ended. The poll only reads: a pending proposal past
  `expires_at` is answered as `expired` at once, and the sweeper (every 15 s) and the write
  paths persist that and end proposals whose path or ID was taken.
* `POST /v2/env/proposals/{id}/cancel` → the Proposal, status `cancelled` (pending only; 409
  afterwards).

**Proposal** (JSON; `envset.Proposal` / web `EnvProposal`; 29 keys, always all of them, in this
order): every field of a Binding (`path, title, org, service, set, revision, service_revision,
policy_revision, admission_generation, enrollment, host, class, names, default_seconds,
soft_cap_seconds, offers_indefinite`; for a new set `set` is the proposed ID, `revision` 0,
`names` `[]` and `title` "Organisation / Service / Set title"; for a new service `service` is
the proposed ID and `service_revision` 0), then `id` (a request ID like a release's), `ref`
(its last six characters in capitals, the same Ref the CLI prints), `operation`, `commitment`,
`changes` (as a draft: `NAME:add`, `NAME:replace`, `NAME:remove`, comma-separated), `reason`,
`address` (peer IP), `new_service`, `new_set` (booleans), `status` (`pending`, `committed`,
`discarded`, `cancelled`, `expired`, `superseded`), `created_at`, `expires_at` (ms; ten minutes
after creation), `result_revision` (the revision written, when `committed`; else 0),
and, after a commit that dropped or renamed names (0.13.0, "Env names"), `dropped` and
`renamed` (absent otherwise, so the record the owner signs is the one 0.11 defined).

`superseded`: the host's enrolment was revoked, the set's revision, the host's admission or the organisation's policy changed
(the triggers that delete drafts; committing one proposal supersedes the set's others), the
organisation's scope key was replaced (rekey, recovery), or for `create` the path or an ID was
taken, before the owner decided. The CLI exits 4 for `expired` and `superseded`, 3 for
`discarded`, 130 after `cancelled` by itself, 0 for `committed`.

**Owner side.** `GET /api/ui/seal/env/state` gains `proposals` (pending ones, oldest first)
and, since 0.15.0, `file_delivery` for each ("Checkout files" above).
Decisions use the env challenge/finish pair with `{"id": PROPOSAL, "action": "proposal-commit" |
"proposal-discard", "ttl_seconds": 0}` (no `standing_seconds`); the signed metadata is the
complete Proposal, as JSON with the keys in the order above, with `reason` blank (it is
untrusted). The signer must be an approver of the proposal's organisation. Every decision is a
fresh individual tap that opens no bucket: no approval window or batch approves a proposal (a
proposal is not a `/v1` request, which is all those paths decide). A commit is offered and
applied only while the binding re-derived from the store equals the proposal's (and for `create`
while the path and IDs are still free; 409 otherwise, also between challenge and finish). The
challenge runs every check of the commit, so the owner is not asked to tap for a commit that
would fail: also 409 when the set got a bucket since, the scope key changed, or the merged
result no longer fits an env set. The commit
creates the service (revision 1) and set when asked, inserts the set's bucket when the proposal
carried it, and publishes the next revision exactly as a committed draft; the CLI then reads
`committed` and `result_revision`. New proposals send the usual notification. Audit:
`env_proposal` (host; object `proposal:ID`, detail starting with the path: operation, set ID,
`new_service`, `new_set`, commitment, changes, address), `env_proposal_commit`,
`env_proposal_discard` (owner; object `env:ID`, with passkey and canonical),
`env_proposal_cancel` (host), `env_proposal_expire` (system).

**The card** says, in the owner's words: which host (and address) wants to store values in
which path; whether it creates the service and/or set; the operation, with `import` stated as
replacing the whole set; the key changes by name (added, replaced, removed); the names it
sends that aqmas's blocklist blocks, each with the reason; for each name it sends, a box to drop it and a field
to store it under another name, with the outcome; that the values were chosen by that host and
may name programs, files or URLs, and become what every later request for the set receives;
the commitment and Ref to compare with the CLI; the reason, marked unverified; when it
expires. Names that are not credential-shaped are grouped apart, under a warning that the host
set them and that a setting like this can change where a command sends credentials or what it
runs; a renamed key says "value chosen by the host, sent as ORIGINAL". A commit is offered
only while every blocked name is dropped or renamed.

**CLI.**

* `aqmas set import PATH --from FILE --why REASON [--create [--title TITLE]]`,
  `aqmas set put PATH KEY --why REASON [--create [--title TITLE]]` (value from a hidden prompt,
  or exact stdin bytes when stdin is not a terminal), `aqmas set unset PATH KEY --why REASON`:
  without a ticket option these make a proposal, print the Ref, the commitment and the key
  changes (names only) to stderr, and wait for the owner like any request (Ctrl-C cancels).
  Once the broker has accepted the proposal, the CLI never leaves it silently: the Ref is
  printed first; an answer that is not the edit it sent, or any error while waiting, withdraws
  the proposal (exit 1, or the error's own code); an unreachable broker or a 5xx is retried
  with backoff until `expires_at`, then withdrawn (exit 5); and when the withdrawal itself
  fails, stderr says "proposal REF could not be withdrawn and may still be committed by the
  owner until HH:MM" with what to check (or that it was committed meanwhile, when the broker
  says so). An empty `put` value is refused before anything is sent.
  `--create` is needed to create a missing set or service, so a typo never creates one (without
  it a missing path is exit 1 with a hint); given for a set that exists, it proposes the edit to
  that set and creates nothing. The title defaults to the set's slug. The file is read and
  checked (as `set check`) before the enrolment is loaded or anything is sent; a file that would
  not import is exit 1 with every problem on stderr.
* `--ticket` (hidden prompt) or `--ticket-fd FD` instead of `--why`: the owner-device ticket
  flow of the previous section. `--create` and `--why` are refused with a ticket option.
* `aqmas set check --from FILE [PATH]`: validates FILE against the import rules locally and
  prints the key names of the lines that would import to stdout, one per line, and each problem
  to stderr as `line N: reason` (the reason is fixed text; neither a value nor the name on a
  refused line is printed, because what looks like a name there may be part of a value). A
  refused name whose value is quoted (`NAME='...'`, `export NAME="..."`) does not stop the
  check: the value is read with the import's own quoting rules, dropped, and the check goes on
  after it (0.13.0). After a quoted value that is never closed, a bad escape inside one, a
  quote before the `=` or inside a bare value, or a quote after a closing quote (each may open
  a value that runs on), nothing further is checked or named and the report says so. Only the
  file's syntax is a problem: a blocked name ("Env names") would import, so stderr lists the
  blocked names with the reason for each (the owner must drop or rename them on the card), and
  the summary counts keys and blocked names. With PATH it also prints what an import would do, one `add NAME`,
  `replace NAME` or `remove NAME` per line (from the set's metadata; for a path that does not
  exist, every key is an `add` and stderr says that `--create` would propose it). Exit 0 when
  the file would import, 1 when not. FILE must be a regular file owned by the user, not writable
  by others (as for an import).
* `aqmas set import|put` say which names they send are blocked (with the reason) before
  sending, and after a commit what the owner dropped and renamed. A 400 from a bastion before
  0.13.0 for an edit with names it does not know adds a note naming them.
* `aqmas set`, `aqmas set OP` with `--help`, `-h` or `help` print the set usage and exit 0; a
  usage error names what is missing ("set import needs --from FILE").
* MCP tool `aqmas_store_env` `{path, file, why, create?, title?, approval_timeout_seconds?}`:
  an import proposal of FILE (an absolute path); blocks like the other owner tools and returns
  `{status, ref, path, revision, changes: {add, replace, remove}, new_set, new_service, dropped, renamed, notes}`
  (`changes` as committed, after the owner's drops and renames; `renamed` is `[{from, to}]`);
  never a value. A discarded, expired or superseded proposal is a tool error with the CLI's
  exit code.

# Descriptions on Vault items (0.18.0)

Decision `261205-093808-01` items 10 and 11. Every Vault item (env set, secret, signer, SSH
key, GitHub item, Cloudflare item, SSH target `personal/fleet/<target>`) may carry a
**description**; most will not. It **describes and never decides**: nothing in the broker reads
it to resolve, route, approve or limit anything, it is not part of any signed request record,
and it is never given to an LLM vetter (`aqmas.vet.input/1` has no field for it). Sealed,
organisation-scoped brokers only (the Vault's own condition).

**What it holds** (`internal/describe`, `web/src/describe.ts`; shared vectors
`test/vectors/describe.json`):

    {"text": "Production DNS and the Pages site for Acme.",
     "url": "https://dash.example.com/acme",
     "facts": [{"label": "Cloudflare login", "value": "ops@example.com"}]}

* `text`: at most 1000 characters (Unicode code points), plain text; line breaks (LF) are
  kept; no other control character, no U+2028/U+2029, no bidirectional embedding, override or
  isolate control; no space or line break at either end. `""` = none. That is the rule the
  page and the broker check for the owner's own text and for stored descriptions. What a
  **host proposes** must also be plain text in full ("Plain text" at the top: no format or
  invisible characters in `text`, a fact's `label` or its `value`), and is refused with the
  character named.
* `url`: `""` or one link of at most 300 characters matching `describe.LinkRE` (the page runs
  the same expression): lower-case `http://` or `https://`; a host that is a DNS name of
  letters, digits and inner hyphens, a dotted IPv4 address or a bracketed IPv6 literal (no
  `%`, no user or password); an optional port 1 to 65535; then path, query and fragment of
  ASCII URI characters (`A-Z a-z 0-9 - . _ ~ ! $ & ' ( ) * + , ; = : @ /`, and `?` after the
  path), every `%` starting a two-digit hex escape. Anything else, non-ASCII included, is
  refused; escape it.
* `facts`: at most 12, in the order given; each `label` 1 to 40 characters on one line without
  `=` (the CLI's `--fact "Label=value"` splits at the first `=`), each `value` 1 to 200
  characters on one line; neither with a space at either end; each label at most once.
  Labels are free; the page suggests some per kind.

All three empty is "no description". A description is stored as `item_descriptions(set_id,
revision, text, url, facts, written_by, accepted_at)`, a new revision (1, 2, ...) per change;
an older broker ignores the table. **A secret's note and link are its description**: at start
a secret with a note or link and no description gets revision 1 from them (written by the
owner); `secret-create` and `secret-convert` write revision 1 likewise; and every new
description of a secret also writes `secret_sets(note, url)` (the note is the text's first
line, cut to 200 bytes), so an earlier binary keeps showing them. `note`/`url` stay in the
host catalogue and in the Vault's `state` for a secret.

**Kinds** as descriptions name them: `env-set`, `secret`, `signer`, `ssh-key`, `github`,
`ssh-target` (a set of the personal `fleet` service), `cloudflare-proxy` (the personal item and
every Cloudflare item of any organisation, API.md §5.9), `cloudflare-mint`. `--show` answers for
a Cloudflare item while the catalogue lists it: listing on, and the item served (not held).
Removing a Cloudflare item deletes its descriptions and ends its pending proposals (`expired`,
"the item was removed", audited `describe_proposal_expire`).

## Host API (client certificate required)

* `GET /v2/describe?path=ORG/SERVICE/SET` → `{path, kind, title, description}` for an item
  the host catalogue lists (not an empty set, a target held for a configuration review, or
  Cloudflare while it is off or held);
  `description` is `null` when the item has none, else `{untrusted: true, text, url, facts,
  revision}`. Only for an item of an organisation that admits the host **and** has "Hosts may
  list what they can ask for" on; anything else is the uniform `not_found` (or
  `not_admitted` for a host admitted nowhere), exactly like a path that does not exist.
* `GET /v2/catalogue` (Discovery): each credential and target gains `description` (the same
  object) when it has one. Who wrote it is never shown to hosts.
* `POST /v2/describe/proposals` `{path, reason, text?, url?, facts?}` → a **Proposal**,
  status `pending`. A part left out keeps the current one; `""` or `[]` clears it; at least
  one part. Only the parts sent are checked (400 with the reason): a kept part stored before
  today's rules never makes a proposal fail (the owner fixes it on the card). No answer
  depends on the current description unless the host may read it: the five-pending and
  hourly limits are checked first, and a proposal that changes nothing is refused (400) only
  where listing is on; with listing off it waits like any other and counts towards the
  limits. `reason` as for env proposals (1 to 500 characters,
  one line; shown as unverified). The host must be admitted to the item's organisation
  (listing may be off: accepted trade-off, as for env proposals, an admitted host can tell
  from the answer whether a path exists in its own organisation); otherwise `not_found`.
  A host's earlier pending proposal for the same item ends as `expired` ("replaced by a
  newer proposal from the same host"). 429 `rate_limited` when the host already has five
  things pending (proposals count with requests, releases, signing requests and env
  proposals) or has made ten description proposals in the last hour.
* `GET /v2/describe/proposals/{id}[?wait=SECONDS]` → the Proposal (long-poll, as env
  proposals), only to the proposing host at the address it proposed from; 404 otherwise.
* `POST /v2/describe/proposals/{id}/cancel` → the Proposal, status `cancelled` (pending
  only; 409 afterwards).

**Proposal** (`describe.Proposal`): `id, ref, path, title, kind, host, address, reason,
sent` (exactly the parts the host sent, `{text?, url?, facts?}`), `base_revision` (the description revision it was made against), `status`
(`pending`, `accepted`, `discarded`, `cancelled`, `expired`), `end_note` (why an expired one
ended: `nobody decided in time`, `replaced by a newer proposal from the same host`, `the
description changed meanwhile`, `the host's admission to the organisation ended`, `the item
was removed`; else `""`), `created_at`, `expires_at` (ten minutes), `result_revision` (the
revision written when accepted, else 0), `edited` (the owner changed it before accepting).
The host's view carries only what it sent: never anything of the current description, nor
what the owner accepted instead. Where the item's organisation does not let hosts list, the
host's view (propose, poll, cancel) also leaves out `base_revision` and says `ended` instead
of "the description changed meanwhile", so it cannot tell whether the item has a description
or watch it change; the owner's view is complete.

One pending proposal per item and host; proposals of several hosts for one item wait side by
side. Any new revision of the description (an accepted proposal or the owner's own edit)
ends every other pending proposal for that item as `expired`, "the description changed
meanwhile"; so do the sweeper and every decision when the item is removed or binned, or the
host's admission ends. Audit: `describe_proposed` (host; object `describe:ID`, detail the path,
base revision and address), `describe_proposal_cancel` (host), `describe_proposal_expire`
(system, with the end note). Pushed like an env proposal (kind `describe-proposal`: "build-1
wants to describe acme/cloudflare/main [ref ABC123]").

## Owner side (Vault)

`GET /api/ui/seal/vault/state` gains:

* `descriptions`: every live item of every organisation (application items, SSH targets,
  Cloudflare items), each `{org_id, org_slug, org_title, service_id, service_slug,
  service_title, set_id, set_slug, set_title, kind, revision, path, description}` with `kind`
  as above and `description` `null` or `{text, url, facts, revision, host, edited,
  accepted_at}` (`host` `""` when the owner wrote it; otherwise the host whose proposal the
  owner accepted, `edited` when the owner changed it first).
* `describe_proposals`: the pending proposals, newest first, each the Proposal plus `org_id,
  org_title, set_id, enrollment, proposed` (the complete description it asks for: the
  current one with the parts sent replaced), `problem` (why `proposed` fails today's rules,
  when a kept part was stored before them, else `""`: the owner edits it before accepting,
  and the Batch does not offer it), `old` (the item's current description, `{text, url,
  facts}`) and `old_revision`.

Decisions are Vault actions (below): one passkey tap each, opening no bucket and ending
nothing else. The owner's own edit is `describe`; a proposal is accepted with
`describe-accept` (the owner may change any part first; the text signed is the one written)
or discarded with `describe-discard`. A `describe-accept` of the proposal as proposed may
also be one item of a **Batch** (below); never under an approval window.

Audit: `vault_describe` (owner; object `set:ID`; detail the path and revision, and for an
accepted proposal `host=`, `proposal=` and `edited=`), `describe_discarded` (owner; object
`describe:ID`).

## Cards

The item page shows the description (the link as a real link only there) with who wrote it:
"you", "build-1, accepted by you on 5 Dec", or "build-1, edited and accepted by you".
**Description…** edits it (one tap). Every approval card about an item shows its description
as unsigned context, labelled so, beside the unverified reason, the link as text. A proposal
card shows the item, old → new for each part, "written by build-1, not checked by aqmas", the
reason (unverified), and Accept (with optional edits) or Discard. All of it is escaped and
bidi-isolated like every free text on the page.

## CLI and MCP

```sh
aqmas describe PATH --show                 # the current description (listing on)
aqmas describe PATH --why "..." [--text T] [--url U] [--fact "Label=value"]...
aqmas describe PATH --why "..." --from FILE.json   # {"text","url","facts":[{"label","value"}]}
```

`--fact` (repeatable) replaces the whole fact list; `--text ""` and `--url ""` clear those
parts; `--from` names a JSON file with any of the three parts and goes alone. The proposal's
Ref is printed and the CLI waits like `aqmas set import`: exit 0 accepted, 3 discarded, 4
expired, 130 cancelled (Ctrl-C withdraws). `aqmas ls` prints each description under its item,
marked `untrusted:`; `aqmas guide` says why. MCP: `aqmas_describe {path, why, text?, url?,
facts?, approval_timeout_seconds?}` → `{status, ref, path, revision, edited}`;
`aqmas_list_credentials` returns each item's `description` with `untrusted: true`.

# Organisation requests: a host asks for an organisation (0.14.0)

Until 0.14.0 a host could not ask for anything about organisations: a host admitted nowhere
heard `not_admitted` and stopped, and `aqmas set import --create` could only create inside an
organisation it was admitted to. An **organisation request** lets any enrolled host (admitted
anywhere or not) ask to be admitted to an organisation, or propose a new one. The owner
decides on a card with one passkey tap; admission stays the owner's signed decision
(decision `261201-141827-01`, Forgejo #4).

**No existence oracle.** Whatever the slug, joined or proposed, the host gets the same answer
at submission: a pending request. The only refusals are about the host itself: 409 when it is
already actively admitted to an organisation of that slug (it lists that one with `aqmas org
ls` anyway), 409 when it already has a pending request for the slug, 429 `rate_limited` when
it has made 10 organisation requests in the last hour, whatever became of them (every request
notifies the owner and a withdrawal frees its pending slot, so the pending cap alone would not
bound the notifications), and 429 when it has five things pending (organisation requests count
with requests, env releases, signing requests, proposals and GitHub requests). Both limits
count the host's own history only. Whether another organisation exists is revealed to the host
only by the owner's decision (admitted or denied), or, when the owner turns it on, by the
broker-wide "Hosts may see organisation names" (below), which changes `GET /v2/orgs` and
nothing else. A `create` whose slug exists is not refused: the card offers the admission to
the existing organisation instead.

**Host API** (client certificate; any enrolled host, no admission needed; metadata only). 404
`not_found` on a broker without organisations (before the cutover). A bastion before 0.14.0
has no such routes: its router answers a plain 404, which the CLI names as "older than
0.14.0".

* `GET /v2/orgs` → `{"organisations":[{slug, title, admitted, discovery?, deny_get?, scope?}],
  "others_hidden"}`: first the host's active admissions to organisations that are not
  archived, sorted by slug, with `admitted: true`, `discovery` ("Hosts may list what they can
  ask for"), `deny_get` (`aqmas get` is off) and, on a sealed store (0.15.0), `scope`: whether
  values can be stored in it: `ready` (its scope key exists and a passkey has opened it),
  `untested` (the key exists, no passkey has opened it yet: the owner taps Test) or `none` (no
  key: the owner creates it). Absent on a store that is not sealed or not yet migrated to
  buckets (migration required), and never given for an
  organisation the host is not admitted to. Then, only while the owner lets hosts see
  organisation names, every other organisation that is not archived, sorted by slug, with
  `slug`, `title` and `admitted: false` and nothing else (no switches, services, sets or
  policy). `others_hidden` is true while the switch is off: the answer always says whether
  other names are shown, so "not listed" never reads as "does not exist". The audience is
  every enrolled host whose certificate is live and not revoked, admitted anywhere or not (a
  host that hears `not_admitted` elsewhere is the one that most needs the names); a revoked
  host (403) and an expired certificate (the handshake, or 401) are refused.
* `POST /v2/org-requests` body `{"slug","create","title","reason"}` → an OrgRequest, status
  `pending`. `slug` follows the catalogue's slug rules (1-63 lowercase letters, digits and
  hyphens, starting with a letter or digit; 400 otherwise). `create` false asks to join, true
  proposes a new organisation. `title` only with `create` (400 otherwise); empty means the
  slug; the catalogue's title rules (1-64 letters, digits, spaces, dots, underscores and
  hyphens). `reason` (the `--why`) is required: 1-500 characters, one line, shown as
  unverified. Errors: 400, 409, 429 as above (the hourly limit says "made 10 organisation
  requests in the last hour").
* `GET /v2/org-requests/{id}[?wait=SECONDS]` → the OrgRequest (long-poll like env proposals:
  it answers as soon as the request is no longer pending), only to the requesting host from
  the address it asked from (404 otherwise), also after the request ended. A pending request
  past `expires_at` is answered as `expired`; the sweeper (every 15 s) persists that.
* `POST /v2/org-requests/{id}/cancel` → the OrgRequest, status `cancelled` (pending only;
  409 afterwards).

**OrgRequest** (JSON, `api.OrgRequest`, in this order): `id` (a ULID), `ref` (its last six
characters, the Ref the CLI prints and the card shows), `host` (name), `address` (peer IP),
`slug`, `title` (`""` for a request to join), `reason`, `create`, `status`, `created_at`,
`expires_at` (ms; ten minutes after creation, as a proposal), `org` (the organisation's ID once
`approved`, else `""`), `org_created` (true when the owner created that organisation for this
request with "Create and admit", so it has no encryption key yet; false when the host was
admitted to one that existed). Statuses: `pending`, `approved` (the host is admitted),
`denied`, `cancelled`, `expired`, `superseded` (the host's enrolment was revoked or replaced, a
trigger on `hosts.revoked_at`; or the owner's passkeys were replaced by a recovery, which ends
all pending work). Rows live in `org_requests` (created by the first request; an older
binary ignores it) and are forgotten a day after they expired.

**Owner side.** `GET /api/ui/org-requests` (owner session; on a sealed store the owner's
passkey and session, as for the catalogue) → `{"requests":[...], "settings":{revision,
hosts_see_org_names, default_policy?}}`: the settings below (revision 0 when never set) and
the pending requests,
oldest first, each an OrgRequest plus `host_node` (the host's row as an admission to a new
organisation signs it: `row_id, enrollment, name, fingerprint, class, active:false,
generation:0`; `null` once the host's enrolment ended) and `slug_archived` (an archived
organisation holds the slug). The page reads the catalogue and draws one of these cards,
re-derived every time it is drawn, and the broker re-derives everything again at challenge
and inside the apply transaction (409 when stale):

| The organisation | `create` | Card | Actions |
|---|---|---|---|
| exists | false | HOST (address) asks to join ORG | Admit…, Deny… |
| exists | true | HOST proposes a new organisation SLUG; one with that name already exists | Admit…, Deny… |
| does not exist | true | HOST proposes a new organisation SLUG titled T | Create and admit…, Deny… |
| does not exist | false | HOST asks to join SLUG, which does not exist | Create and admit…, Deny… |
| archived, or the host's enrolment ended | either | says so | Deny… |

* **Admit…** is the existing `org_host:admit` for that organisation and host row: the owner
  signs exactly what admitting from Hosts signs, including the auto-access preview. In the
  apply transaction of every `org_host:admit` (from the card or from Hosts), the host's
  pending requests for that organisation's slug become `approved` with its ID (audit
  `org_request_admit`, owner, object `org_request:ID`).
* **Create and admit…** is `org_request:create` (below): one tap creates the organisation
  exactly as `organisation:create` does (the owner as approver, the policy chosen on the card,
  its `discovery`/`deny_get` switches) and admits the host exactly as `org_host:admit` does,
  and marks the request `approved`, in one immediate transaction. The card's title field
  starts from the request's title (or the slug) and its policy form from the owner's default
  policy for proposed organisations (below) or, when there is none, from the defaults of the
  owner's own "Create organisation" (`NEW_ORG_POLICY`, aqmasd's `initialPolicy`): 3600 / 86400
  seconds, "until revoked" offered for grants (not for auto-approval: the owner turns that on), listing
  off, `aqmas get` allowed. The owner may edit it on
  the card; what is signed and applied is always the policy on the card, never the stored
  default. Refused (409) when the
  request is no longer pending or has expired, when the host's row is not live or not the
  signed one, when an organisation (active or archived) has the slug or the ID now, and when
  another active organisation's title reads the same: compared ignoring case and the
  separators space, dot, underscore and hyphen, with the usual ASCII look-alikes folded (I, l,
  1, i; O, 0; rn, m; vv, w; 5, S). Titles are what cards show first. The card checks the same
  before the tap. A form the owner is editing keeps its title and policy across the page's
  redraws, until the request leaves the list.

  **The scope key in the same tap (0.15.0, sealed stores; decision `261201-232700-01`).** On a
  click of Create and admit… the page asks `POST /api/ui/org-requests/{id}/scope-key`
  `{credential_id, organisation_id}` (the signed-in passkey, the ID it chose for the new
  organisation; owner session; any other passkey is 400) → `{credential_id, salt, public}`: the broker made a fresh scope
  key pair `(skS, pkS)`, its recovery wrap and a fresh 32-byte PRF input, and keeps them in
  memory only, one per session and request (a new call replaces and wipes the old one), until
  the decide, five minutes, Close all, a removed passkey, a recovery replacement or a restart,
  whichever comes first.
  The page puts the three into the plan (`scope_key`), so the owner signs the passkey, the
  salt and `pkS`. The challenge is then a scope-enrol tap (`"object":"scope-enrol"`,
  `"purpose":"enrol"`, docs/BUCKETS.md §4.2) of exactly that passkey for the new organisation's
  scope at that salt, bound to the plan's text; the page refuses a descriptor that names
  another passkey, salt or scope. The finish carries the KEK packet as an enrolment does. The
  decide verifies that passkey's assertion over the bound challenge, opens the packet, refuses
  a stage that is not the one the plan names (409, nothing written; it is compared before it
  is taken, so a stale tab's decide leaves a newer stage alone; a matching one is used once),
  and in the same transaction as the organisation and the admission writes the scope (`pkS`,
  recovery wrap) and the passkey's wrap of `skS` under the KEK, **untested**; `skS` and the
  KEK are wiped. No assertion PRF result (a passkey without PRF) is 423 with code
  `prf_missing` (0.15.0; a closed bucket stays `locked`), and nothing is written. A decide that
  fails for any reason wipes the stage its tap was for, and once the request is decided (with
  or without the key, or denied) no stage for it survives in any session. A passkey that opens buckets only from a remembered browser (§13)
  cannot make the KEK in this tap: the page then signs the plan without `scope_key` and the
  organisation's key step follows on the same card (Security → Buckets → Create's own
  ceremony: two taps, then Test). The page does the same, with a note in the confirmation,
  when a passkey marked PRF returns no PRF result in this browser (an older browser, a phone
  tap, some security keys: the page stops before sending, or the broker answers 423
  `prf_missing`) and when
  staging fails (e.g. 409 while another organisation is being created): the keyless plan is
  its own confirmation and its own tap, never a dead end; Start again after a dismissed
  prompt or an expired confirmation keeps that way out.

  **The Test, chained.** Until a passkey has opened the new key once nothing is written into
  the scope (the store's rule since 0.9: the wrap was made with a KEK from the page). Right
  after the tap the card goes on to **Test its key…** (the existing test round, one tap of the
  same passkey), started by itself; it says that until then nothing can be stored in the
  organisation and that Security → Passkeys → Test does it later. Two passkey taps from the
  card to an organisation that takes `set import --create`. An **Admit…** to an organisation
  whose key is missing or untested says so on the card, and the same key step (Create its
  key… or Test its key…) follows the admission.
* **Deny…** is `org_request:deny`, plan = the request record; status `denied`.

Every decision is an individual tap: organisation requests are never in `/api/ui/state`'s
`pending`, which is all approval windows and batches select from, and there is no
auto-approval. A new request sends the usual new-request notification and Web Push (kind
`org-request`), with the host and the slug only; the reason is never in a notification, a
push, an audit detail or signed text.

**Settings** (Settings → Organisations, "Organisations hosts ask for"). One passkey-signed
record, replaced as a whole: `hosts_see_org_names` ("Hosts may see organisation names", off by
default; see `GET /v2/orgs`) and `default_policy` (the policy the card of a proposed
organisation starts from; absent = the Create organisation defaults). Object
`org_request_settings`, action `replace`, id `org-requests`, on the catalogue routes
(`POST /api/ui/catalogue/org_request_settings/org-requests/challenge|decide`). The plan is
`owner_id, old, new, result_revision`, each of `old` and `new` being `{hosts_see_org_names,
default_policy?}` with `default_policy` the `organisation:create` policy record (switches
omitted while false) and omitted when there is none. `old` must be what is stored and
`result_revision` the stored revision plus one (409 otherwise, also between challenge and
decide); a replacement that changes nothing, or a default below the configured minimum
duration, is 400. Stored in `org_request_settings` (one row; created by the first replacement;
an older binary ignores it; no table or row = names hidden, no default). Never decided by an
approval window, a batch or auto-approval. Audit `org_request_settings` with old → new in
words; a notification says the same. Vectors: `settings_valid` / `settings_invalid` in the
fixture below.

**Canonical text** (v2, object `org_request`, id = the request's ID, the common keys plus
exactly `plan`; same encoding rules as the catalogue plans: Go's compact JSON in declaration
order, `<>&` escaped). Vectors shared by the Go and TypeScript verifiers:
`web/test/fixtures/org-request-vectors.json`.

| Action | Plan fields in order |
|---|---|
| `create` | `owner_id, request, organisation, new_policy, result_revision, host, admission_generation, auto_access, scope_key?` |
| `deny` | `owner_id, request` |

`request` is `{id, ref, host, address, slug, title, create}` (the OrgRequest without its
reason, status and times). `organisation` is the new node `{id, slug, title, revision}` with a
fresh random 32-hex ID, the request's slug and revision 0; `result_revision` is 1.
`new_policy` is `organisation:create`'s policy record (the six durations, then `discovery` and
`deny_get` only while true). `host` is the host row as `org_host:admit` signs it (`row_id,
enrollment, name, fingerprint, class, active, generation`; `active` false and `generation` 0
for a new organisation), `admission_generation` is 1 and `auto_access` is `[]` (none: a new
organisation has no rules). `scope_key` (0.15.0, omitted when the organisation is created
without its key) is `{credential_id, salt, public}`: the raw ID of the passkey whose wrap is
made, the 32-byte PRF input of that wrap and the 65-byte uncompressed `pkS`, canonical
unpadded base64url, all as the broker staged them.

**Audit.** `org_request` (host; object `org_request:ID`; `slug=… create=… title=… from=ADDRESS`),
`org_request_cancel` (host), `org_request_expire` (system), `org_request_create` (owner, with
signer, nonce and the signed plan), `org_request_deny` (owner, with signer, nonce, slug and
host), `org_request_admit` (owner, the admission that answered it), `org_request_settings`
(owner).

**CLI.**

* `aqmas org ls [--json]` (also `list`): `GET /v2/orgs` as a table of the admitted
  organisations (organisation, title, listing, get), then, while names are shown, "Other
  organisations (not admitted; ask with aqmas org request ORG --why ...)" by name and title,
  and a sentence saying whether other organisations are listed; `--json` prints
  `{organisations, others_hidden, note}`.
* `aqmas org request ORG --why R` and `aqmas org create ORG [--title T] --why R`: check the
  name and title locally (usage error, exit 2; an upper-case name is answered with "did you
  mean"), send the request, print the Ref and wait like `set import` proposals (the same code,
  `internal/client/ownerwait.go`): Ctrl-C withdraws; an unreachable broker or a 5xx is retried
  until the request would have expired, then it is withdrawn (exit 5); when the withdrawal
  fails, stderr says the request may still be decided until HH:MM. Exit 0 admitted (stderr
  says `aqmas org ls` and `aqmas ls` now show it, and, from `GET /v2/orgs`' `scope`, whether
  it can store values yet and, if not, what the owner does: Security → Passkeys → Test, or
  Security → Buckets → Create), 3 denied, 4 expired or superseded, 130
  cancelled, 1 for a 409 or a 429, 5 unreachable, 2 usage. `aqmas org` and `aqmas org --help` print the
  usage.
* The `not_admitted` message and `aqmas guide` point at `aqmas org request ORG --why ...`.
  `aqmas set import|put --create` (and `aqmas_store_env` with `create`) add to a `not_found`
  for the path that the organisation may not exist or this host may not be admitted to it,
  with `aqmas org ls`, `aqmas org request` and `aqmas org create`.
* `aqmas org ls` has a SCOPE column (`ready`, `untested (owner: Security → Passkeys →
  Test)`, `no key (owner: Security → Buckets → Create)`, `-` on a store that is not sealed);
  `--json` and `aqmas_list_orgs` carry `scope` per admitted organisation; `aqmas_request_org`
  and `aqmas_create_org` carry it once admitted, and leave it out when it is unknown.
* A write into an organisation whose key is missing or untested (`set import|put`, with or
  without `--create`, the owner-device ticket upload, `aqmas_store_env`) is refused by the
  broker with 409 and the code `scope_missing` or `scope_untested` (0.15.0; the messages are
  unchanged, so an older CLI still sees a 409). The CLI says, naming the organisation, that
  nothing can be stored in it yet, what the owner does (Security → Buckets → Create, or
  Security → Passkeys → Test, or the button on the organisation's card under Approvals) and to
  run the command again afterwards. Exit code 1, as for any other refused write.
* MCP: `aqmas_list_orgs` (no arguments), `aqmas_request_org {org, why,
  approval_timeout_seconds?}`, `aqmas_create_org {org, title?, why, approval_timeout_seconds?}`;
  the last two block like the other owner tools and return `{status, ref, org, admitted,
  scope, notes}`; a denied, expired or superseded request is a tool error with the CLI's exit code.

Not done (decision `261201-232700-01`): the import card does not offer "create the scope and
commit". With the key made in the Create and admit tap the only gap left is a skipped Test,
and a proposal into an organisation without a key cannot be accepted at all (its bucket
material is sealed to `pkS` when it arrives).

**Mixed versions.**

| CLI \ bastion | before 0.14.0 | 0.14.0 on |
|---|---|---|
| before 0.14.0 | as before | no `aqmas org`; `not_admitted` as before (the owner admits from Hosts); an admission still answers a pending request made by a newer CLI on the same host |
| 0.14.0 on | `aqmas org ...` says the bastion is older than 0.14.0 (the router's plain 404) and sends nothing else; everything else as before | organisation requests |

0.15.0 (the scope key in the tap) needs no negotiation: the page is part of aqmasd, so page
and broker are the same version, and a plan without `scope_key` is still applied as before. A
broker rolled back to 0.14 keeps the organisations, keys and wraps made by 0.15.0 (they are
ordinary rows) but refuses a plan with `scope_key`. A CLI before 0.15.0 prints
`server: scope_missing: …` for the new codes, still exit 1, and has no SCOPE column.

A broker rolled back to before 0.14.0 ignores `org_request_settings`: names are hidden again
(there is no route that shows them) and nothing uses the default policy.

A page served by an older broker gets 404 from `/api/ui/org-requests` and shows no cards.

# Vault: web form, reveal, signer sets, SSH keys and the bin

Sealed, organisation-scoped installations only. The owner's **Vault** tab
talks to five session-only routes under `/api/ui/seal/vault/`; agents ask
for signatures under `/v2/sign/` and for SSH keys under `/v2/ssh/`.
[SIGNING.md](SIGNING.md) and [SSH-KEYS.md](SSH-KEYS.md) are the guides; this
section is the wire contract.

`GET /api/ui/seal/vault/history?set=SET_ID` (owner session, read-only) returns
`{entries, last_changed_at, last_used_at}` for one application set: its newest
20 audit rows (`{at, actor, action, object, detail}`, as in `/api/ui/state`
`recent`) and, in Unix milliseconds, when it last changed (`vault_commit`,
`vault_signer_create`, `vault_ssh_key_create`, `vault_secret_create`, `vault_restore`,
`env_commit`) and was last used (`env_collect_*`, `sign`, `ssh_key_collect`); 0 when no
such row is among the newest 200 about the set. The rows are
the owner's actions on the set (`object` `set:ID`), what admitted hosts asked
for and collected (their `detail` begins with the set's path) and the owner's
decisions on those. It carries no value, changes nothing and nothing is decided
from it; an unknown, archived or binned set is 404.

## Configuration change review

A cut-over broker whose configuration file differs from the pinned fingerprint holds back what
changed ([ORGANISATIONS.md](ORGANISATIONS.md#configuration-changes)) and offers this review.
Session required; the owner only. It works on sealed and unsealed cut-over brokers.

* `GET /api/ui/config/review` → `{pinned_sha256, repins, last_repin_at, restart_required,
  review}` (`null` on a broker that has not cut over); `review` is `null` when the file matches
  the pin; `restart_required` after a re-pinned `[ttl]` or Cloudflare change until aqmasd
  restarts. `GET /api/ui/state` carries `config_changed: true` while a review waits. The
  review:

  ```json
  {"pinned_sha256":"<64 hex>","config_sha256":"<64 hex>","pinned_verified":true,"complete":true,
   "targets":[{"name":"db-1","change":"changed","fields":[{"key":"address","old":"\"192.0.2.61\"","new":"\"192.0.2.62\""}]}],
   "sections":[{"section":"ttl","fields":[{"key":"max_seconds","old":"28800","new":"3600"}]}],
   "effects":[{"path":"personal/fleet/db-1","effect":"revise"}],
   "held":{"targets":["db-1"],"all_targets":false,"cloudflare":false,"ttl":true},
   "command_templates":["personal/fleet/db-1"]}
  ```

  `change` is `added`, `removed` or `changed`. Fields cover the union of the JSON keys of both
  sides, named by TOML key where the key is a configuration field; `old` and `new` are the
  value's JSON text in the fingerprinted form, `""` when the key is not set on that side. An
  added or removed target lists every key with a value (`false` and `0` included; `null` and
  `""` left out). `sections` are `ttl`, `cloudflare` (absent while disabled) and
  `cloudflare_scopes` (the effective scopes, keyed by scope name, derived from `[cloudflare]`).
  `effects` are what the re-pin does to the personal catalogue: `add` (create, or restore the
  archived set of that name with the default policy), `archive`, `revise` (a new set
  revision); each ends the requests, grants and auto-approvals bound to the old revision.
  `command_templates` (absent when empty) lists the SSH set paths the re-pin removes from every
  command template: archived targets' sets and those of targets whose own `[[targets]]` entry
  changed (every set when the pin could not be verified), never a set revised only because
  `[ttl]` changed (exec certificates live a fixed 60 s). The re-pin removes exactly these (a new
  template revision per organisation, `plan_sha256` `config-repin:<new fingerprint>`, audited
  `exec_templates_repin`); a template left without targets is deleted. A revised
  target whose high-risk or `source_address = false` status changed gets its policy row's
  standing flag derived again.
  `held.ttl`: the pinned `[ttl]` stays in use. `pinned_verified` is false when the pin's
  configuration could not be read back with its own fingerprint; `complete` is false when the
  pinned configuration plus exactly the shown changes does not give `config_sha256`. Either
  holds everything; an incomplete review cannot be approved.
* `POST /api/ui/config/review/challenge` `{"pinned_sha256","config_sha256"}` (the review
  the page shows) → `{canonical, challenge_id, public_key, open?}`; on a sealed broker the tap
  opens the SSH CA bucket for an instant ([Open descriptor](#open-descriptor-and-bound-challenge)).
  409 when no review waits, the review is incomplete, the fingerprints differ from the current
  review, or the configuration file on disk changed again since the start.
* `POST /api/ui/config/review/finish` `{challenge_id, assertion, open?}` →
  `{ok, pinned_sha256, restart_required}`; `restart_required` is true when a `[ttl]` or a held
  Cloudflare change was pinned (applied at the next start). 409 when the pin, the loaded
  configuration, the catalogue or the file changed since the review (another tab, a restart);
  500 for anything else.

The canonical is a v3 review:

| `object` | `action` | `id` | Further keys |
|---|---|---|---|
| `config` | `repin` | the new fingerprint (`config_sha256`) | `review`: the review above as one JSON string, exactly as `GET` returned it (keys in that order, no HTML escaping); `installation` and `epoch` on a sealed broker only |

The page rebuilds the canonical from the review it shows (`web/src/configReview.ts`
`expectedRepin`) and refuses any other text before asking for the passkey; challenge =
SHA-256(canonical). At finish the broker derives the difference again, inside the
transaction, from the pin in its store and the loaded configuration, and requires the signed
`review` byte for byte. It is never a pending item: no approval window, batch or
auto-approval can sign it. The re-pin is audited (`config_repin`, with signer, nonce and the
signed review), pushed, and appended to the store's `config_repins` history with the owner's
full assertion and an SSH CA signature over the framed tuple `("aqmas-config-repin-v1", seq
as uint64, old fingerprint, new fingerprint, SHA-256 hex of the pinned configuration text)`,
each field length-prefixed (uint32 big-endian). On start the broker refuses a history that
does not lead from the cut-over's fingerprint to the pin, a row whose signature does not verify
against its SSH CA public key, and a row whose pinned text does not hash to its fingerprint. A
start with a held change audits `config_changed` and pushes a notice.


## SSH target proposals (0.18.0)

A host admitted to the personal organisation may propose a new SSH target; the owner approves
it on a card with one passkey tap (decision `261206-130000-01`, Forgejo issue #8). Approving
is a configuration re-pin exactly as [Configuration change review](#configuration-change-review)
makes one (same fingerprint rules, same catalogue effects and revision bumps, a history row
signed by the SSH CA, the anchor file moved), with the target added as `Source: "web"`: it lives
in the pinned configuration, never in the file, and is served at once, without a restart. A
target of the same name in the file wins at the next start (the review then shows it as
changed). The owner may remove a target added this way with another tap (Settings →
Configuration). Changing one, and anything else about targets (principal overrides,
`source_address`, user-owned exec helpers), stays a file edit.

Agent API (client certificate; the store must be cut over, else 404):

* `POST /v2/target-proposals` `{name, address, port?, users[], aliases?, host_key?,
  exec_helper?, high_risk?, max_ttl_seconds?, reason}` → `TargetProposal` (pending, ten minutes,
  as an env proposal). Only a host with an active admission to the personal organisation (else
  404 `not_admitted`). Checks: the name as a target name, the address as a host (an IP address
  that is not loopback, unspecified, link-local or multicast, or a name other than `localhost`
  and names under `.localhost`; a name is not resolved here, but when the broker reads the
  host key, below), port 1-65535
  (default 22), 1-8 distinct login users, at most 8 aliases, `host_key` one public key line
  (`ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, or `ssh-rsa` of at least 2048 bits; a comment
  is dropped), `exec_helper` an absolute path, `max_ttl_seconds` 0 or at least `[ttl]
  min_seconds`, the reason one line of 1-500 characters, and the file's own rules for the
  target on its own (400 otherwise). Refused: a second pending proposal of the same name from
  the host (409), more than 10 proposals from the host in an hour (429 `rate_limited`) and the
  shared pending cap (429). **No existence oracle:** a proposal whose name a target already has
  is accepted like any other; the owner's card says it cannot be approved.
* `GET /v2/target-proposals/{id}[?wait=SECONDS]` → `TargetProposal`, long-polled until it is no
  longer pending; only by its host, from the address it was made from. `status`: `pending`,
  `approved` (with `pinned_host_key`), `denied`, `cancelled`, `expired`, `superseded` (the host's
  enrolment was revoked or replaced, or the owner's passkeys were recovered).
* `POST /v2/target-proposals/{id}/cancel` withdraws a pending one (409 when it is not).

`TargetProposal`: `{id, ref, host, address, target: {name, address, port, users, aliases?,
host_key?, exec_helper?, high_risk?, max_ttl_seconds?}, reason, status, created, expires,
pinned_host_key?}` (times in unix ms).

Owner (session, the owner only; nothing here is decided by approval windows, batches or "don't
ask again"):

* `GET /api/ui/targets` → `{proposals: [TargetProposal], web: [{name, address, port, users,
  aliases?, host_key?, host_key_fingerprint?, exec_helper?, high_risk?, max_ttl_seconds?}],
  pinned_sha256, reason?}`: the pending proposals, the targets added on the page, the pin the
  page reviews against, and `reason` when nothing can be added or removed now (a configuration
  change waits for review, an approved change waits for a restart, or the pin is behind its
  anchor).
* `POST /api/ui/targets/preview` `{action: "add"|"deny"|"remove", id? (add, deny), name?
  (remove), pinned_sha256}` → `{action, proposal?, target?, key?, pinned_sha256,
  config_sha256?, review?, proposal_text?, target_text?, problems[], warnings[]}`. For `add`
  the broker reads the target's host key itself (a TCP connection and an SSH key exchange from
  the bastion, at most 10 s, asking for the agent's key type, or ed25519, ECDSA, RSA in that
  order; it stops at the key and never logs in). The broker connects only to an address a
  target may have: every address the connection is about to be made to, after a name was
  resolved on the bastion, is checked against the rule for a proposed IP address (not
  loopback, unspecified, link-local or multicast), and one refused address refuses the
  reading. A key the broker reads is held to the 2048-bit RSA floor. `key`: `scanned` and its
  fingerprint (or `scan_error` and `scan_result`), `supplied` (the agent's) and its
  fingerprint, `match` and the key approving pins:

  | `match` | meaning | pinned |
  |---|---|---|
  | `match` | both, equal | the key |
  | `scanned` | the agent gave none | the broker's |
  | `supplied` | the broker read none (`scan_result` says whether anything answered) | the agent's (a warning says unchecked); none when `scan_result` is `address` |
  | `mismatch` | both, different (also when the machine does not offer the agent's key type) | none: cannot be approved |
  | `none` | neither | none: cannot be approved |

  `scan_result` (absent when a key was read, and from an earlier broker) is `no_answer` (the
  name did not resolve, the connection was refused or timed out), `answered` (a machine
  answered, but no host key that can be pinned was read: not an SSH server, no algorithm in
  common, a disconnect, silence after the connection, an RSA key below the floor) or `address`
  (the address is, or resolves on the bastion to, one the broker does not connect to: a
  problem, never approvable, whatever key the agent gave). `scan_error` is one of the broker's
  own fixed sentences for the failure. Nothing the machine at the address sent is in it or
  anywhere else in the answer: the proposing host chooses that machine. A second reading with
  the usual key types is made only when the first, for the agent's key type, got an answer
  without a key.

  `problems` say why it cannot be approved (a name in use, a clash with the served targets'
  names, aliases, addresses or principals, another target at the same address and port for a
  shared login user or with a different pinned key, a host no longer admitted, a key problem above, an address the broker does not connect to, a waiting configuration review
  or restart, a pin that cannot be read back); Deny is always possible. `review` is the
  configuration review the tap signs: exactly one target `added` (or `removed`), nothing else.
  `proposal_text` and `target_text` are the signed text's fields of those names, verbatim.
* `POST /api/ui/targets/challenge` (same body) → a v3 challenge. The signed text: `{v: 3,
  object: "target", action, id, installation?, epoch?, issued_at, nonce}` with, for `add`:
  `proposal` (canonical JSON of `{id, ref, host, address, target}`; never the reason),
  `host_key`, `host_key_check` (the `match` above), `pinned_sha256`, `config_sha256`, `review`;
  for `deny`: `proposal`; for `remove` (`id` is the target name): `target` (canonical JSON of the
  target), `pinned_sha256`, `config_sha256`, `review`. On a sealed broker an `add` or `remove`
  tap opens the SSH CA for an instant (it signs the history row); a `deny` opens nothing. 409
  when it cannot be approved, or the pin moved since the page read it.
* `POST /api/ui/targets/finish` `{challenge_id, assertion, open?}` → `{ok, pinned_sha256}`. The
  broker rebuilds the change from the store (the host key from the signed text: it is not read
  again) and requires the same text byte for byte (409 otherwise). Audit `target_add` (with the
  key's fingerprint and its check), `target_remove`, `target_proposal_deny`; host-side
  `target_proposal`, `target_proposal_cancel`, and `target_proposal_expire`.

CLI: `aqmas target propose NAME --address ADDR --user USER ... --why TEXT [--port N] [--alias
NAME ...] [--host-key LINE | --host-key-file FILE] [--exec-helper PATH] [--high-risk]
[--max-ttl SECONDS]` (a `.pub` line or `ssh-keyscan` output); MCP `aqmas_propose_target`. Exit
0 approved, 3 denied, 4 expired or superseded, 130 withdrawn. Push and ntfy kind
`target-proposal`.


## Configuration proposals (0.18.0)

A host admitted to the personal organisation may propose a whole new version of aqmas's own
configuration file (decision `261206-150000-01`). It is an agent-queued maintenance task,
`config-apply`, on the existing `POST /v1/setup-requests` path; the owner approves it on its
card with a pinned passkey (setup/run, as every queued task), and the root runner writes it.

* `GET /v2/config` → `{text, sha256, path, max_bytes}`: the file on the machine and the
  SHA-256 (hex) of `text`. 409 when the broker was not started from a file, the file does not
  parse, or it holds `[ntfy] topic_url` (a credential: such a file is never handed out or
  proposed against; a sealed broker keeps the topic in its store).
* `POST /v1/setup-requests` `{task: "config-apply", params: {old_sha256, config}, reason,
  requester}`: `config` is the whole new file, UTF-8 text with tabs and line feeds only (no
  carriage returns, controls or format characters), at most 32 KiB; `old_sha256` the digest of
  the version it was edited from. Refused before the owner is asked: no maintenance runner
  (409); `old_sha256` not the file on the machine now (409); the file unchanged (400); a file
  that does not parse (400); a change to a locked part (403, naming it). Locked:
  `[seal]`, `[updates]`, `[bastion]`, `[vetting]`, `[access]`, `[ntfy]`, `public_base_url`,
  `data_dir`, `listen_agent`, `listen_web`, `cli_download_base_url`, and in `[cloudflare]`
  `api_base`, `allow_insecure_api_base`, the token credentials and files and `snapshot_dir`;
  any key not named as allowed is locked too. Allowed: `[[targets]]`, `[ttl]`, the rest of
  `[cloudflare]`, `[linear]` (0.24.0), `agent_api_url`. Not counted
  against `aqmas bastion task`'s list: `GET /v1/bastion` `tasks` lists the bastion tasks only.
* The pending item is an ordinary queued maintenance request (`setup.task` `config-apply`,
  `setup.params` the canonical `{"old_sha256":…,"config":…}`). The page shows the line
  difference against `GET /api/ui/config/file` (`{text, sha256, path, max_bytes}`, the owner's
  session), but only after checking that file's SHA-256 is the signed `old_sha256`; otherwise
  it says the proposal would be refused. The card is marked "Changes aqmas itself". That
  route needs only a session, so it refuses what `GET /v2/config` refuses, with the same 409:
  a file that holds `[ntfy] topic_url` (the page shows the topic only after a passkey tap of
  its own, "Notifications") or one that does not parse; the card then says it cannot show the
  difference, and no proposal can be waiting against such a file. 404 when the broker was not
  started from a file. A read that is answered is audited `config_file_read` (object `config`,
  detail `sha256=… passkey=…`), once per session and version of the file (decision
  `261224-202043-02`).
* The signed setup canonical's `params` may be up to 48 KiB for `config-apply` (16 KiB for
  every other task).
* The runner checks again, itself: the file on the machine has `old_sha256`, the new one
  parses and changes nothing locked; it keeps a root-only copy of the old file, writes the new
  one, restarts aqmasd and checks its health, and restores the old file (and restarts again)
  when the broker is not healthy. Result: `old_sha256`, `new_sha256`.
* After the restart, a change to SSH targets, `[ttl]` or Cloudflare is held as any edit of the
  file is, until the owner approves it in Settings → Configuration (a second tap: the runner
  only trusts setup signatures, and a re-pin needs the SSH CA opened by its own tap).

CLI: `aqmas config show [--out FILE]` (also writes `FILE.base`, the SHA-256 the edit is based
on; both are written as new files of mode 0600 that replace whatever had those names, so an
existing file's wider mode is not kept and a link is not written through), `aqmas config propose --from FILE [--base SHA256] --why TEXT` (waits like `aqmas bastion
task`: exit 0 applied, 1 failed or refused, 3 denied, 4 expired). MCP `aqmas_propose_config`
`{file, base?, why, approval_timeout_seconds?}`.

## Transport encryption

Values and private keys cross the edge as one RFC 9180 HPKE base-mode message
per fresh key pair: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, the
suite of the bucket-open packet ([Buckets](#buckets)). Public keys are uncompressed SEC1 points (65
bytes); binary fields are unpadded base64url. `T(role, f...)` is the sealed
store's framed tuple (`aqmas-seal`, uint64 1, role, then each field, every
component prefixed with its uint32 big-endian length).

| Direction | Recipient key | `info` | AAD |
|---|---|---|---|
| Browser → broker (form edit, signer import) | Broker's, from `POST attempt`: in memory, one packet, five minutes, bound to the session | `T("hpke-vault", installation, purpose)` with purpose `edit` or `signer-import` | `T("hpke-vault-aad", attempt ID (32 bytes), epoch, set ID as UTF-8)` |
| Broker → browser (reveal) | Browser's, generated for this reveal and named in the signed canonical | `T("hpke-vault", installation, "reveal")` | `T("hpke-vault-aad", SHA-256 of the canonical, epoch, set ID as UTF-8)` |

The edge and any HTTP body logger see ciphertext only. The broker's upload
key is named in the signed metadata (`recipient`), as an open recipient is:
the page signs for the key it sealed to, so a packet opened and re-sealed on
the way is refused by the page before the tap. As with opening buckets
([SEALED.md](SEALED.md)), none of this defends against an edge that serves a
different page: such a page can read what is typed into it. An upload attempt
and a generated key awaiting its tap are dropped after five minutes, at
logout, at **Close all** (also the close before a root session on the
bastion), and when their challenge is refused or finished.
A packet for one set, attempt, boot epoch or purpose does not open as another.
The reveal AAD contains the canonical's digest, and so its nonce: a recorded
response cannot be replayed into a later ceremony. Vectors:
`test/vectors/vault.json` (Go and TypeScript each open what the other sealed).

## Routes

* `GET state` → `{schemes, ssh_key_types, organisations:[{id,slug,title,allow_reveal}], sets,
  deleted, bin_seconds, requests}`. `schemes` are the signer schemes (never the SSH ones);
  `ssh_key_types` are `{id, title, algorithm}` for `ssh-ed25519` and `ssh-ecdsa-p256`;
  `deleted` is the bin and `bin_seconds` (604800) how long an item stays in it (both under
  "Delete, restore and purge" below).
  A set carries `org_id, org_slug, org_title, service_id, service_slug,
  service_title, set_id, set_slug, set_title, kind ("env-set" | "secret" | "signer" | "ssh-key"),
  revision, names, allow_reveal, standing_cap_seconds` (the set's longest "don't ask
  again"; 0 for a signer), for a secret optionally `note, url`, and, for a signer, `scheme, origin, created_at,
  signatures, public_key, public_hex, public_pem, fingerprint` (SHA-256 of the
  raw public key), and, for an SSH key, `scheme` (the key type), `origin, created_at,
  signatures` (logins signed), `public_key` (the raw key, base64url), `authorized_key`
  (`ssh-ed25519 AAAA... comment`), `fingerprint` (`SHA256:...` as `ssh-keygen -lf` prints
  it), `comment` and `handout`. `requests` are pending signing requests and live signing
  grants (below); one for an SSH key carries `use` (`ssh-agent` or `ssh-handout`) and no
  items. Metadata only; needs no open bucket.
* `POST attempt` `{}` → `{attempt_id, recipient, expires_at}`.
* `POST challenge` with a choice (below) → `{canonical, challenge_id, public_key, facts, open?}`.
* `POST finish` `{challenge_id, assertion, open?}` → the action's result.

Every action is a v3 review canonical: sorted keys `action, epoch, id,
installation, issued_at, metadata, nonce, object ("vault"), v (3)`.
`metadata` is a string holding a JSON object with sorted keys, no
insignificant space, `/`, `<`, `>` and `&` unescaped, U+2028/U+2029 as
` `/` `. The page builds the expected metadata from what the owner
chose and what `state` showed, and refuses a canonical that differs by one
byte. `finish` consumes the stored challenge, verifies a fresh user-verified
assertion over its SHA-256 (bound to the descriptor for `reveal` and
`sign-approve`, which open the set's bucket), rebuilds the metadata from current rows and
applies only if it is byte-identical. No vault action can be confirmed under
an approval window; none is part of a batch but an unedited `describe-accept` (0.18.0). *Target fields* below are `org_id, org_slug,
org_title, service_id, service_slug, service_title, set_id, set_slug,
set_title, kind, revision`.

| `action`, `id` | Choice fields | Signed metadata | Result |
|---|---|---|---|
| `commit`, set ID | `attempt_id, enc, ciphertext, commitment` | target fields, `attempt_id, recipient, operation, changes, commitment, result_revision`; 400 when an entry has a blocked name ("Env names") | `{ok}`; a new immutable revision |
| `rename`, set ID | `rename` (`[from, to]` pairs sorted by `from`) | target fields, `rename`, `names` (afterwards), `result_revision` | `{ok}`; a new revision, the sealed values relabelled |
| `reveal`, set ID | `names` (sorted, unique, non-empty), `recipient` | target fields, `names, recipient` | `{enc, ciphertext}` |
| `policy`, org ID | `allow_reveal` | `org_id, org_slug, org_title, old_allow_reveal, allow_reveal` | `{ok}` |
| `signer-create`, new set ID (32 lower-case hex) | `service_id, set_slug, set_title, scheme, source` (`generate` or `import`); for import also `attempt_id, enc, ciphertext` | target fields of the new set (`kind` `signer`, `revision` 0), `scheme, source, attempt_id, recipient` (empty for a generated key), `public_key, fingerprint, result_revision` (0: a signer set stays at revision 0, its key is immutable) | `{set_id, path, scheme, public_key, public_hex, public_pem, fingerprint}` |
| `secret-create`, new set ID (32 lower-case hex) | `service_id, set_slug, set_title, note, url, attempt_id, enc, ciphertext, commitment` | target fields of the new set (`kind` `secret`, `revision` 0), `attempt_id, recipient, env_name, note, url, commitment, result_revision` (1); 400 when `env_name` is blocked | `{set_id, path, env_name}`; the set, its marker and revision 1 |
| `secret-convert`, set ID | `note, url` | target fields (`kind` `env-set`), `env_name, note, url` | `{ok}`; the same set and revision, now a secret |
| `standing-cap`, set ID of an env set, a secret or (0.24.0) an SSH key or a signing key | `standing_cap_seconds` (0 to `ttl.rule_max_hours`, 24 hours unless set, for every kind; whole minutes. Since 0.25.0 an env set or a secret may go above 24 hours too: kept in `set_standing_long`, with `set_standing` at 86400) | target fields, `old_standing_cap_seconds, standing_cap_seconds` | `{ok}`; the set's live "don't ask again" rules end (for a key, with the grants they approved) |
| `sign-approve`, `sign-deny`, `sign-revoke`; request ID | approve: `ttl_seconds, max_signatures`; for SSH logins (`use` `ssh-agent`) and for signing also `standing_seconds` (0.24.0: 60 to the key's limit, whole minutes; 400 for a hand-out, a key whose limit is off, or a denial) | target fields, `request_id, host, enrollment, address, scheme, fingerprint, items` (each `name, size, sha256` and, for a SHA-512 scheme, `sha512`), `requested_ttl_seconds, requested_max_signatures, ttl_seconds, max_signatures, admission_generation, policy_revision, service_revision, soft_cap_seconds, beyond_soft_cap`; for a request about an SSH key also `use`, with `fingerprint` in the `SHA256:...` form and `items` `[]`; `standing_seconds` only when nonzero, and for signing with it `standing_signatures_per_hour` (`ttl.signing_rule_per_hour`) | `{ok}`; with `standing_seconds`, a "don't ask again" rule under the request's ID (docs/SSH-KEYS.md, docs/SIGNING.md). `sign-revoke` also ends the rule made by that request's approval and the rule that approved it (`rule`), each with the grants it approved; the audit row names the rules that were live (`rules_ended=`) |
| `ssh-standing-revoke`, rule ID (0.24.0) | none | the key's target fields, `rule_id, host, enrollment, address, max_ttl_seconds, max_signatures, expires_at`, and for a signing rule `signatures_per_hour` | `{ok}`; the rule and the grants it approved end; 409 when the rule is not live |
| `ssh-key-create`, new set ID (32 lower-case hex) | `service_id, set_slug, set_title, scheme` (`ssh-ed25519` or `ssh-ecdsa-p256`), `source` (`generate` or `import`), `comment, handout`; for import also `attempt_id, enc, ciphertext` | target fields of the new set (`kind` `ssh-key`, `revision` 0), `scheme, source, attempt_id, recipient` (empty for a generated key), `public_key, fingerprint, authorized_key, comment, handout, result_revision` (0) | `{set_id, path, scheme, public_key, fingerprint, authorized_key, comment, handout}` |
| `ssh-key-handout`, set ID | `handout` (must differ from the current value) | target fields, `fingerprint, old_handout, handout` | `{ok}`; turning it off ends hand-out requests that are waiting or approved and not collected |
| `delete`, set ID | `revision` (the one the page showed; another is 409) | target fields, `path` (`org/service/set`), `fingerprint` (the key's for a signer or SSH key, else `""`), `bin_seconds` (604800) | `{ok, purge_at, ended: {grants, standing, releases, pending}}` |
| `restore`, set ID of a binned item | none | the binned item's target fields (with the slug it had), `path, deleted_at` | `{ok, path}`; 409 while a live item has the path, or once the seven days are over |
| `purge`, set ID of a binned item | none | the binned item's target fields, `path, deleted_at, digest` | `{ok}` |
| `describe`, set ID of any live item (also an SSH target or a Cloudflare item) | `description_revision` (the revision the page showed; another is 409), `text, url, facts` | target fields (`kind` as in "Descriptions"), `path, old, old_revision, new, result_revision` (`old_revision` + 1); 400 when `new` equals `old` or fails the checks | `{ok, revision}`; pending proposals for the item end (`expired`, "the description changed meanwhile") |
| `describe-accept`, proposal ID | `text, url, facts` (what the owner accepts: the proposal, or it edited) | the item's target fields, `path, host, enrollment, address, old, old_revision, proposed, new, edited` (`new` differs from `proposed`), `result_revision`; 409 when the proposal ended, the description moved past `old_revision`, the item went or the host's admission ended | `{ok, revision}`; the item's other pending proposals end as for `describe` |
| `describe-discard`, proposal ID | none | the item's target fields, `path, host, enrollment, address, old, old_revision, proposed` | `{ok}` |

In the three `describe` actions `old`, `proposed` and `new` are description objects
`{facts, text, url}` (facts `[{label, value}]` in their order); the host's reason is never
signed. Every other vault action is unchanged. A `describe-accept` of the proposal exactly as
proposed is the one vault action that may also be an item of a Batch ("Batch and window
profiles").

`facts` are unsigned conveniences: `attempt_id` (the broker allocates one for
a generated key) and, for `signer-create`, `public_key, public_hex, public_pem,
fingerprint`; for `ssh-key-create`, `public_key, fingerprint, authorized_key`, which the
page recomputes from the raw public key, the key type and the comment before it shows them. The page copies `attempt_id`, `public_key` and `fingerprint`
into its expected metadata, shows the public key from the canonical, and for
an import the owner compares it with the public half they already know.

**Form edit.** The plaintext is `{"operation","salt","entries":[{"name","value"}],"remove":[names]}`
(`salt`: 32 random bytes, standard base64 with padding). `operation` is
`merge` (add or replace `entries`, delete `remove`, keep the rest) or `import`
(the set becomes exactly `entries`; no `remove`). `commitment` is the env edit
commitment below with, for `merge`, one more group per removed name (sorted):
`"remove"`, the name, an empty value. `changes` is the sorted, comma-joined
list of `NAME:add`, `NAME:replace`, `NAME:remove`. The page never receives old
values: it computes `changes` from the key names in `state`. Limits are those
of an env set (64 keys, 8192 bytes a value, 24 KiB in all); a value may hold
any UTF-8 text except NUL, including newlines. The page stores line breaks
as LF and refuses an imported value that contains a carriage return (a text
box cannot keep one); `aqmas set import` stores such a value exactly.

**Secret (0.10.0).** A secret is one value under one environment variable name, for a
credential that is a single item (one API key). It is **stored as a one-key env set**: the
same `credential_sets` row kind, the same per-set bucket, the same sealed entry record and
the same immutable revisions, plus a row in `secret_sets(set_id, note, url, created)` that
marks it. So nothing new exists in the crypto or bucket code, a secret is requested,
approved, collected, revealed and replaced through the env paths above, and an earlier
binary or CLI sees a one-key env set that `aqmas run` delivers just the same. What differs
is presentation and three rules: the Vault, the catalogue (`kind` `secret`), the listing
and the approval card show a single secret; a `commit` on a secret must leave exactly one
key (400 otherwise; the page replaces the value with an `import` of the one name); CLI
upload tickets (`aqmas set ...`) are refused for it. `secret-create` uploads the form-edit
packet below with `operation` `import` and exactly one entry, sealed for the new set ID
with the commitment over revision 0; one tap creates the set, the marker and revision 1.
`note` is one line of at most 200 bytes of plain text ("Plain text" at the top); `url` is
empty or an `http(s)` URL of at most 300 bytes with a host and no credentials. Both are public
metadata and are signed. `secret-convert` marks an env set that has exactly one key (409
otherwise); the stored value, the path and the revision stay. There is no way back in this
release (create an env set instead).

**Reveal.** Refused for a signer (always), when the organisation's
`allow_reveal` is off. The tap opens the set's bucket for an instant. The plaintext is
`{"entries":[{"name","value"}]}` for exactly the signed names. The audit row
names the set, revision and key names. A new organisation allows reveal;
`policy` turns it off or on.

**Signer.** The private key is generated by the broker, or parsed from the
sealed import packet `{"private_key": text}` (hex seed or scalar; PKCS#8, SEC1
or OpenSSH PEM, unencrypted). It is sealed to the signer's own bucket under
role `signer-key`; `sign-approve` opens that bucket until the grant is used up,
expires or is revoked. No route returns it; there is no export.

**SSH key (0.11.0).** An SSH key pair as a Vault item, for hosts and forges that take a
plain public key. It is **stored as a signer**: a `signer_keys` row whose scheme is
`ssh-ed25519` or `ssh-ecdsa-p256`, the private key sealed to the item's own bucket (kind
`signer`, role `signer-key`), plus a row in `ssh_keys(set_id, comment, handout, created)`.
An earlier binary sees a signer with a scheme it does not know and signs nothing with it.
The schemes sign exactly one thing, the data of an SSH public-key user authentication
request (RFC 4252 section 7, and OpenSSH's `publickey-hostbound-v00@openssh.com` form):
session identifier, `SSH_MSG_USERAUTH_REQUEST`, user, `ssh-connection`, the method, `TRUE`,
the algorithm and **this key's** public blob, with nothing after it. Anything else (an
`SSHSIG` blob, a certificate, arbitrary bytes, a login request for another key) is 400, so
the key is not a signing oracle; `POST /v2/sign/requests` for such a key is 400 and names
`aqmas ssh-agent`. A private key is a signing key or an SSH key, never both: creating
either with a key the broker already holds as the other (binned items included) is 409.
A key is also held under one scheme only: `signer-create` with a key the broker already holds
under another signing scheme (`ed25519` and `ed25519-sha256`, say) is 409, binned items
included.
The key is generated by the broker or parsed from the sealed import
packet (`{"private_key": text}`, purpose `signer-import`: an unencrypted OpenSSH, PKCS#8 or
SEC1 PEM, or a hex seed). `comment` is 1 to 100 printable ASCII characters without a space
at either end and is the third field of the public line; the page proposes
`aqmas:ORG/SERVICE/NAME`. `handout` is the item's "May be handed out" setting, off unless
chosen, changed only by `ssh-key-handout`. There is no reveal and no export; rotation is a
new key, the new public line on the server or forge, then deleting the old item.

**Delete, restore and purge (0.11.0).** `delete` works on an env set, a secret, a signer
and an SSH key (SSH targets and Cloudflare sets are configuration and have no delete
here). One tap over the path, kind and current revision moves the item to the bin:

* its `credential_sets` row is archived and renamed to a tombstone slug
  (`zz-deleted-` + the set ID + `-` + the start of the slug), so the path is free at
  once, and a `deleted_sets(set_id, slug, kind, deleted_at, purge_at, passkey, deleted_by,
  digest)` row keeps what it was called, who deleted it and when;
* every route that resolves a path or lists sets skips it: hosts get the uniform
  `not_found` for the path and for every request or grant about it;
* in the same transaction everything that could still use it ends: pending requests and
  uncollected releases (`expired`, `revoked`), signing and SSH login grants, hand-out
  grants and "don't ask again" rules. `ended` counts them; the item's bucket closes.

`deleted` in `state` lists the bin: the target fields with the original slug, `names`,
`deleted_at, purge_at, deleted_by` (the passkey's nickname), `digest`, for a key `scheme,
fingerprint` (and `authorized_key`), and `path_taken`. `restore` puts the item back exactly
as it was (same ID, revision, sealed records and bucket); nothing that ended comes back, so
the next request asks the owner again. It is refused while a live item has the path.
`purge` and the broker's own sweep, seven days after the delete (`purge_at`; no tap, no
open bucket, no key), delete every sealed record of the item (all revisions, drafts, the key
record), its bucket row with the wrap of the bucket key, its requests, releases and rules,
and the set row. The store runs `secure_delete` and the WAL is truncated afterwards. The
audit log keeps `vault_delete`, `vault_restore` and `vault_purge` (actor `owner`, or
`system` with a detail that starts `auto`) with path, kind, who, when and `digest`: the
SHA-256 over the set ID, kind, revision and the current sealed record (ciphertext), never a
value. A copy of the store made before the purge (a backup, a snapshot) still holds the
sealed records and the bucket wrap, readable only with a passkey or recovery key of the
scope: purging does not reach into backups.

**Dotenv import** (browser and `aqmas set import`): `NAME=value` lines, blank
lines and `#` comment lines. A value is bare (no quote, backslash, `$`,
backtick, `#` or surrounding space), single-quoted (literal, may span lines)
or double-quoted (may span lines; exactly the escapes `\n \r \t \\ \"`).
Nothing is expanded; only space or tab may follow a closing quote; CRLF is
read as LF. Errors name the line, never its content. A value that imports may still need
`--quote` for `aqmas checkout --file`, or process delivery ("Checkout files"): `aqmas set
check` and `set import` say which, by name. Vectors:
`test/vectors/dotenv.json`. Names follow "Env names" (next section): a name aqmas never
stores refuses the file.

## Env names (0.13.0)

A name is capital letters, digits and underscores, at most 64, starting with a letter
(`^[A-Z][A-Z0-9_]{0,63}$`; lower case is never a name, which also keeps out `http_proxy` and
`npm_config_*`). A well-formed name is **allowed** unless the **blocklist** blocks it
(`envset.BlockReason`, `internal/envset/names.go`; the page's copy is `web/src/envnames.ts`,
checked against `test/vectors/envnames.json`; decisions `261201-004306-01` to `-07` and
`261201-011454-01` to `-03`). Every change to a set is still the owner's passkey tap on a card
that lists every name.

**The blocklist cannot be complete.** Any program can read any variable (a Makefile's `?=`,
MSBuild properties, an application's own `API_HOST`), so the list removes the well-known names
and shapes, and the card is the real barrier: every name an edit adds or replaces that is not
**credential-shaped** (ending in `_TOKEN`, `_KEY`, `_SECRET`, `_PASSWORD`, `_PASS`,
`_PASSPHRASE`, `_SALT`, `_CREDENTIAL(S)`, `_DSN`, `_USER`, `_USERNAME` or `_ID`, also with one
qualifier after the credential word; `APP_*`; a Bundler gem-source credential; a Cargo or
Poetry token: `envset.CredentialShaped`, the page's `credentialShaped`) is listed apart as a
setting chosen by the host that can change where a command sends credentials or what it runs.
That is display only, computed by the page; nothing is signed or enforced by it.

**The blocklist** comes before everything (no exception outside its own rules). It blocks:
exact names (`PATH`, `HOME`, `USER`, `LOGNAME`, `IFS`, `ENV`, `SHELL`, `CC`, `MAKE`,
`KUBECONFIG`, `NETRC`, `GOOGLE_APPLICATION_CREDENTIALS`, `SSL_CERT_FILE`, `DOCKER_HOST`, ...);
namespaces (`LD_`, `DYLD_`, `BASH`, `ZSH`, `GIT_`, `SSH_`, `SUDO_`, `PYTHON`, `PERL`, `RUBY`,
`NODE_` except `NODE_ENV`, `JAVA_`, `DOTNET_`, `NPM_CONFIG_`, `PIP_`, `UV_`, `POETRY_` except
`POETRY_PYPI_TOKEN_*`, `BUNDLE_` except gem-source credentials, `CARGO_` except registry tokens,
`GEM_` except `GEM_HOST_API_KEY`, `HEX_` except `HEX_API_KEY`, `COMPOSER` except
`COMPOSER_AUTH`, `R_`, `WINE`, `VK_`, `ANSIBLE_`, `AQMAS_`, ...); a tool's word followed by
capitals or digits without an underscore (`GO…`, `HIST…`, `TERM…`, `VIM…`, `RUST…`, `LESS…`,
`MAIL…`, `NPM…`, `PS1`, `PROMPT`); libpq's `PG…` settings (not `PGPASSWORD`, `PGUSER`);
`VAULT_` except `VAULT_TOKEN`; `TWINE_` except `TWINE_USERNAME`, `TWINE_PASSWORD`;
`ANTHROPIC_` except `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`; `CLAUDE_`, `CMAKE`, `SOCKS`,
`TMUX`, ...; and shapes: suffixes `_OPTIONS`, `_OPTS`, `_ARGS`, `FLAGS`, `ADDOPTS`, `_PRELOAD`,
`_ASKPASS`, `_EDITOR`, `_PAGER`, `_BROWSER`, `_WRAPPER`, `_COMMAND`, `_SHELL`, `_RSH`, `CMD`,
`_PROG`, `_HELPER`, `_BIN`, `_HOOK(S)`, `_CC`, `_CXX`, `_LD`, `_AR`, `_LINKER`, `_LAUNCHER`,
`_COMPILER`, `_TRANSPILER`, `_EMULATOR`, `_PYTHON`, `_INTERPRETER`, `_BINARY`, `_LIB(S)`, `LIB`,
`_LIBRARY`, `_LIBRARIES`, `_PLUGIN(S)`, `_MODULE(S)`, `_LAYERS`, `PATH(S)`, `DIR(S)`, `HOME`,
`_PREFIX`, `_ROOT`, `_RUNTIME`, `_FILE(S)`, `_SOCK(ET)`, `CONFIG`, `_CONF`, `_CFG`, `RC`,
`RCPATH`, `INPUTS`, `TARGETS`, `PROPS`, `_SSH`, `_CA_BUNDLE`, `_CA_CERT(S)`, `_CACERT`,
`_SKIP_VERIFY`, `_SSLMODE`, `_ADDR`, `_PROXY`, `_CDNURL`, `_BINARY_SITE`, `_DOWNLOAD_HOST`,
`_HOSTED_URL`, `_REPOSITORIES`, and anywhere `_EXECUTABLE`, `_ROOTS`, `_ENVIRON`, `_PROFILE`,
`_PLUGIN_PATH`, `_BASE_URL`, `_API_BASE`, `_ENDPOINT`, `MIRROR`, `_INDEX_URL`,
`_EXTRA_INDEX`, `_REPOSITORIES_`, `_INSECURE`, `_AUTHORITY_HOST`, `_METADATA_`,
`_EMULATOR_HOST`, `_REPOSITORY_URL`, `_SERVICE_HOST`. A plain `_HOST` (`DB_HOST`) is allowed
and marked on the card as a setting. A Bundler gem-source credential is `BUNDLE_` and a host
in Bundler's spelling (`.` as `__`, `-` as `___`), at least two labels, the last 2 to 24
letters, the first not `MIRROR`, `LOCAL`, `BUILD`, `GEM`, `PATH` or `GIT`, and not
`BUNDLE_GITHUB__HTTPS` (`BUNDLE_GEMS__EXAMPLE__COM`, `BUNDLE_GITHUB__COM`). `COMPOSER_AUTH`
is allowed; Composer versions differ in which keys of that JSON they take (decision
`261201-011454-01`).

**A blocked name in an edit** (a proposal, an owner-device draft) does not fail the request:
the edit is stored sealed as sent, and the card marks the name blocked with the reason. The
commit can be signed only when every blocked name is dropped or renamed (below). The owner's
own Vault form and secret form never send one: the page refuses to save until it is renamed
or removed, and the broker answers 400 if one arrives.

**The owner's review on commit.** `proposal-commit` and draft `commit` take `drop` (sorted
names the edit sent that are not stored) and `rename` (`[from, to]` pairs sorted by `from`:
the value sent as `from` is stored as `to`) in the challenge body, and the signed env
canonical always carries them (empty or not) with the outcome, as flat keys:
`drop`, `rename`, `result_changes` (the key changes by final name, `NAME:add|replace|remove`),
`result_names` (the set's names afterwards) and `result_withheld` (blocked names the set
keeps because the edit did not touch them; see below). Rules (`envset.Resolve`): drops and
renames name keys the edit sent; a new name is well-formed, not blocked, not the old one, and
not the final name of another kept key; a rename onto a name the set holds replaces that value
(`result_changes` says `replace`); every kept key's final name is deliverable; something must
be left; an unset takes no review. The page computes the outcome itself and offers a tap only
when the broker's canonical is identical; the broker recomputes it at challenge and finish and
applies exactly that. Values stay sealed: a renamed record keeps its ciphertext, bound to the
name it was sealed under (record field `s`), and is delivered under its new name; the next
delivery or reveal, with the bucket open, seals it again under the new name and drops `s`
(audited `env_reseal`). Every write ends in one check: a record new or newly named in that
revision must have a name that is not blocked. A committed
proposal tells its host what happened: `dropped` and `renamed` (`[{from, to}]`) on the
Proposal, present only after a commit that changed something; `aqmas set import|put` print
them and `aqmas_store_env` returns them with the changes as committed.

**Stored names that are blocked now** (stored before a rule covered them) are **withheld**:
`POST /v2/grants/{id}/collect` returns the other entries and `withheld` (the names left out),
however the release was approved (a tap or a "don't ask again" rule), and audits
`withheld=...`. A request for a set whose every name is blocked is answered 409. The Vault
lists such a set as "N names need rename or drop"; the vault action `rename` (metadata: target
fields, `rename` `[from, to]` pairs sorted by `from`, `names` afterwards, `result_revision`;
audited `vault_rename`) renames stored keys without opening the bucket, and a form save with
`remove` drops them. The CLI withholds every name its own blocklist blocks, even if a broker
sends it, and reports what was withheld.

**Delivery and older CLIs.** `POST /v2/env/requests` takes `name_rules` (integer; this version
sends 2). When it is below 2 and the set holds a name 0.12 refused or a blocked name, the
request is answered 409 `upgrade_required` before anything waits for the owner: such a CLI
would collect the values and then refuse them, or not expect a name withheld. `aqmas run
--env NAME` takes any name that is not blocked.

## Signing (agent API, client certificate required)

* `GET /v2/sign/key?path=org/service/set` → the binding: `path, title, org,
  service, set, revision, service_revision, policy_revision,
  admission_generation, enrollment, host, class, scheme, public_key (standard
  base64), default_seconds, soft_cap_seconds`. Admitted hosts only; 404 otherwise.
* `POST /v2/sign/requests` `{binding, reason, ttl_seconds, max_signatures, items}` →
  the pending request. `ttl_seconds` 0 asks for a single-use grant (exactly
  `items`, once, collected within ten minutes of approval); above 0 asks for a
  time-boxed grant of up to `max_signatures` (default 20, at most 1000) for
  one minute to 24 hours. An item is `{name, size, sha256}` plus `sha512` or `message`
  (standard base64) when the scheme signs that; `size` is -1 when only a digest
  was given. At most 16 items a call and, for a scheme that signs the artifact
  itself, 40 KiB of artifacts. At most 30 requests an hour from one host
  (429), whatever became of them; ended requests are forgotten after 30 days
  (the audit log keeps them).
* `GET /v2/sign/requests/{id}`, `POST .../{id}/cancel`, `GET /v2/sign/grants/{id}`,
  `POST /v2/sign/grants/{id}/end`: metadata, cancel, end early.
* `POST /v2/sign/grants/{id}/sign` `{items}` → `{request, signatures:[{name, sha256, signature}]}`.
  423 `locked` while the signer's bucket is closed (after a restart:
  **Reopen**). Same host and address as the request. Each signature is
  verified against the public key and audited (path, scheme, digests, size,
  name, enrollment, address) in the transaction that spends the grant.

| Scheme | Key | Broker receives | Signature |
|---|---|---|---|
| `ed25519` | Ed25519 | the artifact (at most 4096 bytes) | pure Ed25519 over it; 64 raw bytes |
| `ed25519-sha256` | Ed25519 | SHA-256 | pure Ed25519 over the 32 raw digest bytes; 64 raw bytes |
| `ed25519ph` | Ed25519 | SHA-256 and SHA-512 | RFC 8032 Ed25519ph, empty context; 64 raw bytes |
| `ecdsa-p256-sha256` | P-256 | SHA-256 | ECDSA over the digest; ASN.1 DER |

A key has one scheme for life, fixed in the signed `signer-create` and inside
its sealed record.

## SSH keys (agent API, client certificate required)

* `GET /v2/ssh/key?path=org/service/key` → `{binding, authorized_key, fingerprint, comment,
  handout}`; `binding` is the signing binding above with the SSH key type as `scheme`.
  Admitted hosts only; a path that is not an SSH key is 404.
* `POST /v2/ssh/requests` `{binding, reason, use, ttl_seconds, max_signatures}` → the pending
  request (a signing request with `use` and no items). `use` `ssh-agent` asks for a login
  grant: `ttl_seconds` 60 to 86400, `max_signatures` logins (default 20, at most 1000);
  never single-use. `use` `ssh-handout` asks for one delivery of the private key
  (`ttl_seconds` 0, one use, collected within ten minutes of approval) and is 403 unless the
  key's `handout` is on. The limits of signing requests apply (pending per host, 30 an hour).
* The request and grant are read, cancelled and ended through `/v2/sign/requests/{id}`,
  `.../cancel`, `/v2/sign/grants/{id}` and `.../end`.
* `POST /v2/sign/grants/{id}/sign` `{items}` signs logins under an `ssh-agent` grant: each
  item is `{name, size, sha256, message}` with the login request data as `message`. The
  broker parses it, refuses anything that is not a login request for this key, signs, checks
  the signature and audits `sign` with `use=ssh-agent`, the remote `user`, the session
  identifier's SHA-256 and, when the request was host-bound, the server host key's
  fingerprint. Signatures are 64 raw bytes (Ed25519) or ASN.1 DER (ECDSA); the CLI wraps
  them in the SSH signature format.
* `POST /v2/ssh/grants/{id}/key` `{}` → `{request, private_key, authorized_key}`: the
  OpenSSH private key file, once, under an approved `ssh-handout` grant, to the host and
  address that asked, while `handout` is still on. Audited as `ssh_key_collect` (path, type,
  fingerprint, enrolment, address). 423 `locked` does not spend the grant. This is the only
  route that returns a private key.
* "Don't ask again" (0.24.0): when a live rule of the owner's covers an `ssh-agent` request
  (same enrolment, address and binding; the key's limit on; its bucket open), the request is
  approved at once: the answer is still `pending`, and the first `GET /v2/sign/requests/{id}`
  finds it `approved` with `rule` set to the rule's ID, its `ttl_seconds` and
  `max_signatures` no more than the approved grant's. At most 20 such grants an hour per rule
  (429 `rate_limited` beyond); audited `ssh_auto_approve`. The owner's
  `GET /api/ui/seal/vault/state` lists live rules as `ssh_standing`: `{id, kind, set, path,
  host, enrollment, address, max_ttl_seconds, max_signatures, signatures_per_hour?,
  created_at, expires_at, uses}` (`kind` `ssh-login` or `sign`), with `rule_max_seconds` and
  `signing_rule_per_hour` beside it.
* "Don't ask again" for signing (0.24.0, decision `261217-120000-01`): a live rule on a
  signing key covers a **single-use** `POST /v2/sign/requests` (no `ttl_seconds`) from the
  same enrolment, address and binding, while the key's limit is on and its bucket open. The
  answer is still `pending`; the first `GET /v2/sign/requests/{id}` finds it `approved` with
  `rule` set and a grant over exactly its items, collected within ten minutes. The rule
  covers at most 16 artifacts a request and its `signatures_per_hour` (the setting when it
  was made) in an hour, counted over the grants it approved; a request beyond that is an
  ordinary pending request (audited `sign_rule_over_cap`). Audited `sign_auto_approve` with
  the digests and the hour's count. A time-boxed request is never approved by a rule.

**Policy automatic approvals (0.24.0, decision `261217-120000-01`).** A Cloudflare scope marked
automatic in an organisation's rules and an exec template whose approval is `auto` approve
without a tap only while their time limit lasts: `ttl.auto_approval_hours` (24 unless set)
from the owner's tap that turned them on, from a renewal, or, for the ones already on at the
upgrade, from the first start of 0.24.0. Then matching requests are pending requests again
(an exec card names the template and says it lapsed). The limit is stored in
`auto_approvals`, keyed by the setting, outside the signed policy.

* `GET /api/ui/auto-approvals` (owner, or an approver for its organisations) →
  `{items:[{id, kind, key, org_id, organisation, what, armed_at, armed_by, expires_at, live,
  off}], seconds}`. `kind` is `cloudflare` (`key` `SET_ID/SCOPE`) or `exec` (`key`
  `ORG_ID/TEMPLATE_ID`); `id` is the first 32 hex digits of the SHA-256 of
  `aqmas.auto-approval.v1\0KIND\0KEY`; `armed_by` is `upgrade`, `policy`, `renew` or
  `turned-on`; `seconds` is what a renewal gives.
* `POST /api/ui/auto-approvals/challenge {id}` (owner) → `{challenge_id, canonical,
  public_key}`: canonical v1 object `auto_approval`, action `renew`, the setting's `id`, key
  `params` = the compact JSON of `{kind, key, org_id, organisation, what, seconds}`; 409 when
  the setting is not on in its policy. `POST /api/ui/auto-approvals/renew {challenge_id,
  assertion}` → `{ok}`, re-checked against the policy in the transaction; audited
  `auto_approval_renew` and announced on ntfy with the time it now ends (`aqmas: automatic
  approval renewed until 2026-12-25 20:40 UTC [ref ABC123]: exec template uptime`).
* `POST /api/ui/auto-approvals/off {id}` → `{ok}`, no tap (it only takes access away; the
  owner or an approver of the setting's organisation); 409 when it lapsed or is off already
  (one with no time limit yet, listed `live` with `expires_at` 0, gets one and is turned off).
  The policy is unchanged; Renew turns it on again. Audited `auto_approval_off`.
* A lapsed or turned-off setting keeps no bucket open: the "auto" hold it put on the
  Cloudflare item's bucket or on the SSH CA ends at the next pass, and an approval card no
  longer says its tap re-arms it. Renew puts the hold back on a bucket that is open; on a
  closed one the next card's tap re-arms it, as after a restart.
* The sweeper sends an ntfy notice an hour (or a quarter of the time, if shorter) before a
  setting lapses and audits the lapse (`auto_approval_lapsed`); each start of the time limit
  is audited `auto_approval_armed`.

`aqmas ssh-agent` creates a directory (0700) with a socket (0600) under `XDG_RUNTIME_DIR`
or the temporary directory, serves the SSH agent protocol on it with exactly one identity,
answers `SSH_AGENTC_SIGN_REQUEST` for that identity by checking the data is a login request
and forwarding it, and answers every other request (add, remove, lock, unlock, extensions)
with a failure. The socket and its directory are removed when the command ends. The grant
is remembered per key in the CLI's configuration directory like a signing grant.

# Bastion access

Design, rules and the owner's steps: [BASTION-ACCESS.md](BASTION-ACCESS.md). This is the wire
summary. A bastion session is request kind `bastion`: it has endpoints of its own, and the
generic request endpoints (`/v1/requests…`, batches, windows) answer 404 or refuse for it.

## Agent API (client certificate required)

* `GET /v1/bastion` → `{name, address, port, inspect_user, admin_user, root_allowed,
  inspect_max_seconds, inspect_default_seconds, root_max_seconds, tasks[]}`; 404 while access
  to the bastion is not installed.
* `POST /v1/bastion/requests {level, public_key, reason, ttl_seconds, requester}` → 201
  `RequestCreated`. `level`: `inspect` | `root`. `reason` is required. `ttl_seconds` 0 means
  the default (inspect 3600, root 1800); it is clamped to the level's maximum (root 3600).
  `root` from a host or address that is not on root's allowlist → 403, nothing queued. The
  limits of `POST /v1/requests` apply (5 pending, 120 an hour that wait for the owner).
* `GET /v1/bastion/requests/{id}?wait=` → `RequestStatus`. The grant is `{id, kind:"bastion",
  not_before, not_after, ssh{certificate, principals, target_host, target_address,
  target_port, login_user, known_hosts_line}}`. Inspect: the certificate on every poll. Root:
  the request reads `pending` until the alert attempt is recorded; the certificate is returned
  by one poll only, from the requesting address, within 5 minutes of approval (later:
  `revoked`); afterwards `certificate` is `""` and `decision_note` says why.
* `POST /v1/bastion/requests/{id}/cancel`.
* `POST /v1/setup-requests {task, params, reason, requester}` → 201 `RequestCreated`. Tasks:
  `os-update` (`{"kernel":false}` only), `reboot`, `restart-cloudflared`, `restart-broker`,
  `disk-usage`, `journal-vacuum` (`{"keep_days":7…365}`). 403 for any other task or
  parameters only the owner may choose; 429 when one is already pending for the host, three
  are pending in all, or the host asked three times in five minutes.
* `GET /v1/setup-requests/{id}?wait=&after=` → `{id, task, status, decision_note, run?}` with
  `status` `pending | approved | denied | expired | cancelled` and, once approved,
  `run{state, step, message, log[], result{}, finished_at}`, `state` `queued | running |
  waiting | done | failed | refused`. `after=<state>` makes the long poll wait until the run
  leaves that state.
* `POST /v1/setup-requests/{id}/cancel`.

## Certificates

| Level | Principal | Critical options | Extensions |
|---|---|---|---|
| inspect | `aqmas-inspect@<name>` | `source-address`, `force-command="/usr/local/bin/aqmasd inspect"` | none |
| root | `<admin_user>@<name>` | `source-address` | `permit-pty` |

Key id `aqmas:<grant-id>:<requesting-host>:bastion-<level>`; serial = grant row id.

## Web API

* `GET /api/ui/state`: pending items of kind `bastion` carry `bastion{level, target,
  target_address, target_port, login_user, principal, key_fingerprint, host_id, ssh_ca,
  host_key, cert_profile, sealed, open_buckets[], alert_channel}`; items of kind `setup` carry
  `setup{task, title, summary, steps[], reversible, warning, params, blocked}`.
  `bastion_root_until` is set while a root certificate is unexpired and unrevoked.
* `POST /api/ui/requests/{id}/challenge {action, ttl_seconds, close_buckets}` and
  `…/decide`, as for every request. `close_buckets` is required for a root approval of a
  sealed store and refused everywhere else; standing and indefinite choices are refused.
  Decide answers `{id, kind, status, level, closed_count, alert}` with `alert` `sent | failed
  | off` (root) and stays open until the alert attempt is over (at most 10 s).
* `GET /api/ui/bastion` → the Bastion access section (fields in BASTION-ACCESS.md §10).
* Revoking a bastion grant: `POST /api/ui/grants/{id}/challenge|revoke`, as for every grant.
* Queued maintenance: approve with the Setup flow ([SETUP.md](SETUP.md)) passing `request`;
  drop with `POST /api/ui/setup-requests/{id}/dismiss`.

## Canonical text

`request` with `kind:"bastion"` (version 1 in every mode), besides the common keys:
`kind, level, requesting_host, host_id, address, target, target_address, target_port,
login_user, principal, key_fingerprint, ssh_ca, host_key, cert_profile, ttl_seconds, sealed,
open_buckets, close_buckets, alert_channel`. Example (root, sealed store, one bucket open,
"close first" chosen):

```json
{"action":"approve","address":"192.0.2.21","alert_channel":true,"cert_profile":"source-address;permit-pty","close_buckets":true,"host_id":"01JD…","host_key":"SHA256:…","id":"01JE…","issued_at":"2026-11-23T10:00:00Z","key_fingerprint":"SHA256:…","kind":"bastion","level":"root","login_user":"alice","nonce":"…","object":"request","open_buckets":"[\"SSH user CA\"]","principal":"alice@bastion","requesting_host":"dev-1","sealed":true,"ssh_ca":"SHA256:…","target":"bastion","target_address":"192.0.2.10","target_port":22,"ttl_seconds":1800,"v":1}
```

Rules both sides enforce when building and parsing: `level` is `inspect` or `root`;
`cert_profile` is `source-address;force-command` for inspect and `source-address;permit-pty`
for root; `principal` equals `login_user@target`; `open_buckets` is the JSON encoding
(no whitespace, no HTML escaping) of a sorted array of distinct strings; a non-empty list,
`close_buckets:true` and `alert_channel:true` occur only on a root `approve` or `confirm`
(the first two only when `sealed`); `ttl_seconds` is 0 for `deny`, positive for `approve`
and `confirm`, and at most 3600 for root. There is no `standing_hours` key, and no
`standing` object of this kind.

**Two signatures for root (0.21.0, decision `261210-190000-01`).** A root session is
approved with `action:"approve"`, which records the choice (`ttl_seconds`, `close_buckets`)
and answers `BastionDecision {status:"pending", step:1}`: nothing is opened, issued or
alerted, and the pending item gains `bastion.first {ttl_seconds, close_buckets, at, until}`.
Then `action:"confirm"`, the same request and choice before `until` (five minutes): this is
the decision that opens the SSH CA (its challenge carries the bucket tap), issues, audits
`bastion_root` and alerts. `confirm` is refused for anything but a root session on the
bastion, without a first approval, after `until`, or with another choice (409). `deny` ends
both. Root's allowlist file may be `{"hosts":[],"any_personal":true}`: any host admitted to
Personal may ask (a broker switched to organisations only); `GET /api/ui/bastion` reports it
as `any_personal`, and `suggested_admin_user` is the account recorded by the installer in
`/etc/aqmas/installed-by`.

## CLI

```
aqmas ssh bastion --why "…" [--level inspect|root] [--ttl D] [-- <inspect command>]
aqmas ssh|mosh [ADMIN@]BASTION-OR-ADDRESS --why "…"  # root as the admin account (two taps)
aqmas cert bastion --why "…"                      # inspect only
aqmas bastion                                     # what this host may ask for
aqmas bastion task <task> --why "…" [--keep-days N]
```

Inspect reuses its cached certificate like any SSH grant. Root never touches the cache: key
and certificate live in a private temporary directory for the one `ssh`, which runs as a
child, and are deleted when it exits. `aqmas bastion task` exits 0 when the task is done, 1
when it failed or the runner refused it, 3 when the owner dismissed it, 4 when it expired.

# LLM vetting (shadow mode)

Design and reasons: [LLM-VETTING.md](LLM-VETTING.md). Go types: `internal/vetapi` (the source
of truth; this section describes them). Nothing here is on the agent API: hosts cannot see,
start or influence vetting, and no decision reads a vote. Two surfaces: the local socket
between the broker (`aqmasd serve`) and the vetting service (`aqmasd vet serve`), and owner
web routes for the Shadow votes page.

## Broker configuration

```toml
[vetting]
socket = "/run/aqmas-vet/vet.sock"   # unset or "": vetting is not installed; nothing is built or sent
```

## Vetting service configuration (`/etc/aqmas-vet/config.toml`, root-owned)

```toml
enabled = true                        # root's kill switch, re-read (by mtime) before every call
socket = "/run/aqmas-vet/vet.sock"   # the broker's socket; under systemd socket activation
                                      # (aqmas-vet.socket: root:aqmas 0660) systemd creates it
operator_socket = "/run/aqmas-vet/operator.sock"   # the operator commands' socket
                                      # (aqmas-vet-operator.socket: the service's user only);
                                      # "" = the socket above
# socket_group = ""                   # only when the service creates its sockets itself (no
                                      # socket activation: tests, a start by hand)
socket_users = ["aqmas"]              # peers (SO_PEERCRED) allowed besides the service's own user;
                                      # required for the broker (without it only the service's own
                                      # uid may connect); socket_uids = [...] takes numeric uids;
                                      # an unknown name stops the start
db = "/var/lib/aqmas-vet/vet.db"
retention_days = 365                  # for inputs whose scope the broker has not pushed
egress_proxy = ""                     # http://host:port for the cloud providers; "" = direct
max_queue_age_seconds = 1800

[anthropic]
enabled = true
base_url = "https://api.anthropic.com"
model = "claude-sonnet-5-5"
# effort = "high"                     # low, medium, high, xhigh, max; absent or "" = not sent:
                                      # the model's own default (the setup form's default)
key = "anthropic.key"                 # a name in $CREDENTIALS_DIRECTORY, or an absolute path
# max_tokens = 16000                  # default 16000 and 120 s with the model's default effort or
# timeout_seconds = 120               # medium and above (thinking counts and takes time); 4096
                                      # and 30 s with low. An explicit value wins.
concurrency = 2

[openai]
enabled = true
base_url = "https://api.openai.com"
model = "gpt-6.2-astra"
# reasoning_effort = "low"            # minimal, low, medium, high; absent or "" = not sent:
                                      # the model's own default (the setup form's default)
# max_output_tokens = 16000           # defaults as for anthropic, by reasoning_effort
key = "openai.key"
# auth = "key"                        # or "chatgpt": the owner's ChatGPT plan instead of an API
                                      # key (no `key` then, no price needed, base_url must be
                                      # https://api.openai.com); sign in on the Shadow votes page
                                      # or with `aqmasd vet chatgpt-login` (LLM-VETTING.md §1)
# token_file = "/var/lib/aqmas-vet/chatgpt.json"   # auth = "chatgpt": the sign-in, rewritten on
                                      # every refresh; its directory must not be writable by others
# timeout_seconds = 120               # (minimal, low: 4096 and 30 s)
concurrency = 2

[local]
enabled = true
base_url = "https://192.0.2.30:8443"  # the site's llama-server
model = "qwen3.6-35b-a3b"             # must equal the id GET /v1/models reports
model_sha256 = ""                     # the GGUF's digest, logged with every call
tls_pin_sha256 = ""                   # SHA-256 of the server certificate (DER); set: only that certificate is accepted
key = "local.key"
timeout_seconds = 60
concurrency = 1
max_tokens = 512

# Optional: a price overrides the built-in one (vetapi.BuiltinPrices) for that model.
[prices."anthropic/claude-sonnet-5-5"]  # USD per million tokens
version = "2026-11-30"
input = 2.0
output = 10.0
cache_read = 0.10
cache_write = 2.50

[prices."openai/gpt-6.2-astra"]           # no OpenAI model is built in: without this the
version = "2026-11-30"                    # cost of its calls is logged as unknown
input = 8.0
output = 40.0
cache_read = 0.40
cache_write = 10.0
```

"Set up LLM vetting" (SETUP.md) writes this file from the settings the owner signs (a header says
so; running the task again rewrites it) and sets `[vetting] socket` in the broker's.

Votes never hold up a request: the broker hands an input over without waiting (1 s, dropped on
failure) and the service's own workers make the calls, so the longer default limits of the
model's default effort and of `high` and above (16000 tokens, 120 s, decision
`261201-100000-05`) only make a vote slower; a call queued longer than `max_queue_age_seconds`
is skipped as stale.

A cloud call is priced by its `[prices]` entry, else by the built-in table (`vetapi.BuiltinPrices`,
Anthropic's first-party prices as of 2026-11-03 for `claude-fable-5-2`, `claude-opus-5-5`,
`claude-sonnet-5-5` and `claude-haiku-5-5`; exact model IDs only), else its cost is **unknown**:
the call is made and logged with its tokens, `cost_unknown = 1` and `price_version = "unknown"`,
and never counted as 0. A call whose cost would be unknown while the provider has a cap (or a
replay has a cost limit) is not made (`skipped: price`). The local vetter costs 0. A vetter with `enabled = false` or no key is not called. A
`base_url` must be `https://` unless the section sets `allow_insecure_base_url = true`, which is
for tests against fake providers only. The configuration snapshot stored with each run holds no
key and no credentials of `egress_proxy`.

## Socket (`/run/aqmas-vet/vet.sock`)

HTTP/1.1 over a Unix stream socket, JSON bodies, errors `{"error","message"}`. The socket's
permissions are the authentication; the broker is the only client of this socket (root:aqmas
0660, made by systemd's `aqmas-vet.socket`); the `aqmasd vet` operator commands use the same API
on `operator_socket` (made by `aqmas-vet-operator.socket`, the service's user only). Every
connection's peer uid (`SO_PEERCRED`) must be the broker's (`socket_users`) or the service's own.
The broker's calls for inputs and labels have a 1 s deadline and are dropped on failure, never
retried on a request's path.

| Call | Body → answer |
|---|---|
| `POST /v1/inputs` | `{"input": Input}` → `202 {"input_id"}`; `200` when that input ID is already held; `409 {"error":"disabled"}` when vetting is off (globally, by root's switch, or for the input's scope); `400` for an unknown schema or kind |
| `POST /v1/labels` | `Label` → `204`; a label for an object with no input is kept (the input may arrive later) |
| `GET /v1/inputs/known?since=RFC3339` | → `{"ids":[input_id…]}` |
| `PUT /v1/scopes` | `Settings` → `204`. Until the first push after the service starts, every input is refused as disabled |
| `GET /v1/health` | → `Health` |
| `GET /v1/summary?from&to&scope` | → `Summary` (`scope` may repeat; none = all) |
| `GET /v1/cases?filter&kind&vetter&from&to&scope&limit` | → `[CaseSummary]`, newest first, `limit` ≤ 500 (default 100); `filter` ∈ `all, disagree, false-low, tripwire, split` |
| `GET /v1/cases/{input_id}` | → `Case`. While the request is undecided (no label, younger than 48 h) `calls` is empty and `withheld` is `"votes withheld until decided"`; case lists mark such inputs `votes_withheld` with no votes |
| `POST /v1/runs` | `ReplayRequest` → `202 {"run_id"}` |
| `GET /v1/runs` | → `[Run]` |
| `GET /v1/runs/{id}/compare?with=ID` | → `Compare` |
| `GET /v1/export?from&to&scope` | → `application/x-ndjson`, one `Record` per line |
| `POST /v1/purge` | `PurgeRequest` → `PurgeResult` |
| `POST /v1/chatgpt/start` | `{}` → `ChatGPTStart {attempt, authorize_url, expires_at}`: a ChatGPT sign-in of the OpenAI vetter (only when it runs with `auth = "chatgpt"`; else 409). Its PKCE verifier, state and nonce stay in the service; an attempt lives 15 minutes, at most four are open |
| `POST /v1/chatgpt/finish` | `{attempt, callback}` (the address the browser was sent to) → `ChatGPTResult {signed_in, account, test, test_ok, revoked, note}`. `400 bad_callback` when the address is not this attempt's (the attempt stays open); `404 no_attempt` when it is unknown, used or expired; `409 sign_in_failed` with the reason otherwise (the attempt is spent; tokens OpenAI issued before the failure are revoked, the working sign-in stays). On success the token file is written under its lock, then the sign-in it replaced (and a renewal held only in memory) is revoked, and one test call made (not recorded) |
| `POST /v1/chatgpt/signout` | `{}` → `ChatGPTResult` (`revoked`, or a `note` saying what failed): the tokens are removed (the client and host IDs kept) and revoked at OpenAI |
| `GET /v1/models?vetter=V` | → `ModelList {vetter, models:[ModelInfo {id, display_name, created_at, effort_known, efforts}], fetched_at, truncated, filtered}` (newer than 0.13.0): the models the vetter's stored credential can use, newest first, fetched with that credential through the vetter's own client (egress proxy, timeouts, TLS pin). `anthropic`: `GET {base_url}/v1/models?limit=100[&after_id=]` (headers as for calls), at most 10 pages; `efforts` are the levels of `capabilities.effort` whose `supported` is true (`effort_known` with none: the model takes no effort; anything missing or of another shape: nothing known). `openai` (API key): `GET {base_url}/v1/models`, models whose ID names embeddings, speech, transcription, images, moderation, realtime or legacy completions left out (`filtered` counts them). `local`: `GET {base_url}/v1/models` (`data[].id`, `models[].model`/`name`). IDs must match the setup's model pattern; at most 500 models (`truncated`), 1 MiB per page; a list is kept 10 minutes, a failure is not. `400` unknown vetter; `409 unavailable` when the vetter is not running with a key (no key file, switched off, not configured) or is on the ChatGPT plan; `502 provider` when the provider cannot be reached or refuses (the message gives the HTTP status and the provider's error type, never its text). Nothing is written to the log |

**Agreement** (used by summary, cases and compare). A verdict *passes* when its risk is `low`.
The owner *passes* a request whose label outcome is `approved` or `committed` (with no later
`revoked`), and *stops* one that is `denied`, `revoked` or `discarded`; `expired` and
`cancelled` are not labels for agreement. Agree = both pass or both stop. **False low**: the
verdict passes, the owner stopped it. **Fast-path candidate**: the verdict passes, the owner
passed it by a tap (`owner-tap`, `batch`, `window`). **Tripwire candidate**: the request was
approved silently (`standing-rule`, `env-rule`, `policy-auto`, `sign-grant`, i.e. the
input's `facts.decision_path`) and the verdict is `high`. **Split**: the vetters' risks for one
input and prompt are not all equal.

## Vetting input (`aqmas.vet.input/1`)

Built by the broker from committed rows after the request's transaction. `input_id` is
`<kind>:<event>:<object_id>`. Withheld fields are the string `"[withheld]"` and named in
`withheld`; capped fields are named in `truncated`.

```json
{
  "schema": "aqmas.vet.input/1",
  "builder": "aqmasd 0.12.0",
  "input_id": "exec:created:01JF…",
  "kind": "exec",
  "event": "created",
  "object_id": "01JF…",
  "at": "2026-12-01T10:00:00Z",
  "scope": {"id": "01JA…", "label": "personal"},
  "facts": {
    "host": {"id": 7, "name": "dev-1", "class": "agent", "address": "192.0.2.21", "enrolled_days": 41},
    "target": {"name": "web-1", "high_risk": false},
    "login_user": "deploy", "login_is_root": false,
    "ttl_seconds": 60,
    "grant": "run the command in action.command once as deploy on web-1; its output returns to the requesting host",
    "decision_path": "owner"
  },
  "action": {"command": "[\"systemctl\",\"status\",\"nginx\",\"--no-pager\"]", "bound": true,
             "parsed": {"argv": ["systemctl", "status", "nginx", "--no-pager"], "cwd": "", "env": [],
                        "stdin_bytes": 0, "stdin_sha256": "", "flags": [], "tier": "ordinary",
                        "template": "", "template_revision": 0}},
  "claims": {
    "reason": "check why nginx fails to reload",
    "requester": {"tool": "claude-code", "session_id": "…", "cwd": "/home/dev/proj", "user": "dev", "pid": 4242}
  },
  "context": {
    "window_hours": 24,
    "history": [{"kind": "ssh", "object": "web-1", "ttl_seconds": 1800, "outcome": "approved", "decided_by": "owner-tap", "age_seconds": 3600,
                 "scope": "01JA…", "vetters": ["anthropic", "local", "openai"]}],
    "other_scopes_requests_24h": 3,
    "first_for_object_by_host": false, "first_kind_by_host": true,
    "requests_1h": 2, "requests_24h": 9, "median_requests_per_day_7d": 6,
    "owner_denials_7d": 0, "owner_revocations_7d": 0
  },
  "withheld": [],
  "truncated": []
}
```

`facts.decision_path` is how the broker treated the request when it was made: `owner` (a card),
`standing-rule`, `env-rule`, `policy-auto`, `sign-grant`, or `proxy` (a Cloudflare write under a
grant). `facts.grant` is a fixed sentence per kind and grant shape, written by the broker from
the same fields as the approval card. Per kind (all have `facts.host`, `facts.decision_path`,
`facts.grant`; `claims.reason` and `claims.requester` where the request carries them):

| `kind` | `facts` | `action` (enforced exactly) | other `claims` |
|---|---|---|---|
| `ssh` | target {name, high_risk, max_ttl_seconds, `not_address_bound` (only when true: a target with `source_address = false`)}, login_user, login_is_root, ttl_seconds, cert_profile (`no-source-address;…` for such a target) | — | — |
| `exec` | target {name, high_risk}, login_user, login_is_root, ttl_seconds (60) | command: the canonical argv text the owner signs (a compact JSON array, as in the `argv` canonical key); bound: true; `parsed`: {argv, cwd, env, stdin_bytes, stdin_sha256 (never stdin itself), flags, tier, template, template_revision, analysis (the signed findings, 0.18.0)}; command and parsed both group `commands` | — |
| `cloudflare` | scope, scope_params, mode, risk, ttl_seconds, indefinite | — | — |
| `cf-write` | grant_scope, refused, refusal, upstream_status | method, path, query, route (the matched template), body_sha256, body_size, and `fields`: only the allow-listed fields of that route (`cfproxy.vetAllow`; at most 16 KiB, else left out and named in `truncated`). `fields` and `body_sha256` are group `cloudflare-bodies`: both are `"[withheld]"` when a scope withholds it. Never the body itself | — |
| `bastion` | level, ttl_seconds, sealed | — | — |
| `setup` | task | params | — |
| `env-release` | path (group `paths`), item_kind, revision, key_names (group `key-names`), mode, ttl_seconds, indefinite | — | — |
| `env-proposal` | path, new_service, new_set, changes [{op, key}] (keys: group `key-names`) | — | — |
| `sign` | path, scheme, grant (`single` / `time-boxed`), ttl_seconds, max_signatures, artifacts [{size, sha256}] | digests | artifact_names (group `artifact-names`) |
| `ssh-key` | path, use (`ssh-agent` / `ssh-handout`), ttl_seconds, max_logins | — | — |
| `enrollment` | name, address, class, replaces_existing | — | — |

Never in an input: values, private keys, CA material, tokens, certificates, passkey or session
data, signing payload bytes, Cloudflare response bodies and Cloudflare request bodies (only their
digest, size and allow-listed fields). Text fields are valid UTF-8 with control characters other
than newline and tab replaced; caps: reason 500 bytes, cwd 256, command 4096, Cloudflare write
fields 16 KiB. History carries no earlier free text, and items from scopes that are off are only
counted. Each history item's `scope` and `vetters` are for the vetting service: it sends an item
to vetter V only when V is in `vetters` and the item's scope still allows V, and it removes both
fields before sending. With group `paths` withheld, paths become stable pseudonyms
`p-<12 hex>` (keyed per installation).

## Vetter adapters

Every call: the prompt's fixed system text, and one user message `<request>JSON</request>` where
JSON is the input with its top-level keys sorted and, for `action/1`, `claims` removed. No tools,
no conversation. The answer must be a `Verdict` (risk, concerns, story, note); anything else,
a refusal, a truncated answer, or a model other than the configured one is recorded with that
outcome and no verdict. A note longer than 300 characters is cut. A call is retried once, after
2 s, only when the provider certainly did not get it (the connection or TLS handshake failed
before the request was written, or HTTP 429, or 503 with `Retry-After`); never after a timeout or
another error. Every attempt is its own `calls` row and counts toward spend.

**anthropic** (raw HTTPS, so that the exact bytes are logged): `POST {base_url}/v1/messages`,
headers `x-api-key`, `anthropic-version: 2023-06-01`, `content-type: application/json`; body
`{"model","max_tokens","system","messages":[{"role":"user","content"}],"output_config":{"effort",
"format":{"type":"json_schema","schema"}}}` (`effort` only when one is configured: absent, the
model's own default applies). No sampling parameters, no fallbacks, no tools.
`stop_reason` `refusal` → outcome `refusal`; `max_tokens` → `truncated`; the verdict is the first
`text` block. Usage: `input_tokens`, `output_tokens`, `cache_read_input_tokens`,
`cache_creation_input_tokens`.

**openai**: `POST {base_url}/v1/responses`, `Authorization: Bearer`; body `{"model",
"instructions","input","store":false,"max_output_tokens","text":{"format":{"type":"json_schema",
"name":"aqmas_vet_verdict","schema","strict":true}}}` plus `"reasoning":{"effort"}` when set. A
`refusal` content item → `refusal`; `status: "incomplete"` → `truncated`; the verdict is the
`output_text` of the `message` output item. Usage: `input_tokens`, `output_tokens`,
`input_tokens_details.cached_tokens`.

**local** (`llama-server`): `POST {base_url}/v1/chat/completions`, `Authorization: Bearer`; body
`{"model","messages":[system,user],"temperature":0,"seed":1,"max_tokens","cache_prompt":true,
"chat_template_kwargs":{"enable_thinking":false},"response_format":{"type":"json_schema",
"json_schema":{"name":"aqmas_vet_verdict","schema","strict":true}}}`. `finish_reason: "length"`
→ `truncated`. Before the first call and hourly, `GET {base_url}/v1/models` must list the
configured model, else the local vetter stops (`model-mismatch`). With `tls_pin_sha256` the
server's certificate must have that digest.

Verdict schema sent to all three: an object with `risk` (enum of the four risks), `concerns`
(array of the enum of concerns), `story` (enum), `note` (string), all required, no other
properties.

## Vetting log (`/var/lib/aqmas-vet/vet.db`)

SQLite, WAL, `secure_delete=ON`, file 0600, STRICT tables:

```
runs(id PK, kind CHECK(kind IN ('shadow','replay','synthetic')), started_at, started_by, note, config_json, state)
inputs(id PK, schema, builder, kind, event, object_id, scope, scope_label, created_at,
       received_at, input_json, input_sha256, synthetic_label)
calls(id PK, input_id, run_id, vetter, prompt, prompt_sha256, queued_at, started_at,
      latency_ms, model_requested, model_returned, model_digest, params_json, request_json,
      response_json, http_status, provider_request_id, input_tokens, output_tokens,
      cache_read_tokens, cache_write_tokens, cost_microusd, cost_unknown, price_version, stop_reason,
      outcome, skip_reason, risk, concerns_json, story, note, tls_peer_sha256)
labels(object_kind, object_id, outcome, decided_by, ttl_granted_seconds, decided_at, source,
       PRIMARY KEY(object_kind, object_id, outcome))
```

`request_json` and `response_json` are the exact bodies sent and received; headers are never
stored, so neither are keys. `outcome` ∈ `ok, refusal, schema, truncated, model-mismatch,
timeout, http, skipped` (`skip_reason`: `disabled, budget, price, stale`; a vetter without a
key is never queued, and an unknown kind is refused with 400 at `POST /v1/inputs`). A `spend`
table (provider, day, cost) backs the caps; a purge does not reset it. Rows
older than their scope's retention are deleted hourly; the file is vacuumed daily. A
`cost_microusd` is computed from the price (entered, else built in) and the call's token counts;
`cost_unknown` (0 or 1, added to older databases at start, with a partial index on the rows
where it is 1) marks a call whose model had no price:
its `cost_microusd` is 0 but not its cost, and it never reaches `spend`. `skip_reason` `price`:
the cost would be unknown and a cap or a replay's cost limit applies. An attempt that may have
reached the provider and brought back no answer (outcome `timeout`, or `http` after a
connection carried the request) reports no token counts, and the provider may have billed it:
its `cost_microusd` is an upper bound at the model's price, one input token for every byte of
the request body plus the call's whole `max_tokens` / `max_output_tokens` as output, with the
token columns left 0. It is in `spend`, so a cap and a replay's cost limit count it.

## Operator commands (on the bastion, as the vetting service's user)

```
aqmasd vet serve [-config /etc/aqmas-vet/config.toml]
aqmasd vet replay [-config …] [--from D] [--to D] [--kind K,…] [--scope ID] [--input ID …]
                  --vetter V [--model M] [--prompt P] [--param k=v …] [--repeat N]
                  [--max-cost USD] [--note TEXT]
aqmasd vet replay [-config …] --inputs FILE.jsonl --vetter V …     # synthetic inputs
aqmasd vet compare [-config …] RUN_A RUN_B
aqmasd vet export [-config …] [--from D] [--to D] [--scope ID] > shadow.jsonl
aqmasd vet purge [-config …] (--scope ID | --before YYYY-MM-DD | --all)
aqmasd vet health [-config …]                       # the running service's Health (JSON); exit 1 if it does not answer
aqmasd vet chatgpt-login [-config …] [--no-test]    # auth = "chatgpt": sign in (interactive; the page does it too)
aqmasd vet chatgpt-status [-config …]
aqmasd vet chatgpt-logout [-config …] [--forget]    # revoke at OpenAI, remove the tokens (whatever
                                                    # [openai] auth says); --forget deletes the file
```

They talk to the running service through its operator socket. A replay sends stored input bytes
unchanged, obeys the current settings (an input whose scope is off, or a vetter its scope does
not allow, is skipped and counted) and stops at `--max-cost` (and at a configured cap). On the
ChatGPT plan calls cost 0, so a replay there is limited to 500 calls instead (inputs × prompts ×
repeat; a larger one is refused before anything is stored) and its snapshot says `auth: chatgpt`.

`chatgpt-login` and `chatgpt-logout` go through the running service over the operator socket
(`/v1/chatgpt/start|finish|signout`, as the Shadow votes page does), which also covers a renewal
the service holds only in memory. `chatgpt-login` then prints the authorization address and
sends each pasted address to the service until one is this attempt's. Only when nothing listens on
the operator socket (the service is not running) do they work on the sign-in file
(`[openai] token_file`) alone, talking to OpenAI through the configured egress: `chatgpt-login`
then also listens on its loopback port, verifies the ID token, writes the file under its lock and
makes one test call (`--no-test` skips it). `chatgpt-logout` removes the tokens (keeping the
client and host IDs, so that the next sign-in reuses the issued client) and revokes them; it
prints "Signed out: the sign-in is revoked at OpenAI …" only when everything live was revoked and
"Not signed in." when there was nothing, and fails when the service is there but does not answer.
`chatgpt-status` reads the file. The `aqmasd vet` commands make themselves non-dumpable first.
A replay of a cloud vetter whose model has no price (entered or built in) is refused with
`409 no_price` when it has a cost limit (`--max-cost`, or the page's) or the provider has a cap.
`chatgpt-login` and `chatgpt-logout` refuse to run as root. `Health` (0.13.0+) also carries `auth` (per running cloud
vetter: `key` or `chatgpt`), `unavailable` (configured vetters not called because a credential is
missing — no key file, or not signed in to ChatGPT — and why), `disabled` (vetters switched off
in the configuration) and `chatgpt` (`signed_in` — false also when OpenAI refused the sign-in —,
`account`, `signed_in_at`, `expires_at`, `refreshed_at`, `error`; never a token). A plan vetter
that is not signed in is not called at all: no call is queued and no row is written.

Newer than 0.13.0: `Health.prices` gives each running cloud vetter's `PriceInfo` (`source`
`configured`, `built-in`, `unknown` or `plan`, `version`, and the prices in USD per million
tokens); `Spend.unknown_cost_calls` counts this month's calls of unknown cost (not in
`month_usd`); `SummaryRow.cost_unknown_calls` the row's calls of unknown cost (not in
`cost_microusd`); `CallDetail.cost_unknown` and an export's `cost_unknown` mark one call. An
older service sends none of them (and never calls a cloud vetter without a configured price).

## Web API (owner session)

* `GET /api/ui/vetting` → `{configured, enabled, reachable, health, scopes:[ScopeSetting +
  "default": bool], caps:{provider: usd}, groups, vetters, kinds, dropped, builtin_prices}`
  (`builtin_prices`: `vetapi.BuiltinPrices`, also when not configured, for the setup form;
  `dropped`: events the broker did not hand over since it started, because its queue was full or
  because a host's Cloudflare writes were over the per-host bound, LLM-VETTING.md §4). `configured` is
  false without `[vetting] socket`; then every other route answers 409. Archived organisations
  are listed (and pushed to the service) with `archived: true`: their data keeps its retention
  and can be purged.
* `GET /api/ui/vetting/summary|cases|cases/{id}|runs|runs/{id}/compare` and
  `GET /api/ui/vetting/export`: the socket's answers, unchanged, for the same query parameters.
* `POST /api/ui/vetting/runs` `ReplayRequest` (without `started_by`) → `{run_id}`.
* `POST /api/ui/vetting/off` `{}` → the view: stops all vetting at once (no tap).
* `POST /api/ui/vetting/narrow` `{scope, mode, vetters, withheld, retention_days,
  expected_revision}` → the view: applies a change that only narrows (no tap); a change that
  widens anything answers 409 "needs a passkey".
* `POST /api/ui/vetting/cap` `{provider, month_usd}` → the view: sets a cap where there was none
  or lowers one (no tap); raising or removing a cap needs a passkey. A cap above 0 (here, in the
  `cap` challenge and again at its decide) answers 409 while the vetting service reports the
  provider's model price as `unknown`: a cap cannot count calls of unknown cost. Removing a cap
  is always possible.
* `POST /api/ui/vetting/challenge` `{action, id, params}` → `ChallengeResponse` and
  `POST /api/ui/vetting/decide` `{challenge_id, assertion, callback?}` → the view (and `purged`
  for a purge, `sign_in` (`ChatGPTResult`) for a sign-in or sign-out): the signed actions below.
  `callback` is the pasted address of a `sign-in` (only there); its SHA-256 must be the signed
  `callback_sha256`, else 400 and nothing reaches the vetting service.
* `GET /api/ui/vetting/models?provider=anthropic|openai|local` → `{provider, available, reason,
  models:[ModelInfo], fetched_at, truncated, filtered}` (newer than 0.13.0; no tap: it changes
  nothing, and the key stays in the vetting service): the socket's `ModelList`, re-checked (IDs
  against the model pattern, display names cut to 120 characters, only known effort levels).
  `400` for another provider; otherwise always `200`: without a list `available` is false and
  `reason` says why (not installed, no connection, the service's `409`/`502` message, or "older
  than this page" when the service answers 404), so the setup form keeps a text field.
* `POST /api/ui/vetting/chatgpt/start` `{}` → `ChatGPTStart` (no tap: it changes nothing). The
  broker answers 409 unless `authorize_url` is `https://auth.openai.com/api/accounts/authorize?…`
  (the page checks the same before opening it), and 409 without a connection to the vetting
  service (so do the sign-in and sign-out decides).
* Installing, changing and removing the vetting service are the Setup tasks `vetting-setup` and
  `vetting-remove` ([SETUP.md](SETUP.md)), shown on this page; `GET /api/ui/setup` carries the
  installed configuration (`vetting`). While `configured` is false the page shows only those.

Canonical text, `object:"vetting"`, v1, keys: the common keys and `params` (the parameters as
canonical JSON: keys sorted, no whitespace, arrays sorted).

| `action` | `id` | `params` |
|---|---|---|
| `set` | `global` | `{"enabled":true}` (turning vetting back on; off needs no tap) |
| `set` | `installation` or an organisation ID | `{"label","mode","retention_days","vetters","withheld"}`: the complete new setting |
| `cap` | `anthropic` or `openai` | `{"month_usd":N}` (0 = no cap) |
| `purge` | `all`, `installation` or an organisation ID | `{"before":"YYYY-MM-DD" or "","label"}` (`label` the scope's label, `""` for `all`) |
| `sign-in` | `chatgpt` | `{"attempt","callback_sha256"}`: finish the OpenAI vetter's ChatGPT sign-in with the address whose SHA-256 (hex, of the exact text sent as `callback`) this is |
| `sign-out` | `chatgpt` | `{}`: remove and revoke the sign-in |

Audit rows: `vetting_set`, `vetting_off`, `vetting_narrow`, `vetting_cap`, `vetting_purge`,
`vetting_replay`, `vetting_chatgpt_start`, `vetting_chatgpt_sign_in` (with the account),
`vetting_chatgpt_sign_out`.

# Exec: command-bound SSH

Design and reasons: [EXEC.md](EXEC.md). Types: `internal/api/exec.go`; rules, flags, ticket
and templates: `internal/execspec`. Exec exists only after the organisation cut-over
(canonical v2), and only for targets with `exec_helper` in the configuration.

## Agent API (client certificate required)

**Create.** `POST /v1/requests` (or `/v2/personal/requests`):

```json
{"kind": "exec",
 "exec": {"target_host": "web-1", "login_user": "alice", "public_key": "ssh-ed25519 AAAA...",
          "argv": ["systemctl", "status", "--no-pager", "nginx.service"],
          "cwd": "/srv/app", "env": ["APP_MODE=check"], "stdin": "<base64, optional>"},
 "reason": "the nginx reload failed at 02:10",
 "requester": {"tool": "claude-code", "user": "..."}}
```

* `target_host`, `login_user`: as for kind `ssh`. Unknown or invisible: `not_found` /
  `not_admitted`. A target held for a configuration review: 409 `config_review`, as for `ssh`.
  A target without `exec_helper` (or with a `principal` override, or `source_address = false`,
  which `exec_helper` may not be combined with): 400 "exec is not available for target NAME ...".
* Every exec request is handed to shadow vetting after its commit (when vetting is
  configured); its `facts.decision_path` is `owner`, `standing-rule` (an exec "don't ask
  again" or an SSH standing rule) or `policy-auto` (an `auto` template).
* `argv`: 1-64 words of at most 1024 bytes; valid UTF-8 of printable characters (Go
  `unicode.IsPrint`: no control or format character; the ASCII space is allowed); `argv[0]`
  non-empty, at most 255 bytes, not starting with `-`; at most 8192 bytes as canonical JSON.
  `cwd`: empty or `/` or an absolute path of `[A-Za-z0-9._@+-]` components without `.` or
  `..`. `env`: at most 16 `NAME=value`, `NAME` `[A-Z][A-Z0-9_]{0,63}`, unique, and not refused
  by `execspec.ValidEnvName` (exact names, prefixes, suffixes and substrings in
  `internal/execspec/classify.json`: `PATH`, `LD_*`, `LESSOPEN`, `PAGER`, `*_PROXY`, `GIT_*`,
  `*_OPTS`, `*RC`, `*_HOME`, ...); values as argv words. `stdin`: at most 65536 bytes. The
  worst-case encoded ticket (EXEC.md §2) must fit 24 KiB. A violation is 400 naming the item.
* `reason` is required. `ttl_seconds`, `indefinite`, `ssh` and `cloudflare` must be absent.
* **Static analysis** (0.18.0, EXEC.md §5.1, `internal/cmdcheck`): after the checks above, the
  argv, the scripts embedded in it and a script on stdin are analysed. A command the analysis
  refuses (too dynamic or obfuscated to read, over its limits) is **400 `command_unreadable`**,
  never pending; the message is one line: `the command is too hard to read to put before the
  owner: <where>: <what>; ... Write a plainer command: ...` (where: `word N "text"`, `word N at
  "text"` or `stdin line N "text"`). Audited `exec_refused` (host, login user, target, argv,
  stdin size, the findings). After 60 refusals of one host in an hour, a further refused
  command is 429 `rate_limited` and not audited (the count is kept in memory; a restart of the
  broker starts it again). A high finding adds the flag `analysis`: high tier.
* `201 RequestCreated`; `status` is already `approved` when a template, an exec "don't ask
  again" rule or an SSH standing rule decided it (never for the high tier).

**Status.** `GET /v1/requests/{id}?wait=` → `RequestStatus {id, kind:"exec", status,
decided_at?, decision_note?, decided_by?, grant?}`, `decided_by` `owner`, `template:<name>` or
`standing`. The grant:

```json
{"id": "...", "kind": "exec", "not_before": "...", "not_after": "...",
 "ssh": {"certificate": "ssh-ed25519-cert-v01@openssh.com AAAA...", "principals": ["alice@web-1"],
         "target_host": "web-1", "target_address": "192.0.2.61", "target_port": 22,
         "login_user": "alice", "known_hosts_line": "..."},
 "exec": {"argv": [...], "cwd": "", "env": [], "stdin_bytes": 0, "stdin_sha256": "",
          "force_command": "exec /usr/local/bin/aqmas exec-helper --target web-1 TICKET",
          "template": "<id>", "template_revision": 3}}
```

`ssh.certificate` is in one response only: the first poll after the decision, from the
requesting address (another address: 409), within 120 s (`exec_cert_delivered` audited in the
same transaction). Later: `certificate: ""`, `decision_note` "already collected". Not collected
in time: `status: "revoked"` and the grant is revoked.

**Cancel**, **grants**: as for SSH.

## Certificate and ticket

| field | value |
|---|---|
| principals | `["<login_user>@<target>"]` |
| validity | `decided_at - 60 s` .. `decided_at + 60 s` |
| critical options | `source-address` (single-host CIDR of the requesting address), `force-command` |
| extensions | none |
| key id | `aqmas:<grant id>:<requesting host>:<target>:exec` |

`force-command` = `exec HELPER exec-helper --target NAME [--ca CAFILE] [--state DIR]
[--user-owned] TICKET`, single spaces; `--ca` and `--state` present only when the target's
`exec_ca_file` / `exec_state_dir` are set, `--user-owned` only with `exec_helper_user_owned`.
`TICKET` = `base64url(payload) "." base64url(signature)` (no padding), at most 24 KiB, where
`payload` is the compact JSON (HTML escaping off, every field present, in this order) `{"v":1,
"grant", "target", "user", "tier" ("ordinary" or "high"), "argv", "cwd", "env" (sorted by
name), "stdin_bytes", "stdin_sha256" ("" when no stdin), "not_after" (unix seconds, the
certificate's), "nonce" (16 random bytes, base64url)}` and `signature` the Ed25519 signature
of the SSH user CA over `"aqmas-exec-ticket-v1\x00" || payload`. A ticket whose tier is
"ordinary" while its own command classifies higher is invalid.

`aqmas exec-helper --target NAME [--ca FILE] [--state DIR] [--user-owned] TICKET` on the
target: default CA file `/etc/ssh/aqmas_user_ca.pub` (every `ssh-ed25519` line is tried),
default state directory `~/.local/state/aqmas/exec` (relative paths are relative to the home
directory). Without `--user-owned` it refuses unless its executable and every directory above
it are root-owned and not group- or other-writable. The child's environment is `HOME`, `USER`,
`LOGNAME`, `PATH`, `SHELL`, `SSH_CONNECTION`, `SSH_CLIENT` from the helper's own plus the
ticket's `env`. `PATH` lookup uses absolute entries only. Exit 126 on any refusal (ownership,
signature, target, user, expiry plus 60 s skew, stdin size or digest, missing `cwd`, a resolved
program of a higher tier than the ticket's, an ordinary ticket whose command `cmdcheck.Analyze`
finds high or refuses, as asked or as resolved (0.18.0), replay) and when the program cannot be executed
(permission denied, exec format error); 127 only when the program is not found; else the
program's status (128+signal when killed).

## Canonical text (v2, kind `exec`)

`request` (approve, deny), `standing` (revoke) and `grant` (revoke) of kind `exec` carry the
v2 SSH key set (v1 SSH keys, duration keys, SSH scope keys) plus:

| key | objects | encoding |
|---|---|---|
| `argv` | all | compact JSON array of the words (HTML escaping off) |
| `cwd` | all | the directory, `""` for none |
| `env` | all | compact JSON array of `NAME=value`, sorted by `NAME`; `[]` for none |
| `stdin_bytes`, `stdin_sha256` | all | size, and lowercase hex SHA-256 (`""` with size 0) |
| `exec_flags` | request | sorted comma-joined subset of `analysis`, `env`, `high-risk-target`, `indirect`, `interpreter`, `privilege`, `root`, `stdin-write`; `""` for none; must equal the derivation (`execspec.Flags` over the login user, the target's `high_risk`, the argv (program names in command positions only, EXEC.md §5), the env names and whether there is stdin) plus `analysis` exactly when `exec_analysis` holds a `high` finding (`execspec.WithAnalysis`) |
| `exec_analysis` | request | (0.18.0) the static analysis findings the card showed: `cmdcheck.Encode`, a compact JSON array of `{"code","severity","word","start","end"}` in this key order, sorted by word (stdin, `-1`, first), start, end, code, distinct, at most 32; `"[]"` for none. `code` is a key of `internal/cmdcheck/codes.json` and `severity` its own (`info`, `warn` or `high`; `refuse` is never signed); `word` an argv index or `-1` for stdin (only with stdin); `start`..`end` byte offsets inside that word (or stdin) |
| `exec_helper` | request | the target's `exec_helper` |
| `template`, `template_revision` | request | the template the card names, or `""` and 0 |

`cert_profile` is `source-address;force-command`; `ttl_seconds` is 60 on approve and 0 on
deny; `standing_hours` and the indefinite choices are zero; `standing_seconds` ("don't ask again
for exactly this command") is zero whenever `exec_flags` is not empty. Exec never
builds at v1.

**Compatibility of `exec_analysis`.** It is a new key of the fixed key set, at canonical v2
(no new version: the key set is chosen by object and kind, as for `exec` itself). The broker
derives the findings again from the stored command when it builds a challenge and when it
applies a decision, and refuses (409) text whose findings or flags differ. A page from before
0.18.0 (a tab left open across the upgrade) refuses the text, "canonical action has fields this
page can't show (exec_analysis)": reloading fixes it. A challenge issued before the upgrade and
answered after it no longer parses ("wrong key set"): the owner taps again. A request stored by
an older broker whose command this broker's analysis refuses can only be denied (409 on
approve). Nothing fails open. The page accepts signed flags that hold every flag it derives
itself plus `analysis` exactly when a signed finding is high; fewer flags, another extra flag,
or `analysis` without a high finding (or the reverse) is refused.

## Command templates

`exec_templates:replace` is a v2 action with `id` = the organisation id and the key `plan` only.
`plan` is Go's `json.Marshal` of `api.ExecTemplatesChange`: `{owner_id, organisation{id, slug,
title, revision = the current template revision}, old_templates (the current list),
new_templates, result_revision = revision + 1}`; a template is `{id, name, targets (sorted),
users (sorted), argv, params (sorted by name), cwd, approval, max_per_hour, note}`, a parameter
`{name, type, values?, min?, max?, max_len?, prefixes?}` (absent where the type does not use
them). Templates sorted by `id` (32 lowercase hex), names `[a-z0-9][a-z0-9-]{0,63}` unique, at
most 64, plan at most 60 KiB. Save-time refusals: `execspec.ValidateTemplate` and, at the
broker, targets that are not this organisation's SSH sets with a helper, users not allowed on
every listed target, `auto` on a high-risk target.

* `GET /api/ui/exec-templates` → `[{org_id, revision, templates[], uses_24h{template id:
  count}}]` (owner session).
* `POST /api/ui/catalogue/exec_templates/{org}/challenge {action:"replace", plan}`,
  `.../decide {challenge_id, assertion}`: the usual ceremony; opens no bucket; audited
  `exec_templates_replace`.
* `GET /v2/catalogue` targets gain `exec: true` and `exec_templates: [{name, users, argv,
  params, cwd, approval}]` when listing is on.

## Web API (cards)

Pending items of kind `exec`: `exec{target_host, target_address, target_port, login_user,
principal, key_fingerprint, argv[], cwd, env[], stdin (base64), stdin_sha256, exec_flags[],
exec_helper, tier: "ordinary"|"high", template?, template_name?, template_revision?,
template_note?, analysis[], analysis_refused?}`; `risk` is `high` on the high tier; `ttl_requested` = `ttl_max` = 60.
`analysis_refused` (0.18.0): this broker's analysis refuses the stored command (asked before an
upgrade), with the refusal message; such a request can only be denied (409 on approve).
`analysis` (0.18.0) is `api.ExecFinding {code, severity, word, start, end, message}`: the
findings the canonical's `exec_analysis` carries, with the broker's words for each code (the
page shows its own copy of the same table, `web/src/cmdcheckcodes.json`).
`POST /api/ui/requests/{id}/challenge {action, ttl_seconds?: 0|60, standing_seconds?}`.

## CLI and MCP

```
aqmas exec [USER@]TARGET [--user U] --why "…" [--cwd DIR] [--env NAME=VALUE]... [--stdin FILE|-] -- COMMAND ARGS...
aqmas exec [USER@]TARGET --check [...] -- COMMAND ARGS...
aqmas exec-helper --target NAME [--ca FILE] [--state DIR] [--user-owned] TICKET   (the forced command, on a target)
```

The CLI runs `ssh -T -o BatchMode=yes -o ClearAllForwardings=yes -o ForwardAgent=no -o
ForwardX11=no [-n] -F none -o IdentitiesOnly=yes -o IdentityAgent=none -o
PreferredAuthentications=publickey -i KEY -o CertificateFile=CERT [-o UserKnownHostsFile=KNOWN]
-o StrictHostKeyChecking=yes -p PORT -- USER@ADDRESS exec-helper` as a child (`-n` unless
stdin was approved) and deletes key and certificate afterwards.

MCP tool `aqmas_exec` (the successor of `aqmas_ssh_exec`, which stays in 0.12.0 deprecated and
refuses targets that offer exec): `target, why, command[]`, optional `cwd,
env[], stdin` (text), `timeout_seconds, approval_timeout_seconds` → `{exit_code, stdout, stderr,
truncated?, timed_out?, note?, ref, decided_by?, phase: "command"}`; a failure before the
command runs is a tool error with the CLI's message and exit code.

`aqmas exec --check` (0.18.0) also prints the static analysis: `analysis  VERDICT, N findings`
(`plain`, `script` or `unreadable`), one line per finding (severity, where, words, code), and
for a refused command `refused   ...` and exit 2. `aqmas exec` (and `aqmas_exec`) runs the same
analysis before it asks and refuses such a command itself, exit 2; a broker's
`command_unreadable` is reported the same way.

# GitHub proxy

Design, capabilities, the route catalogue and threats: [GITHUB.md](GITHUB.md). Sealed,
organisation-scoped installations only. Go types: `internal/api/github.go` and
`internal/ghaccess` (levels, capabilities, names, bounds; mirrored in `web/src/ghaccess.ts`).

Vocabulary: **item** = a Vault item of kind `github` holding the owner's classic PAT;
**access** = `{repositories, level, caps}`: repositories lower-case `owner/name` (or `owner/*`
where the bounds allow wildcards), sorted and distinct; `level` `read` or `write`; `caps` sorted
capability names. Times are Unix milliseconds.

## Agent API (client certificate required)

Every route answers 404 / `not_admitted` like the other organisation routes, and only to the host
(and, for requests, grants and the proxy, the address) that made the request.

* `GET /v2/github/item[?path=P]` → **GHBinding** `{path, title, org, service, set, revision,
  service_revision, policy_revision, admission_generation, enrollment, host, class,
  default_seconds, soft_cap_seconds, login, user_id, workflow_token, bounds}`; `bounds` is
  `{repositories, levels, caps, wildcards, max_repositories, default_ttl_seconds,
  max_ttl_seconds, standing_cap_seconds}`. Without `path`: the one `github` item of the
  organisations admitting the host (`not_found` for none or several). No approval, not audited.
* `POST /v2/github/requests` **GHRequestIn** `{binding, reason, repositories, level, caps,
  ttl_seconds}` → **GHRequest** (200). A stale `binding` is 409 "revision changed"; `reason`
  1-500 bytes, one line; `ttl_seconds` 0 = the bounds' default, else 60 to the bounds' maximum
  (3600 with a high-risk capability). Outside the bounds: 403 `forbidden`, `message` naming the
  rule, no card. 429 for 5 pending (all kinds) or 30 GitHub requests an hour. A matching "don't
  ask again" rule answers `pending`; the first poll finds it `approved`.
* `GET /v2/github/requests/{id}[?wait=25s]` (long-poll while pending), `POST
  /v2/github/requests/{id}/cancel`.
* **GHRequest** `{id, ref, status, approve_url, created_at, expires_at, path, login,
  repositories, level, caps, ttl_seconds, grant?}` (as requested); `status` is `pending`,
  `approved`, `denied`, `expired`, `cancelled` or `revoked`; `grant` `{id, until, repositories,
  level, caps, standing}` (as approved, possibly narrower; `standing` true when a rule approved
  it). An approved request whose grant has run out reads `expired`.
* `GET /v2/github/grants[?path=P]` → `{grants: [GHRequest]}`: the host's live grants (the CLI's
  reuse lookup). `POST /v2/github/grants/{id}/end` (`id` the grant ID) ends one early.
* **Proxy** `ANY /gh/{host}/{path}`, `host` ∈ `github.com`, `api.github.com`,
  `uploads.github.com`; header `X-Aqmas-Grant: <grant id>[,<id>...]` (at most 8). The first grant
  that is the caller's, live, requested from this connection's address and allows what the call
  needs (GITHUB.md §3.2-3.3) is used. Forwarded request headers: `Accept, Accept-Encoding,
  Content-Type, Content-Encoding, Content-Length, Git-Protocol, User-Agent,
  X-GitHub-Api-Version, If-None-Match, If-Modified-Since, Range`, and with a check on the value
  `Time-Zone` (`api.github.com`; one IANA zone name) and `GraphQL-Features` (`POST
  api.github.com/graphql`; the listed feature names, today `merge_queue`, the others cut out);
  every other request header is dropped; `Authorization` is aqmasd's.
  Response: GitHub's status, body and headers except `Set-Cookie`, plus `X-Aqmas-Grant-Used` and
  `X-Aqmas-Warning` (repeated). aqmasd's own refusals: body `{"message":"aqmas <code>:
  <text>","documentation_url":""}`, header `X-Aqmas-Error: <code>`: `no_grant` (403, with
  `X-Aqmas-Needs: <aqmas gh flags>` when a grant would allow it), `refused` (403, the call cannot
  be attributed), `bad_path` / `bad_request` (400), 405, 413, `locked` (423), `rate_limited`
  (429, `Retry-After`), `upstream` (502).

## Web API (owner session)

* `POST /api/ui/github/check` `{set_id, attempt_id, enc, ciphertext}`: the Vault transport packet
  (from `POST /api/ui/seal/vault/attempt`, purpose `github-pat`, AAD with `set_id`) of
  `{"main": TOKEN, "workflow": TOKEN or ""}` → **GHCheck** `{login, user_id, main, workflow,
  warnings}`; a token record is `{digest, expires_at, scopes}` (`expires_at` RFC 3339 or `""`;
  `scopes` sorted; the absent workflow token is `{"digest":"","expires_at":"","scopes":[]}`).
  The broker calls `GET /user` with each token. 400 when GitHub refuses a token or the two belong
  to different users. The packet stays bound to the attempt (memory, five minutes) for the
  `github-create` or `github-replace` tap that names it. `warnings` include "GitHub reported no
  scopes for the main token" (a fine-grained token, or a classic one without scopes).
* `POST /api/ui/github/recheck` `{set_id}` → **GHRecheck** `{set_id, checked_at, ok, main,
  workflow, main_status, workflow_status, problems}` ("Check again", GITHUB.md §1.3): no tap,
  read-only. The broker opens the item's sealed record, which needs its bucket open already (423
  `locked` otherwise), and calls `GET /user` with each token. `main` and `workflow` carry the
  stored digests with the scopes and expiry GitHub reports now (`scopes` `[]`, `expires_at` `""`
  for a token GitHub did not describe, and for no workflow token); a status is `ok`, `refused`
  (401 only: the token is bad), `other_user`, `rate_limited` (429, or 403 with
  `X-RateLimit-Remaining: 0` or `Retry-After`), `github_error` (any other status, or a body that
  cannot be read), `unreachable` or `none` (no workflow token); only `refused` and `other_user`
  say something about the token. `problems` are plain sentences (each of those, scopes or
  expiry that differ from the sealed record). `ok` when every token answered as the item's user.
  Signed records, bounds and the revision never change; `checked_at` of the set is updated only
  when `ok`. 400 for an ID that is not a GitHub item, 404 for one that is not live (binned), 409
  when the item's tokens changed between reading its records and using them (nothing
  recorded), 429 within ten seconds of the item's previous check (a 423 does not count). Owner
  session and same-origin required, as for every `/api/ui` POST. Audited `vault_github_check`
  (`PATH ok=BOOL main=DIGEST:STATUS workflow=DIGEST:STATUS`).
* `GET /api/ui/seal/vault/state`: a set of kind `github` adds `login, user_id, main, workflow,
  bounds, checked_at`; the state adds `github: [GHOwnerRequest]`, the pending requests, live
  grants and live rules `{id, ref, kind:"github", status, path, set_id, host, address, reason,
  created_at, expires_at, repositories, level, caps, ttl_seconds, high_risk, soft_cap_seconds,
  standing_cap_seconds, grant_repositories?, grant_level?, grant_caps?, grant_ttl_seconds?,
  until?, standing_until?, calls, writes, rule?, main_has_workflow_scope}`, and
  `capabilities: [{name, title, high_risk}]`.

## Vault actions (v3 review canonical, object `vault`)

Through `/api/ui/seal/vault/challenge` and `/finish`; never under a window or in a batch.
*Target fields* as in "Vault", `kind` `github`.

| `action`, `id` | Choice fields | Signed metadata besides the target fields | Opens |
|---|---|---|---|
| `github-create`, new set ID | `service_id, set_slug, set_title, attempt_id, bounds` | `attempt_id, recipient, login, user_id, main, workflow, bounds, result_revision` (0) | nothing |
| `github-replace`, set ID | `attempt_id` | `attempt_id, recipient, login, user_id, old_main_digest, old_workflow_digest, main, workflow, result_revision` (revision + 1) | nothing |
| `github-bounds`, set ID | `bounds` | `login, old_bounds, bounds, result_revision` (revision + 1) | nothing |
| `github-approve`, request ID | `repositories, level, caps, ttl_seconds, standing_seconds` | the request record | the item's: `gh:<id>` until the grant ends, `ghstanding:<id>` with a rule, and the item's live rules re-armed |
| `github-deny`, request ID | none | the request record (approved fields empty) | nothing |
| `github-revoke`, request ID of a live grant | none | the request record as approved | nothing |
| `github-standing-revoke`, request ID of a live rule | none | the request record as approved, plus `standing_until` | nothing |

`bounds` has exactly the keys of GHBinding's `bounds`; validation as `ghaccess.Bounds.Validate`
(`workflows` only when the main token has the `workflow` scope or a workflow token is held). A
create's `kind` is `github`, `revision` 0.

**Request record**: the target fields and `request_id, host, enrollment, address, class,
admission_generation, policy_revision, service_revision, login, requested_repositories,
repositories, requested_level, level, requested_caps, caps, high_risk, requested_ttl_seconds,
ttl_seconds, soft_cap_seconds, beyond_soft_cap, standing_seconds`. Approve: `repositories` ⊆
requested, `level` not above, `caps` ⊆ requested, at least one repository or capability left;
`high_risk` is whether an approved capability is high risk; `ttl_seconds` 60 to the requested
(at most 3600 when high risk); `standing_seconds` 0, or 60 to the item's `standing_cap_seconds`
in whole minutes and only when not high risk. Deny: `repositories` `[]`, `level` `""`, `caps`
`[]`, `high_risk` false, `ttl_seconds` 0, `standing_seconds` 0, `beyond_soft_cap` false. Revoke
and standing revoke sign the approved values (`repositories`, `level`, `caps` as granted,
`ttl_seconds` the granted TTL, `high_risk` of the granted access, `beyond_soft_cap` from that
TTL) with `standing_seconds` 0; standing revoke adds `standing_until` (ms). Revoke ends the grant,
its rule and the grants the rule approved; revoking a grant that a rule approved also ends that
rule and the other grants it approved (the audit row adds `rule_ended=`; the same for
`forgejo-revoke` and `linear-revoke`); standing revoke ends the rule and the grants it
approved, not the grant it came with. The reason is never signed.

Example (`github-approve`; the owner kept one of two repositories; IDs shortened with `…`):

```json
{"action":"github-approve","epoch":"AgIC…","id":"01JF…","installation":"AQEB…","issued_at":"2026-11-30T12:00:00Z","metadata":"…","nonce":"…","object":"vault","v":3}
```

```json
{"address":"192.0.2.31","admission_generation":2,"beyond_soft_cap":false,"caps":[],"class":"agent","enrollment":"01JC…","high_risk":false,"host":"build-1","kind":"github","level":"write","login":"octo-owner","org_id":"5b0e…","org_slug":"personal","org_title":"Personal","policy_revision":4,"repositories":["acme-dev/web"],"request_id":"01JF…","requested_caps":[],"requested_level":"write","requested_repositories":["acme-dev/docs","acme-dev/web"],"requested_ttl_seconds":3600,"revision":0,"service_id":"8d2a…","service_revision":1,"service_slug":"github","service_title":"GitHub","set_id":"c41e…","set_slug":"owner","set_title":"GitHub (owner)","soft_cap_seconds":86400,"standing_seconds":0,"ttl_seconds":3600}
```

## Audit and notifications

`github_request`, `github_refused` (not pushed), `github_auto_approve` (a rule; actor `system`),
`vault_github_approve|deny|revoke|standing_revoke|create|replace|bounds|check` (owner;
`check` is "Check again", no tap),
`github_end` (host), `github_write` (every forwarded write: grant, method, host, route,
repositories, status, ref updates), `github_call_refused` (a write the proxy refused). The
detail of the last two is one line of plain text: a character of the caller's path or names
that is not ("Plain text" at the top) is written as `⟨U+XXXX⟩`. Pushes: a
new request `aqmas: build-1 wants GitHub write on acme-dev/web (+1) [ref ABC123]` (`+ approve,
admin` and `HIGH RISK` when so); decisions as for other Vault actions; pushes, merges (also a
pull request set to merge automatically or queued to merge) and approvals `aqmas: build-1
pushed [ref ABC123]: acme-dev/web refs/heads/fix-42 new 1a2b3c4`, `aqmas: build-1 merged [ref
ABC123]: acme-dev/web pulls/7/merge` (the host, what it did and the Ref whole; the
repositories and the detail after them, shortened if long; GITHUB.md §3.2); a token within
ten days of its expiry, or expired at most three days ago, `aqmas: the GitHub main token of
personal/github/owner expires in 4 days (4 Dec 2026): make a new one and Replace it in the
Vault` (title `aqmas: GitHub token`, link `/#/vault/SET_ID`), from 09:00 broker local time, at
most once a local day per token (the day is kept in the store, so a restart does not repeat it).

## CLI

```
aqmas gh [--item PATH] [--repo OWNER/NAME ...] [--access read|write] [--cap NAME ...]
         [--why "…"] [--ttl 1h] -- COMMAND...
aqmas gh [--item PATH] --show      # the item's login and bounds (no approval)
aqmas gh [--item PATH] --end       # end this host's grants for the item
```

`aqmas github` is an alias. Without `--repo`, the `github.com` remotes of the current directory's
git repository are used and printed (none and no `--cap`: usage error). `--why` is required for a
new request when stdin is not a terminal. The local proxy and the child's environment:
GITHUB.md §3.1. Exit codes: the command's status; 3 denied or refused by the bounds; 4 expired;
5 unreachable; 130 cancelled. MCP: `aqmas_with_github` (GITHUB.md §3.6).

# Fleet CLI upgrades (0.13.0)

Design and the owner's steps: [UPDATES.md](UPDATES.md) "Automatic fleet upgrades"; decisions
`261130-213545-01` to `-04`. The bastion never connects to a host: a host that opted in checks
in, and upgrades itself through the verified path of `aqmas upgrade`. Everything here is
additive; mixed versions keep working both ways (below).

## What every CLI says about itself

Every agent API request of the CLI carries `User-Agent: aqmas/<version>` (every release does)
and, from 0.13.0, `X-Aqmas-Client: os=<goos>; arch=<goarch>; install=<kind>;
autoupgrade=<off|user|system>` with `install` one of `user` (a directory the user owns),
`system` (a root-controlled directory, the condition `sudo aqmas upgrade` checks) or `other`.
Values are short lowercase tokens; unknown keys are skipped, a malformed header is ignored. The
bastion records them for the authenticated host after the client certificate checks, at most
once a minute per host unless they change. Only an aqmas User-Agent counts: requests a local
proxy forwards for a command (curl, git) carry the command's own. A request with the
User-Agent and no header (a CLI before 0.13.0) records the version; the platform fields are
cleared when the version changed. Informational only: nothing is decided by them.

## Agent API (client certificate required; any enrolled host, no admission needed)

* `POST /v1/fleet/checkin {version, os, arch, install, autoupgrade, result?}` → 200
  `{mode, version?, asset?, sha256?, interval_seconds, note?}`. `result` is `{outcome:
  "upgraded"|"failed", from, to, error?}` after an automatic attempt; `error` is stored as one
  line of at most 500 bytes with control, format and invisible characters replaced. `mode` is
  `off` or `follow`. With `follow` and a verified release record (`latest.json`, what
  `/v1/releases/latest` serves), `version` is that record's release and `asset`/`sha256` name
  this platform's build and its verified digest (`sha256` is empty when the record has none
  for it, for example `aqmas-darwin-amd64` in a record without `SHA256SUMS.extra`, or
  `aqmas-linux-arm` (`arch` `arm`) in one without `SHA256SUMS.more`); without a
  record `note` says so and `version` is absent. 400 for a malformed version, client field or
  result. With `outcome:"upgraded"` the host is recorded as running `to` (the report comes
  from the process that replaced itself). A result is recorded, audited
  (`fleet_upgrade_upgraded` / `fleet_upgrade_failed`, actor `host:<name>`) and announced to
  open pages when it differs from the host's last one or that one is an hour old; the same
  outcome again within the hour only counts as a check-in. At most 12 outcomes of one host
  are recorded in an hour (one per check-in interval), whatever they say: a report beyond
  that only counts as a check-in too (the count is kept in memory). 503 `unavailable` while the broker
  is not serving normally (maintenance, migration): the CLI retries later. A bastion before
  0.13.0 answers 404: the CLI then does nothing.

## Web API (owner session)

* `GET /api/ui/fleet` → `{bastion_version, target, target_sha256{asset: hex}, mode,
  order_version?, order_set_at?, revision, hosts[]}`; each host (active enrolments only)
  `{id (enrollment), name, class, version, os, arch, install, autoupgrade, seen_at,
  checkin_at, result, result_from, result_to, result_error, result_at, behind}`. `version` is
  `""` until the host's CLI has talked to this bastion; `behind` means older than `target`.
* `POST /api/ui/fleet/challenge {action:"set", id:"cli", params:{mode:"follow",
  version}}` → `ChallengeResponse`. `version` must be the verified record's release (409
  otherwise, and 409 without a record); any other mode or parameter is 400.
* `POST /api/ui/fleet/decide {challenge_id, assertion}` → the view. Refused (409) when the
  record's release changed since the challenge. On a sealed store the signing passkey and
  session must still be the owner's (as for every owner action). Audit `fleet_upgrade_set`
  with the signed text.
* `POST /api/ui/fleet/off {expected_revision}` → the view. Turning automatic upgrades off
  needs no passkey (it only reduces what happens); 409 when the revision moved. Audit
  `fleet_upgrade_off`.

## Canonical text (object `fleet`, version 1)

Keys: the common ones plus `params`. `action` is `set`, `id` is `cli`, and `params` is exactly
`{"mode":"follow","version":"X.Y.Z"}` (keys in this order, no whitespace): the bastion's
verified release when the owner signed. Example:

```json
{"action":"set","id":"cli","issued_at":"2026-11-30T21:40:00Z","nonce":"…","object":"fleet","params":"{\"mode\":\"follow\",\"version\":\"0.13.0\"}","v":1}
```

The order is standing: while it is on, hosts follow the bastion's verified record, so the next
release they install is the one the owner approves for the bastion itself (whose `update`
canonical text names the CLI digests). There is no signed `off`.

## CLI

```
aqmas autoupgrade enable [--print] [--yes]  # install the timer (sudo for a system-wide install)
aqmas autoupgrade disable            # stop and remove it
aqmas autoupgrade status             # install kind, timer, the owner's order
aqmas autoupgrade run [--verbose]    # one check now (what the timer runs)
```

`run` checks in; with `mode:"follow"` and a `version` newer than its own it runs `aqmas
upgrade --yes --expect-sha256 <sha256>` internally (the bastion's verified record, GitHub's
`SHA256SUMS` checked by the host itself, the install directory checks, never a downgrade, never
`--allow-single-source`), then checks in again with the `result`. A failed attempt for one
release waits 5 minutes, then twice as long each time up to 6 hours (state in
`~/.config/aqmas/autoupgrade-state`). Every timer names its enrolment directory
(`--config-dir DIR`). The system timer of a user's enrolment runs `aqmas autoupgrade run --uid
N --gid G --config-dir DIR --server URL --ca-pin sha256:HEX` as root, all five written by root
at `sudo aqmas autoupgrade enable` (decision `261130-221734-01`): the user whose enrolment it
uses (the directory must still be theirs; root's own enrolment is never used instead), and the
bastion and CA pin it trusts. From the user's configuration it takes only the client
certificate and key; when that configuration's `server`, CA pin or `[github]` no longer match,
it installs nothing and reports the mismatch to the pinned bastion. GitHub is always the
public API for it. The flags are refused unless all are given and the process is root.

Exit status: 0 nothing to do, upgraded, or the bastion unreachable or paused (connection
failure, HTTP 502-504; logged once until it answers again, kept in the state file and shown by
`status`); 1 the attempt failed, the check-in was refused, a certificate failed in the TLS
handshake (the bastion's is not the pinned CA's, or it refused the host's), the executable is
not root's (a run as root), or the enrolment is unusable or no longer matches the pin (each
standing problem is logged, and where possible reported, once, not on every run); 2 usage. A
run takes at most 10 minutes. `enable [--yes]`: for a root timer of a user's enrolment it
prints the server and CA pin and asks first; `--yes` confirms (scripts).

## Mixed versions

| CLI \ bastion | before 0.13.0 | 0.13.0 on |
|---|---|---|
| before 0.13.0 | as before | listed with its version (User-Agent); no platform, no timer; "enable it" note |
| 0.13.0 on | the header is ignored; `autoupgrade run` gets 404 and does nothing; `aqmas upgrade` as before | full reporting and automatic upgrades |

# Forgejo

Design: [FORGEJO.md](FORGEJO.md) (decision `261211-140000-01`). Calls act as the item's bot
account; times are Unix milliseconds. Every route below needs a client certificate.

Agent API:

* `GET /v2/forgejo/item[?path=ORG/SERVICE/NAME]` → `FJBinding` (`internal/api/forgejo.go`):
  the item as this host sees it, with `base_url`, `login`, `clone_hosts` and `bounds`
  (`fjaccess.Bounds`: GitHub's plus `issues`). Without a path, the host's only Forgejo item.
* `POST /v2/forgejo/requests` `FJRequestIn` → `FJRequest` (pending, or approved by a
  "don't ask again" rule). 403 `forbidden` outside the bounds (audited `forgejo_refused`),
  409 when the binding sent is not the current one, 429 past 30 an hour or the pending limit.
* `GET /v2/forgejo/requests/{id}[?wait=25s]` → `FJRequest`, with `grant` once approved and
  `owner_note` once denied; `POST /v2/forgejo/requests/{id}/cancel`.
* `GET /v2/forgejo/grants?path=…` → `{grants: [FJRequest]}` (this host's live grants);
  `POST /v2/forgejo/grants/{grant}/end`.
* `POST /v2/forgejo/issues` `FJIssueIn` → `FJIssue` (pending). The broker appends the footer
  `fjaccess.Footer(host, ref)`; 400 for the form (title one line ≤ 255 characters, body ≤ 64
  KiB with the footer, ≤ 10 distinct labels, all plain text ("Plain text" at the top: newline
  and tab in the body only; the refusal names the character), 403 when the item's `issues` bound is off or the repository is
  outside its patterns, 429 past 10 an hour.
* `GET /v2/forgejo/issues/{id}[?wait=25s]` → `FJIssue`: `pending`; `approved` while it is
  being filed; `filed` with `number` and `url`; `failed` with `error` (Forgejo's answer, for
  example a missing label); `denied` with `owner_note`; `expired`; `cancelled`.
  `POST /v2/forgejo/issues/{id}/cancel`.
* `ANY /fj/api/v1/{path}?{query}` with `X-Aqmas-Grant: GRANT`: one call forwarded to
  `{base_url}/api/v1/{path}?{query}` with the bot's token, if the grant covers it (FORGEJO.md
  §3.1). Only `Accept`, `Content-Type`, `If-None-Match`, `If-Modified-Since` and `Range` of
  the caller's headers go upstream; `Content-Type`, `Content-Disposition`, `Content-Length`,
  `Link`, `X-Total-Count`, `Location`, `ETag`, `Last-Modified`, `Content-Range`,
  `Accept-Ranges` come back, with `X-Aqmas-Grant-Used`. A refusal by aqmas carries
  `X-Aqmas-Error` (`no_grant`, `refused`, `bad_path`, `bad_request`, `rate_limited`,
  `upstream`, `lookup`) and, for `no_grant`, `X-Aqmas-Needs` (the `aqmas fj` flags). Bodies
  up to 8 MiB, answers up to 64 MiB; redirects are passed back, never followed.
* The container registry (FORGEJO.md §6, decision `261215-142624-01`): `FJRequestIn`,
  `FJRequest` and `FJGrant` carry `registry` (owners; with the capability `registry`), and
  `fjaccess.Bounds` carries `registry_url` (`https://HOST[:PORT]`; omitted when empty). Both
  are omitted when empty, so other grants and bounds are unchanged.
* `ANY /fj/v2/{path}?{query}` with `X-Aqmas-Grant: GRANT`: one registry call forwarded to
  `{registry}/v2/{path}` with the bot's credential (the broker does the `/v2/token`
  exchange), if the grant covers it (`fjscope.ClassifyRegistry`). Bodies stream both ways
  without a size limit; a call ends after 5 minutes without a byte and after 8 hours. Only
  `Accept`, `Content-Type`, `Content-Range`, `Range` and `If-None-Match` go upstream. The
  registry's headers listed in FORGEJO.md §6.3 come back, with `Location` and `Link` made
  relative when they point at the registry or the site. A refusal is in the registry's
  error shape (`{"errors":[{"code","message"}]}`) with `X-Aqmas-Error` (`no_grant`,
  `refused`, `bad_path`, `bad_request`, `rate_limited`, `upstream`) and, for `no_grant`,
  `X-Aqmas-Needs` (`--owner O`, `--access write`, `--cap NAME`). A call that started runs to
  its end after its grant expires or the host ends it; `forgejo-revoke` cuts it at once, and
  any other way the owner takes the grant back (the rule that approved it revoked, the host's
  enrolment or admission revoked, the item changed or deleted) within 15 seconds. 1200 calls
  a minute and 16 at once per host.

Owner side (session, sealed store):

* `POST /api/ui/forgejo/check {set_id, attempt_id, enc, ciphertext, base_url}`: the token,
  sealed in the browser to a vault upload attempt with purpose `forgejo-token` (plaintext
  `{"token":"…"}`), is opened and tried: `GET /api/v1/version`, `GET /api/v1/user` (refused
  for a site administrator), one `GET /api/v1/repos/search?limit=1` for the clone hosts. →
  `FJCheck`, kept with the attempt for the tap.
* `POST /api/ui/forgejo/recheck {set_id}` → `FJRecheck` (the item's bucket must be open).
* Vault actions (v3 vault canonicals; the metadata of each is built by `reviewForgejo` in
  `internal/server/forgejo_vault.go`): `forgejo-create {id, attempt_id, service_id,
  set_slug, set_title, forgejo_bounds}`, `forgejo-token {id, attempt_id}`, `forgejo-bounds
  {id, forgejo_bounds}`, `forgejo-approve {id, repositories, level, caps, ttl_seconds,
  standing_seconds, registry}` (narrowing only; `registry` and the metadata's
  `requested_registry` and `registry` only for a request that named registry owners),
  `forgejo-deny`, `forgejo-revoke`,
  `forgejo-standing-revoke`, `forgejo-issue-approve` and `forgejo-issue-deny` (`{id}`; the
  metadata names the body by `body_sha256`, which the page recomputes from the body it
  shows). The finish of `forgejo-issue-approve` files the issue and answers the `FJIssue`;
  denials take the optional `note`.
* The vault state adds `forgejo` (`[FJOwnerRequest]`, with `registry` and `grant_registry`
  for registry grants), `forgejo_issues` (`[FJOwnerIssue]`,
  each with the exact body and its hash) and `forgejo_capabilities`; a Forgejo set's view
  has `kind: "forgejo"` and `forgejo {base_url, login, user_id, digest, clone_hosts,
  bounds, checked_at}`.

# Linear proxy

Design: [LINEAR.md](LINEAR.md) (decision `261215-140000-02`). Calls act as the owner (the item
holds the owner's personal API key, restricted in Linear to some teams); times are Unix
milliseconds. Types in `internal/api/linear.go` and `internal/linaccess`. Every agent route
needs a client certificate.

Agent API:

* `GET /v2/linear/item[?path=ORG/SERVICE/NAME]` → `LinBinding`: the item as this host sees it,
  with `viewer_id`, `viewer_name`, `workspace`, `workspace_key`, `teams [{id, key, name}]`
  and `bounds` (`linaccess.Bounds {levels, caps, default_ttl_seconds, max_ttl_seconds,
  standing_cap_seconds}`). Without a path, the host's only Linear item.
* `POST /v2/linear/requests` `LinRequestIn {binding, reason, level, caps, ttl_seconds}` →
  `LinRequest` (pending, or approved by a "don't ask again" rule; then the first poll finds it
  approved). Levels `read`, `comment`, `write`; capabilities `account`, `files`, `projects`,
  `cycles`, `move` and the high-risk `delete`, `labels`, `team-admin`, `initiatives`. 400 for
  an unknown level or capability; 403 `forbidden` outside the bounds or a high-risk grant over
  an hour (audited `linear_refused`); 409 when the binding sent is not the current one; 429
  past 30 an hour or the pending limit.
* `GET /v2/linear/requests/{id}[?wait=25s]` → `LinRequest`, with `grant {id, until, level,
  caps, standing}` once approved and `owner_note` once denied;
  `POST /v2/linear/requests/{id}/cancel`.
* `GET /v2/linear/grants?path=…` → `{grants: [LinRequest], host_usage: {calls, points,
  calls_cap, points_cap}}` (this host's live grants from this address; `host_usage` is this
  host's Linear use in the last hour across all its grants and items, against the per-host
  caps, from 0.24.0); `POST /v2/linear/grants/{grant}/end`.
* `POST /linear/graphql` with `X-Aqmas-Grant: GRANT`, `Content-Type: application/json` and a
  GraphQL body `{query, variables?, operationName?}` (nothing else; no duplicate keys; at most
  1 MiB, the document at most 64 KiB): classified (LINEAR.md §3.1) and, if the grant covers
  it, forwarded re-serialised (only the named operation, the fragments it uses and its declared
  variables) to `https://api.linear.app/graphql` with the key. None of the caller's headers go
  upstream; `Content-Type`, `Retry-After`, `X-Complexity` and `X-RateLimit-*` come back, with
  `X-Aqmas-Grant-Used`; answers up to 16 MiB; redirects are never followed. A refusal by aqmas
  is GraphQL-shaped (`{"errors":[{"message":"aqmas CODE: …","extensions":{"code":"AQMAS_CODE",
  "needs":"…"}}]}`) with `X-Aqmas-Error` (`no_grant`, `refused`, `bad_request`,
  `rate_limited`, `upstream`) and, for `no_grant`, `X-Aqmas-Needs` (the `aqmas linear` flags).
  405 for any other method, 415 for another content type. Mutations are audited
  (`linear_call`; refused ones `linear_call_refused`).
* **Per-host hourly caps** (0.24.0, LINEAR.md §2.5): a call that would take the host past
  `[linear] host_calls_per_hour` calls or `host_points_per_hour` estimated points in the last
  hour, across all its grants and items, is refused before it reaches Linear: 429,
  `X-Aqmas-Error: rate_limited`, `Retry-After` in seconds, and extensions
  `{"code":"AQMAS_RATE_LIMITED","limit":"host_calls_per_hour"|"host_points_per_hour",
  "retry_after_seconds":N,"retry_at":"RFC 3339"}`; the message names the cap and the minute
  (UTC) from which a call is accepted again. Audited `linear_call_refused` with the cap's
  name, at most once a minute per host (`suppressed=N` counts the ones in between). Other
  429s (the minute's calls and writes, calls in flight, a grant's own hour) have
  `Retry-After: 60`, `retry_after_seconds: 60` and no `limit`. The vault state's `LinOwnerRequest` has `host_usage` (as above) for the
  requesting host.

Owner side (session, sealed store):

* `POST /api/ui/linear/check {set_id, attempt_id, enc, ciphertext}`: the key, sealed in the
  browser to a vault upload attempt with purpose `linear-key` (plaintext `{"key":"…"}`), is
  opened and tried with one query (`viewer`, `organization`, `teams(first: 250)`) →
  `LinCheck {viewer_id, viewer_name, admin, workspace, workspace_id, workspace_key, teams,
  digest, warnings}`, kept with the attempt for the tap. 400 when Linear refuses the key, for
  an OAuth token or a malformed key.
* `POST /api/ui/linear/recheck {set_id}` → `LinRecheck {set_id, checked_at, ok, status
  (ok, refused, other_user, other_workspace, linear_error, unreachable), problems, teams}`
  (the item's bucket must be open: 423 otherwise; 429 within ten seconds of the last check).
  A change in the teams the key reaches is one of the `problems`; nothing signed changes.
* Vault actions (v3 vault canonicals; the metadata of each is built by `reviewLinear` in
  `internal/server/linear_vault.go`): `linear-create {id, attempt_id, service_id, set_slug,
  set_title, linear_bounds}`, `linear-key {id, attempt_id}` (the same user and workspace;
  records the teams Linear reports now; a new revision), `linear-bounds {id, linear_bounds}`,
  `linear-approve {id, level, caps, ttl_seconds, standing_seconds}` (narrowing only),
  `linear-deny`, `linear-revoke`, `linear-standing-revoke` (`{id}`; denials take the optional
  `note`).
* The vault state adds `linear` (`[LinOwnerRequest]`) and `linear_capabilities`; a Linear
  set's view has `kind: "linear"` and `linear {viewer_id, viewer_name, admin, workspace,
  workspace_id, workspace_key, teams, digest, bounds, checked_at}`. The host catalogue
  (`GET /v2/catalogue`) gives a Linear item's `login` (the owner's Linear name),
  `linear_workspace`, `linear_teams` (team keys) and `linear_bounds`.

# Item deletion requests

Decision `261213-210811-01`. A host asks the owner to delete a whole Vault item (`aqmas item
delete`, `aqmas set delete`, MCP `aqmas_delete_item`); asking changes nothing. Types in
`internal/api/items.go`; times are Unix milliseconds. Every agent route needs a client
certificate and a sealed store.

Agent API:

* `POST /v2/items/deletions` `ItemDeleteIn {path, reason, only?, set_id?}` → `ItemDeletion`
  (pending). The item is the live application item at `path` in an organisation that
  admits the host (an env set, a secret, a signer, an SSH key, a GitHub or a Forgejo item;
  listing need not be on). The request pins it as an `ItemBinding`: path, title,
  organisation, service, set ID, kind, revision, and the host's enrolment, class and
  admission generation. `only: "env-set"` (`aqmas set delete`) refuses any other kind (400);
  `set_id` refuses unless the path names that set now (409). 400 for the form (`reason` one
  line, 1 to 500 bytes), 403 `forbidden` for a Cloudflare item (removed on its Cloudflare
  page), 404 for a path the host cannot see, 409 while this host has a request about the same
  item waiting, 429 past 10 an hour or the pending limit. Audited `item_delete_request`;
  announced (ntfy and Web Push kind `item-delete`).
* `GET /v2/items/deletions/{id}[?wait=25s]` → `ItemDeletion`: `pending`; `deleted` with
  `ended {grants, standing, releases, pending}` and `purge_at`; `denied` with `owner_note`;
  `expired` (nobody decided in time, or the item or the host's admission changed meanwhile);
  `cancelled`. Only the asking host, from the address it asked from, sees it.
* `POST /v2/items/deletions/{id}/cancel` (audited `item_delete_cancelled`).

A waiting request ends (`expired`) when anything updates its set's row (a new revision, a
rename, a delete, a restore) or the host's admission to the organisation (store triggers
`item_del_end_set`, `item_del_end_admission`), so a request is only ever decided about the
item as it was asked about. An item made again at the same path has another set ID.

Owner side (session, sealed store):

* The vault state adds `item_deletions` (`[ItemDeletionOwner]`): the pending requests with
  the item as pinned (`set_id, item_kind, title, revision, path`), who asked (`host, address,
  enrollment, class, admission_generation`), the agent's `reason` (unverified), `acts_as` (a
  GitHub item's account; a Forgejo item's `login at base_url`), `fingerprint` (a signer's or
  an SSH key's), `uses` (live grants, "don't ask again" rules and uncollected releases, each
  `{what, kind, host, until}`), `pending` (requests about the item waiting), `recent` (hosts
  whose audit rows name the item's ID or start with its path in the last 30 days, newest
  first), `others_of_kind` (other live items of the same kind in the item's organisation: a
  host sees only the organisations that admit it) and `stale` (set when the item is no longer
  what was asked about; approval and denial are both refused, and it ends when it expires).
* Vault actions `item-delete-approve` and `item-delete-deny` (`{id}`, the request ID; no
  choices). Metadata: the target fields of the set as pinned (so its `set_id` and
  `revision`), `request_id, host, enrollment, address, admission_generation, path,
  fingerprint`, and for approval `bin_seconds`. Both are refused (409) once the request is not
  pending or the live set is not the pinned one at the pinned revision; approval also needs
  the host's binding unchanged. Approval marks the request `deleted` and moves the item to
  the bin exactly as `delete` does ("Delete, restore and purge"): in the same transaction
  its grants, rules, uncollected releases and waiting requests end, its bucket closes, and
  it is restorable for seven days. It answers `{ok, path, purge_at, ended}`. A denial takes
  the optional `note` (owner note kind `item_delete`) and changes nothing. Audited
  `vault_item_delete_approve` (object `set:ID`, detail with the bin digest, `request=`,
  `host=` and `address=`) and `vault_item_delete_deny` (object `request:ID`); both are
  announced like other Vault changes.

# Workload grants

Design and trust: [WORKLOADS.md](WORKLOADS.md) (decisions `261213-235700-01` and
`261215-160000-01`). Types: `internal/api/workload.go`; the callers' side in Go:
`internal/workload`; for an agent-run launcher, `aqmas workload` and the `aqmas_workload_*` MCP
tools (0.24.0). Times are Unix milliseconds unless said otherwise. Only on a broker with
organisations; every route is `not_found` before, and `GET /api/ui/workloads` answers empty
lists.

**0.24.0 is additive on the wire.** Nothing a 0.23.0 launcher or resource sends or verifies
changed: the same headers, signatures, proofs and check. Answers gained fields
(`WorkloadPrincipal.automatic`, `WorkloadGrant.automatic`), there is one new route
(`GET /v2/workloads`), a grant request may now be answered `approved` at once (only for a
launcher the owner made automatic), and a ceiling may allow grants of up to 24 hours.

## Signatures

Keys are Ed25519; a public key is its 32 raw bytes in unpadded base64url, a signature its 64
raw bytes likewise. A fingerprint is `SHA256:` and the unpadded standard base64 of SHA-256 over
the raw key.

* **A principal's call** carries the host's client certificate (the enrolment the principal
  is bound to) and `Aqmas-Workload-Auth: ID.TS.NONCE.SIG`: ID the principal's ID (`new` while
  proposing), TS Unix seconds within 60 s of the broker's clock, NONCE 16 to 64 random bytes
  (base64url) never used before by this principal (kept until TS + 120 s, across restarts), SIG
  over the lines `aqmas-workload-call/1`, ID, METHOD, the request URI as sent (path and query),
  TS, NONCE and the lowercase hex SHA-256 of the body (of nothing for a GET), joined by `\n`.
  Any failure is 401 `unauthenticated` with one message, whatever failed (an unknown ID, a
  revoked principal, another enrolment, another role, a bad signature); a stale time or a
  spent nonce says so.
* **Binding a proof key** (creating a workload): `proof_pop` is the proof key's signature over
  `aqmas-workload-bind/1`, the launcher's ID, the proof key (base64url) and the NONCE of the
  same call, joined by `\n`.
* **A proof** (`Aqmas-Workload-Proof`, from the launcher's helper to the resource):
  `PAYLOAD.SIG`, at most 2048 bytes; PAYLOAD the base64url of a JSON object with exactly
  `{"v":1,"grant","aud","res","op","iat","jti","bsh"}` (`iat` Unix seconds, `jti` 16 to 64
  random bytes in base64url, `bsh` the lowercase hex SHA-256 of the request body), no other or
  repeated key; SIG over `aqmas-workload-proof/1\n` + PAYLOAD.

## Agent API (client certificate required)

* `POST /v2/workload/principals` `WorkloadPrincipalIn {role, name, public_key, ceiling?,
  audience?, reason}`, signed under `new` by the proposed key → `WorkloadPrincipal` (pending,
  one hour). `role` `launcher` (with `ceiling {audiences, max_ttl_seconds, max_uses,
  operations, organisations, projects, resources}`) or `resource` (with `audience`); `name`
  as a host name; names in lists `[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}` (organisations as
  slugs), 1 to 32 each, sorted by the broker; `max_ttl_seconds` 60 to 86400 (24 hours; 28800
  until 0.24.0), `max_uses` 1 to 100000; `reason` one line of 1 to 500 bytes; 400 when the
  record the owner's card would sign (below) is over 8 KiB (list fewer or shorter names). 409
  for a key ever proposed or bound, or a live principal of that role and name; 429 past five
  waiting proposals from the host. A launcher's projects need not exist when it is proposed,
  but the owner can approve it only once each is a project tag on a live Vault item of one of
  its organisations (0.24.0; the proposal answers the same either way).
* `GET /v2/workload/principals/{id}[?wait=25s]` (the client certificate is enough; the
  host's own principals only) → `WorkloadPrincipal` (`status` pending, active, denied,
  expired, revoked; `owner_note` once denied; `automatic` (0.24.0) while the owner has made
  some of a launcher's grants automatic: `{id, subset, since, until, grants_last_hour}`, with
  `subset` a `WorkloadAutomatic`, below).
* `GET /v2/workloads` (launcher, signed; 0.24.0) → `WorkloadList {principal, workloads,
  grants}`: the launcher (with `automatic`), its workloads not ended, and its waiting grant
  requests and grants in force.
* `POST /v2/workloads` (launcher) `WorkloadIn {organisation, project, label, proof_key,
  proof_pop}` → `Workload`. 403 outside the ceiling or when the host is not admitted to the
  organisation; 409 for a proof key ever bound; 429 past 1000 workloads not ended. `label`
  at most 128 bytes of one line, display only.
* `POST /v2/workloads/{id}/grants` (launcher, its own workloads) `WorkloadGrantIn {audience,
  resource, operation, ttl_seconds, max_uses, reason}` → `WorkloadGrant` (pending, ten minutes,
  with `approve_url`). 403 outside the ceiling (`ttl_seconds` 60 up to the ceiling's,
  `max_uses` 1 up to the ceiling's; audited `workload_grant_refused`, no card); 409 for an
  ended workload; 429 past ten waiting requests of the launcher. **Automatic (0.24.0):** when
  the owner has made part of the launcher's ceiling automatic, it is on, the request lies
  inside it (organisation, project, audience, resource and operation in its lists,
  `ttl_seconds` and `max_uses` within its limits) and fewer than its `max_grants_per_hour`
  grants of this launcher were approved automatically in the last hour, the answer is the
  grant already `approved` (`not_after` set, `automatic` the automatic approval's ID, no
  `approve_url`), audited `workload_grant_auto` and pushed to ntfy. Otherwise, including over
  the hourly cap, it waits for a person as before (the audit entry says
  `automatic=outside_subset` or `automatic=over_hourly_cap`).
* `GET /v2/workload-grants/{id}[?wait=25s]` (launcher, signed) → `WorkloadGrant` (`status`
  pending, approved, denied, expired, cancelled, revoked; `not_after` and `uses` once
  approved; `owner_note` once denied).
* `POST /v2/workloads/{id}/end` (launcher) → `Workload` (`status` `ended`): its pending
  requests are cancelled and its grants revoked. Ending an ended workload answers it as it is.
* `POST /v2/workload/check` (resource) `WorkloadCheckIn {proof, resource, operation,
  body_sha256}` → `WorkloadCheck`: `{allow: true, grant, workload, launcher, organisation,
  project, resource, operation, not_after, uses, max_uses}` or `{allow: false, reason}` with
  `reason` one of `invalid_proof`, `stale_proof`, `wrong_audience`, `replay`, `out_of_scope`,
  `not_approved`, `expired`, `revoked`, `not_admitted`, `exhausted` (WORKLOADS.md §4 gives the
  order). A missing proof is `invalid_proof`. A denial is a 200; anything else (400 for a
  resource, operation or hash that is not well formed, 401, 5xx, no answer) means no
  decision, and the resource must refuse.

## Web API (owner session)

* `GET /api/ui/workloads` → `WorkloadView {principals, grants, workloads, owner, projects}`:
  pending and active principals (with `automatic`), waiting requests and live grants (an
  automatic one with `automatic`), workloads not ended; `projects` the project tags on live
  Vault items by organisation slug. For a person who approves for some organisations but is not
  the owner (0.24.0), `owner` is false and the view holds only the grants and workloads of
  those organisations, no principals and no projects.
* `POST /api/ui/workloads/challenge` `WorkloadChallengeIn {action, id, automatic?}` →
  `ChallengeResponse`. `action` `principal-approve`, `principal-deny`, `grant-approve`,
  `grant-deny` or (0.24.0) `automatic-on` with `id` a launcher's ID and `automatic` the subset
  the owner chose (`WorkloadAutomatic {audiences, duration_seconds, max_grants_per_hour,
  max_ttl_seconds, max_uses, operations, organisations, projects, resources}`; every list 1 to
  32 names, each in the launcher's ceiling; `max_ttl_seconds` 60 up to the ceiling's;
  `max_uses` 1 up to the ceiling's; `max_grants_per_hour` 1 to 600; `duration_seconds` 60 to
  `ttl.auto_approval_hours` in seconds (86400 unless set, at most 2592000; the page offers up
  to 86400); 400 otherwise; the broker sorts the lists). 409 when the item is no longer waiting
  (or, for `automatic-on`, the launcher is not active), and for an approval when the host's
  enrolment ended, the launcher was revoked, the workload ended, the grant no longer fits the
  ceiling or the admission, or (0.24.0) a launcher's project is not a project tag on a live
  Vault item of one of its organisations. 403 for a session whose person may not decide it
  (below).
* `POST /api/ui/workloads/decide` `DecideRequest {challenge_id, assertion, note?}` → the
  decided `WorkloadPrincipal` (for `automatic-on` with its `automatic`) or `WorkloadGrant`. The
  signer must be the owner (on a sealed broker as for every owner action) or, for a grant only
  (0.24.0), a person who approves for the grant's organisation (`org_approvers`), signing with a
  passkey of their own in their own session; principals and automatic approvals stay the
  owner's. The record is derived again from the store and must equal the signed one (409
  otherwise). `note` only with a refusal. `automatic-on` replaces the launcher's automatic
  approval, if it had one.
* `POST /api/ui/workloads/revoke` `{what: grant|workload|principal|automatic, id}` →
  `WorkloadView`. Session only (it takes access away); 409 when nothing live has that ID.
  `automatic` (0.24.0, `id` the launcher's) turns the launcher's automatic approval off; the
  grants it approved stay until they end or are revoked. A grant or a workload may be ended by
  the owner or an approver of its organisation; a principal or an automatic approval only by
  the owner (403 otherwise).
* `POST /api/ui/seal/vault/tags` (0.24.0) `ItemTagIn {set_id, add | remove}` → `{set_id,
  tags}`: one project tag added to or removed from a live Vault item (owner session, no tap; a
  tag grants nothing). A tag matches `[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}`; an item holds at
  most 16. 400 for a bad name or neither or both of add and remove, 404 for an item that is not
  live, 409 for a tag it has already (add) or lacks (remove), or a 17th. Audited `vault_tag`,
  `vault_untag` (object `set:ID`). The Vault state (`GET /api/ui/seal/vault/state`) carries
  `tags`: set ID → sorted tags, for items that have any.

## Canonical text (object `workload`, version 1)

Keys: the common ones and `params`, the compact JSON of the record (encoding/json, field order
alphabetical, no HTML escaping), whose ID equals `id`:

* `principal-approve`, `principal-deny`: `{address, audience, ceiling, enrollment, host, key,
  name, principal, role}`; `ceiling` is `null` for a resource and `audience` `""` for a
  launcher; `key` the principal key's fingerprint.
* `grant-approve`, `grant-deny`: `{audience, enrollment, grant, host, launcher, launcher_id,
  launcher_key, max_uses, operation, org_id, organisation, project, proof_key, resource,
  ttl_seconds, workload}`; `launcher_key` and `proof_key` are fingerprints.
* `automatic-on` (0.24.0): `{automatic, enrollment, host, key, name, principal}`; `automatic`
  the `WorkloadAutomatic` above, lists sorted, keys in alphabetical order; `key` the launcher
  key's fingerprint.

The page builds the record from the card it shows (`web/src/workloadplan.ts`) and refuses to
sign another; the reason and the label are on the card, never in the record.

## Audit and notices

`workload_principal_propose`, `workload_principal_approve`, `workload_principal_deny`,
`workload_create`, `workload_grant_request`, `workload_grant_refused`,
`workload_grant_approve`, `workload_grant_deny`, `workload_use`, `workload_check_denied`,
`workload_end`, `workload_revoke` (objects `workload_principal:ID`, `workload:ID`,
`workload_grant:ID`), and since 0.24.0 `workload_automatic_on`, `workload_automatic_off`
(object `workload_principal:ID`) and `workload_grant_auto` (with `automatic=ID`,
`signed_by=owner`, `use_in_hour=N/CAP` and `not_after`). A decision's detail carries
`as=owner` or `as=org-approver`, and its actor is `owner` or `org-approver`.
`workload_check_denied` is written at most 60 times a minute per resource principal; refusals
past that are counted and the next one written carries `suppressed=N`. New proposals and grant
requests are announced (push kinds `workload-principal`, `workload-grant`; the ntfy notice
opens the card, `/#r=ID`) and are cards on the Approvals page like every other request (issue
#17), counted on its tab and in the push while workloads are served; decisions,
automatic grants and revocations are pushed to ntfy.

# aqmas's own data tree (0.24.0)

Agents read branches of aqmas's own data and propose narrowing changes to settings; the owner
decides each with a passkey. The tree, what a host can see in it, what is writable and the
threat model are in [TREE.md](TREE.md); decision `261215-150000-02`. Only on a broker with
organisations (404 otherwise, and during a migration).

## Agent API (client certificate required; an active admission)

* `GET /v2/tree?path=PATH[&limit=N&before=ID]` → `TreeGet {path, grant, node}`. `node` is
  `{value?, writable?, children?}`, recursively; values are strings, whole numbers, booleans,
  or (only `audit`) a list of `{id, at, actor, action, object, detail}`. 403 `no_grant` when no
  live read grant of this host, for calls from this address, covers PATH (checked before
  anything is looked up); 404 when the node does not exist or the host may not see it (the same
  answer); 409 when the subtree has more than 20,000 nodes. `limit` (default 200, at most 1000)
  and `before` page `audit`; one read carries about 1 MiB of entries at most (at least one), so
  page on from the last `id` returned. Each read is audited (`tree_read`). 429 `rate_limited`
  past 60 reads, read requests and write proposals a minute from one host.
* `POST /v2/tree/requests` `TreeReadIn {path, ttl_seconds?, reason}` → 201 `TreeRequest`
  (`kind` `read`). `ttl_seconds` 0 means 3600; otherwise `[ttl] min_seconds` to 86400 and at most
  the host class's `max_seconds`. 404 when the path does not exist for this host. Approved at
  once (`status` `approved`, `rule` set) when a live "don't ask again" rule of this host and
  address covers the path and its grant is at least this long, and the rule has been armed by
  the owner's tap since the broker started (a restart or Close all pauses every rule:
  `rule_paused` on the rule's own request); otherwise `pending` and announced (push kind
  `tree-read`). A rule holds one live grant per path: a repeat for a path it already approved
  answers 201 with that grant (the same `id`), renewed to `ttl_seconds` from now when it would
  end sooner. 429 when the host has five requests pending (all kinds), past the rate above, or
  when the rule that would approve the request already holds 16 live grants (no card is made).
* `POST /v2/tree/writes` `TreeWriteIn {writes: [{path, value, old?}], reason}` → 201
  `TreeRequest` (`kind` `write`, `writes` the batch as `{action, new, old, path, revision}`,
  sorted by path). 1 to 16 writes, each path once; `value` and `old` are `true`, `false`, a
  whole number or a lowercase word (`old` is `null` for what a write creates). The writable
  paths are listed in [TREE.md](TREE.md) "What can be written". 403 for a path that is not
  writable, a change that does not narrow, or a creation of something that exists; 404 for a
  path the host cannot see; 409 when `old` is not the current value or the value is already
  the one asked for; 400 when a number is below the path's floor or not a whole minute, when
  a creation's title is not the new item's name (the path's segment before `title`), or
  when the organisation's policy, its approval windows or an item's bounds would not be valid
  after the batch. Announced (push kind `tree-write`). There is no rule for writes. A refusal's
  message names a setting's current value only when a live read grant of this host and
  address covers the path; every refused proposal is audited (`tree_write_refused`, object
  `host:NAME`: the status, the code and the paths). 429 `rate_limited` past the rate above,
  which proposals share with reads and read requests.
* `GET /v2/tree/requests` → `TreeRequests {requests}`: this host's pending requests and live
  read grants. `GET /v2/tree/requests/{id}[?wait=25]` → `TreeRequest` (long-poll while pending;
  another host's request is 404). Statuses: `pending`, `approved` (read), `applied` (write),
  `denied` (with `owner_note` when the owner gave a reason), `expired`, `cancelled`, `revoked`
  (read grant ended), `stale` (write that could no longer apply; `note` says why).
* `POST /v2/tree/requests/{id}/cancel` withdraws a pending request (409 otherwise).
  `POST /v2/tree/requests/{id}/end` ends this host's live read grant and its rule now, and with
  a rule every live grant it approved (409 when nothing is live); for a grant a rule approved
  it ends that grant only. Neither needs the owner.

`TreeRequest`: `id, ref, kind, status, host, enrollment, address, reason, created, expires,
decided?`; for a read `path, ttl_seconds` (asked), once approved `grant_seconds, until,
standing_until` (0: no rule), `rule_paused` (the rule waits for a tap after a restart or Close
all) and `rule` (the rule that approved it without a card); for a write
`writes`; `note?`, `owner_note?`, `approve_url`. Times are Unix milliseconds.

## Web API (owner session)

The session must be the owner's on all four routes. For the session of a person who only
approves for an organisation, `GET /api/ui/tree` answers the empty view and `challenge`,
`decide` and `revoke` answer 403: the view and the revocation span every host and
organisation.

* `GET /api/ui/tree` → `TreeView {pending, live, max_rule_seconds}`. `live` lists every live
  read grant and rule the owner approved, without a limit, then the grants rules approved
  (`rule` set; the newest 500).
* `POST /api/ui/tree/challenge` `{action, id, ttl_seconds?, standing_seconds?}` →
  `ChallengeResponse`. `action` `read-approve`, `read-deny`, `write-approve`, `write-deny`. For
  `read-approve`: `ttl_seconds` 1 to what was asked, `standing_seconds` 0 or at least
  `ttl_seconds` and at most `max_rule_seconds` (the smaller of `ttl.rule_max_hours`, a day
  unless set, and the class's `max_standing_hours`). A write takes neither (400). 409 when the request is no longer waiting
  or the host's enrolment ended; for `write-approve`, 409 when any value or revision changed
  since the proposal, and the batch becomes `stale`.
* `POST /api/ui/tree/decide` `DecideRequest {challenge_id, assertion, note?}` → the decided
  `TreeRequest`. The signer must be the owner; the record is derived again from the store and
  must equal the signed one; for a write every value and revision is checked again and every
  change applied in the same transaction, or none (409, `stale`). `note` only with a refusal.
* `POST /api/ui/tree/revoke` `{id}` → `TreeView`: ends a live read grant and its rule, and with
  a rule every live grant it approved, listed or not. For a grant a rule approved (`rule`
  set) it also ends that rule and the other grants the rule approved, not the grant the rule
  came with. The owner's session, no passkey.

## Canonical text (object `tree`, version 1)

Keys: the common ones and `params`, the compact JSON of the record (encoding/json, fields in
alphabetical order, no HTML escaping) whose `request` equals `id`:

* `read-approve`, `read-deny`: `{address, enrollment, host, path, request, standing_seconds,
  ttl_seconds}`. `ttl_seconds` 1 to 86400; `standing_seconds` 0 to 2592000 (what the text's
  own check and the page accept: `ttl.rule_max_hours` at its highest; the broker holds an
  approval to `max_rule_seconds`, 86400 unless the configuration allows more), always 0 for a
  refusal (which signs the length that was asked).
* `write-approve`, `write-deny`: `{address, enrollment, host, request, writes}`; each write
  `{action, new, old, path, revision}` with `action` one of `fleet:off`, `org_policy:replace`,
  `vault:policy`, `vault:standing-cap`, `vault:ssh-key-handout`, `vault:github-bounds`,
  `vault:forgejo-bounds`, `window-policy:replace`, `grant:revoke`, `standing:revoke`,
  `workload_grant:revoke`, `workload:end`, `workload_principal:revoke`,
  `seal-control:close-all`, `service:create`, `credential_set:create`; `old` and `new`
  canonical values that differ, `old` `null` exactly for `service:create` and
  `credential_set:create` (never `new`), paths distinct.

The page builds the record from the card (`web/src/treeplan.ts`) and refuses to sign another;
the reason is on the card, never in the record. An approved write applies each change through
its action's own code, in one transaction (TREE.md "One path, one action"): `fleet:off` as
`POST /api/ui/fleet/off` at the signed revision; the changes to one organisation's policy as one
`org_policy:replace` built from the current policy and rules, parsed as canonical v2 text and
checked and written by the catalogue's own code; Vault settings through the Vault action's own
review and apply (`policy`, `standing-cap`, `ssh-key-handout`, `github-bounds`,
`forgejo-bounds`; one bounds change per item); approval windows through the window policy's
own check (one per organisation); revocations as the owner's revoke actions; creations as
`service:create` and `credential_set:create` (the new item's ID is the first 16 bytes of
SHA-256 of `"aqmas tree create\x00" + request + "\x00" + path`, in hex). Close all is audited in
the transaction and done when it has committed. Each applied action keeps its own audit entry,
with `via=tree:ID`.

## Audit and notices

`tree_read_request`, `tree_auto_approve`, `tree_read_approve`, `tree_read_deny`, `tree_read`,
`tree_end`, `tree_revoke`, `tree_cancel`, `tree_write_request`, `tree_write_approve`,
`tree_write_deny`, `tree_write_stale` (object `tree:ID`), `tree_write_refused` (a proposal
refused before a card; object `host:NAME`), plus the applied actions' own entries.
New requests are announced (push kinds `tree-read`, `tree-write`); decisions go to ntfy.
