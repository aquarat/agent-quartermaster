# agent-quartermaster (`aqmas`): design, milestones 1 and 2

Status (2026-11-20): milestone 2 (Cloudflare API access through aqmasd: proxy with scoped,
time-boxed grants, guard rails, snapshots, child tokens) is built and tested, not deployed:
design and operator setup `docs/CLOUDFLARE.md`, wire contract `docs/API.md` section 5.
Milestone 1 is built and tested (unit tests, `TestUIFlows`, and `test/interop/run.sh` with the
real binaries). Wire contract: `docs/API.md`; host and Forgejo trust: `docs/HOSTS.md`. A
site's own deployment plan, real target list and progress notes belong in its private ops
documentation, not in this repository.

A credential broker for a single owner's home lab or small fleet. Agents (Claude Code,
OpenCode) and the owner ask it for short-lived, approved access to other machines and services
instead of holding long-lived keys.

## Threat model

- Contain **one compromised agent or service on one host** to that host.
- Agents keep passwordless sudo on the host they were started on. Reaching **any other host**
  needs a grant the owner approves. The owner's own routine SSH also goes through aqmas.
- Convenience matters: grants must be quick to request and approve, and things must keep
  working when aqmas is down (a separate owner emergency key covers that; not aqmas's job).
- A dedicated **bastion** host runs aqmasd and nothing agents use. It must
  only accept an owner key that agents never hold (prerequisite, done by the owner/operator,
  not by this code): otherwise an agent could SSH in, become root and approve itself.
  The one exception is opt-in and owner-approved every time:
  [access to the bastion itself](BASTION-ACCESS.md) through aqmas (a read-only inspect
  account, root behind a red card from allowlisted hosts, and routine maintenance tasks run
  by the root runner). It is off until the owner installs it, and the emergency key is never
  touched.

## Milestone 1 scope

1. **aqmasd** (Go, one binary) on the bastion: request/grant store, SSH user CA, agent API (mTLS),
   approval web UI with a **passkey (WebAuthn) assertion per approval**, push notification.
2. **aqmas** CLI (Go, same module) on fleet hosts: request SSH access, wait for approval, run
   `ssh` with the short-lived certificate. Also `enroll` (host identity), `status`, `list`.
3. **Fleet hosts** trust the aqmas SSH user CA (`TrustedUserCAKeys`) with per-host principals.
4. **Forgejo SSH (:2222)** trusts the same CA (built-in server, `SSH_TRUSTED_USER_CA_KEYS`).

Later milestones (design here only so M1 doesn't paint us into a corner): GitHub App
installation tokens; Forgejo API via Forgejo *authorized integrations* (aqmasd as JWT issuer);
Cloudflare policy proxy + minted expiring child tokens; generic header-injecting HTTP proxy;
SSH `ProxyJump` through aqmasd to cut sessions at expiry; KRL-based revocation.
See [Organisations, services and credential sets](ORGANISATIONS.md) for organisation-scoped approvals and CLI delivery of application secrets.
See [Sealed mode and approval UX](SEALED.md) for the proposed locked startup, exact-action batches and optional per-organisation approval windows.
See [Access to the bastion itself](BASTION-ACCESS.md) for inspect and root sessions on the bastion and routine maintenance as Setup tasks.
See [LLM vetting, Phase 1](LLM-VETTING.md) for shadow votes: when the owner configures the vetting service (`[vetting] socket`; off otherwise), three LLM vetters judge the requests hosts make (every kind but GitHub, which is not wired yet) for study and replay, and never decide anything.
See [GitHub access](GITHUB.md) for GitHub through an aqmas proxy holding the owner's token,
[Forgejo access](FORGEJO.md) for the owner's Forgejo as a bot account, and
[Linear access](LINEAR.md) for the `linear` CLI through aqmas with the owner's personal key,
scoped to teams in Linear and by level and capability in aqmas. Vault item kinds: `env-set`,
`secret`, `signer`, `ssh-key`, `github`, `forgejo`, `linear` and the Cloudflare items.
Hosts can ask the owner to delete a whole Vault item (`aqmas item delete`, `aqmas set delete`,
MCP `aqmas_delete_item`): asking changes nothing; one passkey tap over the exact item (its set
ID and revision) moves it to the Vault's bin as the owner's own Delete does, ending its grants
and rules (API.md "Item deletion requests", decision `261213-210811-01`).

See [Workload grants](WORKLOADS.md) for grants to one workload (one job's run) of a trusted
launcher, bound to a proof key outside the job and checked online by a trusted resource
service; nothing there is granted to a host.

## Key decisions

- **Approval channel:** web UI served by aqmasd on 127.0.0.1 on the bastion, published through
  **its own Cloudflare tunnel connector on the bastion** (not a tunnel shared with other hosts)
  at e.g. `approvals.example.com`, behind a Cloudflare Access app (owner only). Access is convenience only; the security boundary
  is the **WebAuthn assertion per approval**, whose challenge commits to the exact request
  (see API.md "approval challenge"). No LAN DNS override for that name.
  **Accepted residual (wider than first thought):** whoever can change the Cloudflare zone
  (Workers, Snippets, DNS, the tunnel) controls the approval page's code and can show one action
  while having the owner sign another. In the reference deployment a Cloudflare token on
  another host is readable by the agents' user there, not only by root. Mitigations in M1: the UI signs
  nothing unless every signed fact its card shows equals the signed canonical text, and it
  renders the confirmation from that text only (the sheet's "check, then confirm"; on a card
  approved in one click, the section "What your passkey signs", since the owner there decides
  from the card, which is drawn from the request: decision `261210-140000-01`). What a card
  also shows that nothing signs (the risk mark, similar requests, catalogue titles and notes,
  an item's description, the requester's reason) is context from the broker and is labelled so
  where it matters. The CLI prints the same **Ref** as the card,
  and after every decision aqmasd pushes what it **applied** to ntfy (a mismatch shows on the
  phone). Real fix: narrow that token, or serve the UI from a zone it cannot
  edit; a later milestone moves the Cloudflare token into aqmas.
- **Owner passkey bootstrap:** the first passkey is registered with a one-time code that
  `aqmasd passkey-enroll-code` prints on the bastion (root/aqmas user only). Later passkeys need an
  existing passkey to approve them.
- **Several passkeys:** the owner keeps more than one (passkeys in password
  managers and platform keychains, and hardware security keys). The UI lists them (nickname,
  authenticator from the AAGUID, synced vs device-bound, created, last used, "this device")
  and can add, rename and remove them; rename and remove are passkey-signed actions with their
  own canonical text (API.md), every change is audited and pushed to ntfy, and the **last
  passkey can never be removed** (server-enforced): losing them all means a new enroll code on
  the bastion. Removing a passkey ends its web sessions; **Sign out everywhere** (Settings →
  Sessions) ends every web session at once, with a session alone, since it only takes access
  away (decision `decisions/261224-202043-01-sign-out-everywhere.md`).
- **Host identity:** each fleet host enrolls once (`aqmas enroll`): it generates an ECDSA P-256
  client key, aqmasd issues a client certificate (`clientAuth` EKU, `client_cert_days`, default
  730) from its internal CA after the owner approves the enrollment in the web UI (the card shows
  the CSR key fingerprint, the host's SSH host key fingerprints and the CLI's Ref). Agents on
  that host use it (it lives in the agent user's config dir: an agent already has root on its
  own host by design). A request is attributed to the host whose certificate authenticated it.
  Re-enrolling an existing name is a high-risk card; approving it revokes the old certificate.
  Revoke a host from the Hosts tab with a signed confirmation bound to its immutable enrollment ID,
  or with `aqmasd revoke-host NAME` on the bastion. Owner-device enrollment signs the class;
  existing and ordinary hosts remain agent-class. The owner defaults are a 24-hour maximum
  SSH TTL and 30-day standing window. Existing high-risk and per-target limits still apply.
  Owner-device sessions are never subject to any future “cut sessions at grant expiry” policy.
- **Agent API trust:** one internal CA signs both the agent-API server certificate
  (`serverAuth` only, SANs from `tls_sans`) and host client certificates (`clientAuth` only);
  the TLS handshake carries leaf + CA. Hosts pin the **CA** (`aqmas enroll --ca-pin` with the
  value of `aqmasd tls-fingerprint`), check the server name and require `serverAuth`, so an
  enrolled host cannot impersonate aqmasd and the server leaf can be renewed freely. aqmasd
  refuses its own server certificate as a client identity. Separate CAs would be cleaner and
  are deferred.
- **SSH certificates:** aqmasd signs the requester's **ephemeral** Ed25519 public key (generated
  per request by the CLI, private key never leaves the requesting host) with:
  principals `["<login-user>@<target-hostname>"]`; validity `now-1m .. now+ttl`;
  critical option `source-address` = the requesting host's address as seen on the mTLS
  connection, as a `/32`; extensions `permit-pty`, `permit-port-forwarding` only; key id
  `aqmas:<grant-id>:<requesting-host>:<target>`; serial = grant row id. Target hosts map that
  principal via `AuthorizedPrincipalsFile` (see HOSTS.md). Forgejo targets carry an explicit
  `principal` that must contain `@` (a bare name would double as a Unix login on a host that
  trusts the CA without a principals file). Stock Forgejo's built-in server refuses a
  certificate that carries `source-address` (x/crypto `CheckCert` without
  `SupportedCriticalOptions`), so it must be patched to accept and enforce the option; for a
  server that cannot be patched, the per-target `source_address = false` leaves the option
  out, under an hour's cap, a tap per certificate and a signed `cert_profile` that says so
  (HOSTS.md). The CLI checks each certificate against the CA published at `GET /v1/ssh-ca`.
- **TTLs:** default 30 min, min 1 min, max 8 h for SSH, optionally capped per target. The
  approver can shorten, never lengthen (a longer choice is refused, not clamped, so the signed
  text always equals the choice), and can choose "approve similar requests for 1/4/8 hours"
  (same requesting host + same target + same login user; server cap 24 h), which auto-approves
  matching requests until it expires (shown in the UI, revocable; revoking a grant also
  revokes the standing approval created with it and the one that issued it). A standing
  approval only matches requests from the address the approved request came from (a host's
  stolen client key used elsewhere gets no silent grants), and none is allowed for high-risk
  requests (`high_risk` targets, targets with `source_address = false` whose certificates are
  not bound to the requesting address, root, TTL above 4 h). No other auto-approval in M1. Undecided
  requests expire after 10 min, enrollments after 1 h. A host may have 5 pending requests, and
  120 an hour that wait for the owner (withdrawn ones included);
  enrollments are limited to 20 pending, 3 per source (an IPv4 address or an IPv6 /64; those
  denied or lapsed in the last hour count too). Ctrl-C in `aqmas` cancels the pending
  request (`cancelled`).
- **Certificate reuse:** a cached certificate for (user, host) is reused by any aqmas process
  of the same Unix user on the requesting host while >= 2 min remain: the owner approves access
  for a host, not for one agent session (agents on one host are one trust domain anyway).
- **Revocation in M1:** short TTLs only; revoking a grant in the UI marks it revoked (shown,
  audited) but cannot kill an issued certificate. KRL distribution is a later milestone.
- **Notifications:** ntfy (publish to a configured topic URL with a random topic name): "aqmas:
  <host> wants ssh <user>@<target>" plus the link for new requests and enrollments, and after
  every decision what was applied, with the Ref. Configurable; failure to notify never blocks a
  request. Also **Web Push** to the browsers the owner enabled in Settings →
  Notifications (RFC 8030/8291/8292, standard library only), for every new pending item of
  every kind: [NOTIFICATIONS.md](NOTIFICATIONS.md).
- **Storage:** SQLite (pure Go driver `modernc.org/sqlite`), WAL, at `/var/lib/aqmas/aqmas.db`;
  CA keys under `/var/lib/aqmas/ca/` (mode 600, user `aqmas`). Audit log table, append-only.
- **Runtime on the bastion:** system user `aqmas`, systemd unit with hardening
  (`deploy/bastion/aqmasd.service`); agent API on `:8443` (TLS 1.3, client certs required except
  for enrollment). That is every interface, IPv4 and IPv6, and aqmas does not restrict it:
  keeping the port to the LAN is the operator's step, by binding one address in
  `listen_agent` or by installing `deploy/bastion/aqmas-firewall.nft` with its unit (the
  installer prints the steps and performs none of them). Web UI on `127.0.0.1:8080` (its own cloudflared
  connector → it, running as an unprivileged account of its own:
  `deploy/bastion/cloudflared-aqmas.service`). Web API guards: `X-Aqmas` header, `Origin`/`Sec-Fetch-Site` checks, strict
  CSP, optional Cloudflare Access JWT validation bound to the owner's identity.
- **Toolchain:** Go 1.27 (user-local install at `~/.local/toolchains/go`), web UI in TypeScript built with Bun 1.4.4 into
  static files embedded in the aqmasd binary (`go:embed`). aqmasd is built for linux/arm64;
  the CLI for linux/arm64, linux/amd64 and darwin/arm64.

## Repository layout (contract between parallel workstreams)

```
go.mod                         module github.com/aquarat/agent-quartermaster
internal/api/                  SHARED wire types (owned by the lead; change only by agreement)
cmd/aqmasd/                    server main            (workstream: server)
internal/server/...            server packages         (workstream: server)
cmd/aqmas/                     CLI main               (workstream: client)
internal/client/...            client packages         (workstream: client)
web/                           TS sources, Bun build -> web/dist (workstream: web)
internal/webui/                go:embed of web/dist (`make build` copies it in)
internal/server/cfscope/       M2: Cloudflare scope catalogue, routes, deny-list (workstream: cf-proxy)
internal/server/cfproxy/       M2: Cloudflare proxy, guard rails, snapshots, minter (cf-proxy)
internal/testutil/fakecf/      M2: fake Cloudflare API for tests and interop (client)
deploy/bastion/                aqmasd.service, install.sh, cloudflared unit + config template
deploy/hosts/                  10-aqmas.conf, install-host-trust.sh, forgejo-ca.md
test/interop/                  run.sh (real binaries end to end), owner.ts, softauthn.ts
internal/inspect/              the bastion inspect account's forced command (`aqmasd inspect`)
internal/workload/             workload grants: call signatures, proofs, launcher client, fail-closed checker
docs/                          DESIGN.md, API.md, HOSTS.md, CLOUDFLARE.md, UPDATES.md, BASTION-ACCESS.md
```

Build and test: `make vet test build` (aqmasd linux/arm64; aqmas linux/arm64 and amd64, with
`web/dist` embedded), `cd web && bun test`, `AQMAS_WEB_DIR=$PWD/web go test ./internal/server
-run TestUIFlows` (the UI's own flow code against a real server), `make interop`.

## Open questions

- **Port forwarding:** every certificate carries `permit-port-forwarding` (design decision; it
  is not in the canonical text). A grant can be used as a SOCKS pivot into the target's
  networks; making it a per-target opt-in would need a config key and possibly a canonical
  field.
- **Cached certificates after revoke:** the CLI stops reusing a revoked grant and removes
  its key and certificate from the cache when it learns of the revocation, which is the next
  time it is asked for that target. Until then, and in any copy made before, the certificate
  works until it expires, and a compromised agent on the requesting host can still use it
  (KRL distribution is a later milestone). An unreachable server does not block reuse; a
  server that answers with a certificate the pinned CA does not vouch for does (the CLI
  reports it and uses no cached certificate, although an attacker who can answer can also
  just drop the packets: the point is that the one event that is evidence of interception
  is reported as such).
- **Re-enrolling an expired host** still shows "replaces an existing host" (the old row is only
  expired, not revoked), which is accurate but makes the warning routine every 730 days.
- **Targets with `source_address = false`:** their certificates work from any address, so the
  TTL (at most 3600 s; consider 900) and the tap per certificate are the only controls.
- **Cloudflare zone control** (residual above): milestone 2 moves the token into aqmasd; after
  the M2 cut-over agents can change the zone only through scoped grants the owner approves
  (Workers/DNS/tunnel writes are not auto-approved), which narrows this residual to "an
  approved grant for the zone serving the UI".
- **Forgejo, untested:** whether the principals UI accepts `alice@forgejo` with
  `SSH_AUTHORIZED_PRINCIPALS_ALLOW = anything` (alternative: `email` with an address on the
  owner's account as the principal; it also contains `@`). Test before relying on Forgejo
  grants.
- **One CA for server and client certificates** (EKU split today); separate CAs later.
- **`Requester.ppid`** (client proposal): the parent pid identifies the agent process better
  than aqmas's own pid. Not added; display only either way.
- **`aqmas git-ssh`**: a `GIT_SSH_COMMAND` helper mapping `git@<forgejo host>:2222` to the
  `forgejo` target.
- **No outbound IP filter for aqmasd** (it needs ntfy, the Access certs and the browsers'
  push services); its Web Push client refuses non-public addresses itself.
- **cloudflared as root: answered** (decision `261224-204036-01`). The shipped
  `cloudflared-aqmas.service` runs it as an unprivileged dynamic account that gets its
  configuration and tunnel credentials from systemd. A bastion installed before that keeps
  its old unit until it is changed by hand ([UPDATES.md](UPDATES.md)), and the unit
  cloudflared's own installer writes (`cloudflared.service`) still runs it as root: until
  then, the unit's hardening does not bound a compromise of cloudflared.
