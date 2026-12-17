# Organisations, services and credential sets

**Proposal for owner review · 2026-11-20.** Keep one broker and one approval queue. Give every credential a home, and make that home the first thing the owner sees before signing. The wire contract today is [API.md](API.md); the interfaces below are proposed, not available commands.

> **client-a › PaaS › staging env** · Ref `ABC123`
>
> Release `DATABASE_URL` and `APP_SECRET` (revision 7) to **personal-build**, fleet host, in a child environment. Collect once within 10 minutes. The values will still work after that.
>
> Requester's explanation (unverified): “check the staging migration”.

That card appears **only if the owner already admitted this enrollment to client-a**. Otherwise the request stops at the agent API; it cannot become an approval prompt. On an admitted host the unusual combination is visible without having to infer a client's identity from a directory or a reason.

## What the boundary buys

Design for one compromised agent session or service on one host. Routine work by trustworthy agents should take one command and, when needed, one familiar passkey tap. A fleet host is one trust domain: another process with the same uid, or an agent with local root, can use its mTLS key and observe delivered credentials. `requester.tool`, cwd, user, session and reason are context, never evidence of who or what will run. Separate host enrollments on separate machines are appropriate for mutually distrustful work.

An organisation separates **authorisations**, not bastion processes. The operator, aqmasd, its approval origin and the owner's authenticators remain trusted as in [DESIGN.md](DESIGN.md). An approval origin serving hostile JavaScript can misdescribe what it asks the authenticator to sign; the CLI Ref and applied-action push remain useful independent checks. No agents on the bastion. No new upstream privileges, multi-tenant hosting guarantee, per-process sandbox, organisation audit export, quorum or general policy language in this milestone.

## Where credentials live

| Organisation / service / set | What a grant actually permits |
|---|---|
| `personal/fleet/<target>` | `ssh-ca`: ask the existing SSH user CA for a cert for this target and one permitted login. Sets reference the signer; they do not contain copies of the CA key. |
| `personal/dns-cdn/proxy` | `cloudflare-proxy`: call one account's proxy under a resolved scope. Parent is never delivered. Since decision `261205-093808-01` any organisation may also hold any number of Cloudflare items (`acme/cloudflare/main`), each one token and one account (CLOUDFLARE.md §8.2). |
| `personal/dns-cdn/mint` | `cloudflare-mint`: mint one expiring child using the separate minter parent and a built-in template. Absent/disabled if token mode is off. |
| `client-a/paas/staging-env` | `env-set`: collect all named values of one immutable revision. Use separate sets for staging and production so one approval never releases both. |
| `client-a/releases/firmware-key` | `signer`: ask aqmas to sign named artifacts with a key that stays in the sealed store ([SIGNING.md](SIGNING.md)). The key is never delivered, revealed or exported. |
| `club/drive/officer` | Possible future delegated, short-lived access to a cloud drive. No new credential kind works until server, CLI and UI understand it. |

A **service** identifies the authority that accepts the credentials (one account, installation, fleet CA or application). Sets describe how that authority may be used. Scopes are *inside* a Cloudflare set: no set per zone or per permission. Enrolled requesters are global identities, distinct from SSH targets. Slugs are lowercase ASCII path segments, unique among siblings; reject empty segments, slash, dot segments, aliases and fuzzy matches. Display names may be friendlier. IDs and parentage never change. Archive rather than reparent or recycle an ID or legacy alias. Moving a project means creating a new set, rotating its upstream secrets, and retiring the old set; no grants move with it.

**Approvers are people, not keys.** Map all existing passkeys to one owner principal. Creating an org installs an explicit owner membership atomically. One login, one combined inbox, existing passkey bootstrap/recovery and last-key protection; no org picker before signing. Global owner alone manages catalogues, memberships, host admission, passkeys and enrollments. A membership permits that person to decide and revoke access in that org. Later add people with separate WebAuthn user handles, their own sessions/Access identities, invitations and org-filtered reads *before* accepting a second person. Never make a second passkey a second vote. At challenge and apply resolve the actual signing key and session to the same authorised person; a host in the owner-device class is not an approver.

## Policy: admission first, then duration and approval

Admission allows a host to **ask for every set** in the org. Requests still pass through the org's approval rules. This matters when adding a host to `personal`: if `cf.read` is enabled for policy auto-approval, the host can obtain that access immediately. The admission card must say which accesses will need no further tap, or **none**. Standing approvals never transfer from another enrollment. For a hard boundary on *who can ask*, use separate orgs and check who can administer each admitted host, including by SSH. Access to the account holding its mTLS key is effectively access as that host.

1. Authenticate with the existing pinned-CA mTLS path. Resolve the leaf fingerprint to a live `hosts.id` (not CN), check expiry/revocation and derive the peer address from the connection. Resolve the path/ID in a join restricted to this enrollment's admitted orgs. Reject invisible, missing and mismatched resources alike (404), before returning metadata, counting similar requests, enqueueing, notifying, or considering auto/standing approval. One answer is about the caller itself and not about any resource: a host with no active admission to any organisation gets the code `not_admitted` (still 404) in place of every such `not_found`, so it knows to ask the owner for an admission; a host admitted anywhere gets the uniform `not_found`. Never accept an org, class or host identity asserted by requester metadata.
2. Intersect limits. Effective max = smallest of server/class ceiling, org max, set/target max and kind/scope max. For omitted TTL use the smallest applicable default within that range; refuse an empty range. Clamp agent TTL as today, show the result; the owner's signed choice can only shorten and is **rejected**, not silently corrected, if out of range. Cap standing duration separately. Deny/archive beats any allow. A new `client-a` or `club` starts empty: no hosts, no silent approvals, default 1 h / soft cap 24 h (see Owner decisions). Migrated `personal` retains the existing SSH and per-scope defaults/ceilings.
3. Distinguish **policy auto** (no prompt on each matching request) from **standing** (a signed, expiring exception created on a specific approval). Outside migrated personal, both are off until enabled by a signed owner action for the org and specific set/scope. Policy auto can only narrow the catalogue's eligible proxy scopes (`cf.read`, `cf.cache.purge`); an org cannot invent eligibility. Standing also requires the owner to choose a duration on the card. Match exact org/service/set/revision, current policy version, enrollment, observed address, kind, mode, target + user or scope + canonical params, and TTL ≤ signed max. Recheck high-risk SSH exclusions and current scope rules even on a match. No silent grant of any kind for minted children, `cf.admin` or `cf.read.private`. Env values were on that list until 0.10.0; the owner relaxed it on purpose (2026-11-25): an env or secret approval may carry a "don't ask again" rule up to a per-set limit, described under "As built: secrets, discovery and don't ask again" below. There is still no policy-auto for env values: a rule exists only because the owner chose it on a specific approval. Preserve host-wide pending limits across orgs and the M2 identical-auto-grant cap within a set. Since 0.24.0 (issue #23, decision `261217-120000-01`) policy auto, and an exec template whose approval is auto, lapse after `[ttl] auto_approval_hours` (24 unless set) from the owner's tap that turned them on, or from the upgrade for those already on; then matching requests are cards until the owner renews the setting with a tap (Approvals, "Automatic approvals") or turns it off and on again in the policy. The time limit is kept outside the signed policy (`auto_approvals`), so the policy format is unchanged.
4. **Owner devices** may receive the parallel design's longer SSH/standing ceilings only where org policy allows them. Use server-held, passkey-approved enrollment class; missing class means ordinary fleet. Never add org memberships implicitly, waive high-risk rules, or extend CF/env TTL because of class. Sign class and resulting durations. Class change/replacement invalidates affected pending decisions and rules. An allowed owner laptop with a 30-minute client cap still gets at most 30 minutes.

**As built (0.14.0): hosts may ask.** A host may ask to be admitted to an organisation (`aqmas org request ORG --why ...`) or propose a new one (`aqmas org create ORG --why ...`); `aqmas org ls` lists only what it is admitted to. Admission is still the owner's signed decision: the card offers the ordinary `org_host:admit` for an organisation that exists, one `org_request:create` tap that creates a missing organisation with the policy chosen on the card and admits the host, or a signed deny. There is no existence oracle: the host gets the same pending answer whatever it names (only its own admissions, its own duplicate and its pending cap are refused), and learns whether an organisation exists only from the owner's decision. The owner's Create and admit tap also makes the new organisation's encryption key (0.15.0, sealed stores), and the card chains the Test tap that lets values be stored in it; `aqmas org ls` shows whether an organisation can store values yet (decision `261201-232700-01`).

*Organisation names.* "Hosts may see organisation names" is one broker-wide switch (Settings → Organisations, "Organisations hosts ask for"), **off by default**, changed with a passkey tap. On: every enrolled host with a live, unrevoked certificate, admitted anywhere or not, lists the name and title of every organisation that is not archived (`aqmas org ls`), and nothing else about the ones it is not admitted to. The trade-off is the one of the per-organisation listing switch, one level up: with it off an agent must be told the organisation's name, and a name it cannot list answers exactly like one that does not exist; with it on every host learns that a client's organisation exists and what it is called. Admission stays the boundary either way, and submissions stay uniform: a request about any name gets the same pending answer. Broker-wide rather than per organisation, because the point is to find the organisation to ask for, and an unadmitted host has no organisation from which to see the others. The same record holds the **default policy for proposed organisations**: the policy form of a "Create and admit" card starts from it (else from the Create organisation defaults), so the common case is one tap; what is signed is always the card's own policy. Wire contract: [API.md](API.md#organisation-requests-a-host-asks-for-an-organisation-0140); decision `261201-141827-01`.

Apply these checks at admission, challenge, inside the grant/auto/standing transaction, after waking long-polls, at collection and on **each** proxy or snapshot call. Authorise the exact object for list, lookup, cancel and revoke too; recovery/revoke by the owner remains possible after disabling the resource. Use a shared server-side decision path for legacy and scoped routes. Re-enrolling the same name gets a new host row, ordinary class by default and **zero** admissions. No access until a new signed admission. Removing an admission atomically expires pending work and revokes that host's grants and standing rules in that org; a later re-add cannot revive them. Host revocation/replacement does this across all orgs.

An edit affecting authority (policy, class, set contents, service binding, archive) invalidates stale challenges and pending requests and ends affected standing and active grants. Grant revoke still ends the standing rule it created and the one that issued it. Stop proxy use on the next check; keep child-token deletion jobs until upstream confirms deletion or expiry. A call already forwarded can finish. Issued SSH certs still work until expiry, open SSH sessions can outlive it, and no broker operation recalls a copied env value. Show these consequences on the confirmation.

## Using and maintaining an env set

**Normal path:** `aqmas run client-a/paas/staging-env --why "check migration" -- <command>`. Optional `--ttl`; keep `--why` mandatory for non-interactive use, Ctrl-C cancellation, approve URL, Ref and child exit status. Resolve the qualified path, request the exact revision and delivery mode, wait, collect once over mTLS, then launch the command directly with a private child environment. No shell evaluation, export script, stdout secret, cache or value in argv. Resolve the executable before merging env; reject duplicate keys and collisions with inherited variables rather than silently changing their meaning. Reject process-control names (including loader, shell-startup and aqmas configuration variables); prefer a small explicit inherited environment. This protects against mistakes, not a hostile command. The parent shell's environment stays unchanged.

**File-only tool:** `aqmas env client-a/paas/staging-env --file .env --why "start staging tool"`. A foreground holder materialises the same one-shot release in a random grant directory (0700) on a verified RAM-backed, user-private runtime filesystem; regular file 0600 from creation. Link `.env` to it *only if absent*, with no overwrite/follow of existing files or symlinks. Use a trusted, owner-controlled working directory, pinned directory handles and exclusive creation; refuse unsafe parent paths. Never use the SSH cache fallback, a repo file, ordinary temp, or a user-supplied path as the plaintext target. Refuse file mode where RAM-backed storage cannot be verified; `run` remains available. Restrict file mode to a documented literal dotenv subset that the selected tool can read without expansion; refuse values it cannot round-trip safely. Never tell the user to source the file.

The holder watches grant status and a local monotonic deadline bounded by `not_after`; unlink on expiry, revoke, loss of connectivity, signal or holder exit. Remove the target first, and only the link still pointing to this holder's file. Keep non-secret cleanup metadata for an owner-only runtime reaper on startup/login; a killed holder may leave a readable target until reaped or the RAM mount disappears. Do not promise cleanup at an exact instant after a crash. Exclude the runtime directory and symlink targets from backups, indexers and file watchers. Account for swap/hibernation and core dumps in the host baseline; tmpfs alone does not guarantee bytes never reach persistent storage.

**TTL is a collection deadline, not an upstream expiry.** For `run`, the grant need not kill the child: descendants, logs, process inspection and open file descriptors can retain values. File cleanup is hygiene on a cooperative host. aqmas records who requested which revision, when, why and who authorised release; it cannot audit use at the provider. Prefer proxy grants or issued short-lived credentials. A rotation helper should list exposed revisions, recipient enrollments and outstanding grants, guide changing the value **at the provider**, then stage the replacement and retire the old value. Editing the broker alone does not rotate a database password.

**As built (2026-11-22; Vault tab since 2026-11-23): the Vault.** The **Vault** tab lists every item (env sets, signing keys, the Cloudflare parent credential, the CAs, access rules) with filters by type and by organisation → service and a search over names, paths and key names; an item shows its fields, the hosts that may ask for it and its recent history. **Add item** takes a type, a place and a name and creates a missing organisation, its key and a missing service on the way, one approval each. An env set is a write-only form: type or paste values, or drop a `.env` file and see which keys it adds, replaces and removes, then commit with one passkey tap. Values are encrypted in the browser to a one-time key of the broker and are multi-line capable. The CLI ticket flow below still works. **Reveal** decrypts chosen values in the browser after a fresh passkey tap of its own: never under an approval window or batch, refused while locked, audited by key name, and governed by a per-organisation **Allow reveal** switch (on by default, including for new organisations; turn it off where the owner should not read values back). Signer keys have no reveal. Wire contract: [API.md](API.md#vault-web-form-reveal-and-signer-sets).

**As built (0.10.0): secrets, discovery and don't ask again.**

*Secret.* A credential that is one item (a single API key) is a **secret**: one value and the environment variable it is delivered as, with an optional note and link. Vault → Add item → Secret creates it with its value in one tap. It is stored as a one-key env set with a marker row, so sealing, buckets, revisions, reveal and release are the env set's; `aqmas run PATH -- COMMAND` injects it (`--env NAME` for another variable name), `aqmas checkout` writes `NAME=value`, and `aqmas get PATH` prints the value. The card for `get` says plainly that the value is handed to the requesting process and has left aqmas; the organisation's policy can turn `get` off ("Hosts may ask for a secret's value itself"), which leaves `run`. An env set with exactly one key offers **Convert to secret**.

*Discovery.* "Hosts may list what they can ask for" is a switch in each organisation's policy, **off by default**, changed in the same passkey-signed policy replacement as the durations (so turning it on or off also expires pending work and ends grants and rules in that organisation, as every policy replacement does). On: every host admitted to the organisation can list the paths and titles of its sets, the key names of env sets, the variable names of secrets, signer schemes and its SSH targets with address, port and login users (`aqmas ls`, `aqmas targets`, the MCP listing tools), and since 0.18.0 each item's description (marked untrusted; `aqmas describe PATH --show`; [API.md](API.md#descriptions-on-vault-items-0180)). Values are never listed. Proposing a description needs admission only, like an env proposal. The trade-off is what a compromised agent on an admitted host learns: with listing off it must already know or guess a path, and a path it may not see answers exactly like one that does not exist; with listing on it reads the whole menu of that organisation. Admission stays the boundary for what a host may *ask for* either way, and every request still needs the owner. An organisation with listing off contributes nothing to a host's listing and cannot be told from one that does not exist. Per organisation rather than one global switch: the hiding rules are per organisation, and so is the judgement (an owner's own fleet, yes; a client's organisation, perhaps not).

*Don't ask again.* An agent that needs the same key three times in an afternoon should not cost three taps. On the approval card for an env set or secret release the owner may choose "don't ask again" for 1, 6 or 24 hours, or 3, 7 or 30 days where `[ttl] rule_max_hours` allows them ("just this once" is the default). That creates a standing rule for exactly what was approved: the same enrolled host from the same address, the same set **revision**, the same delivery mode (`run`, `get`, checkout and shell are four different questions), a TTL no longer than the signed one. A new value ends the rule rather than carrying it over: the owner approved a specific value, and replacing a credential is a good moment to be asked once. Each item has a **longest don't ask again** (Off, 1 h, 6 h, 24 h, and 3, 7 or 30 days up to `[ttl] rule_max_hours`; one hour until the owner raises it with a tap, under the item's "More"): the card offers only durations up to it, so a low-risk key can be given a day and a production database password none. The card states the meaning in a sentence ("for the next 6 hours, build-1 gets acme/infra/tailnet-api-key whenever it asks with aqmas run, without asking you"). Rules are listed on Approvals with Revoke, end with the admission, the policy revision, the host and the set's limit, and work only while the set's bucket is open ([BUCKETS.md](BUCKETS.md) §5). Every delivery under a rule is its own once-only collection and its own two audit rows. The rules live beside the env releases they approve (`env_standing`), not in the SSH/Cloudflare `standing` table, whose rows are tied to `requests`, targets and scopes; the semantics, the field name in the signed text (`standing_seconds`) and the life-cycle are the same.

**Keys that sign should not be delivered at all.** Where a signing scheme exists, put the key in a `signer` set and have agents call `aqmas sign` ([SIGNING.md](SIGNING.md)); `aqmas run` with the key in an env set remains for tools that cannot work that way.

**Multi-line values** (PEM keys, certificates, JSON) are stored exactly. `aqmas run` and `aqmas checkout-shell` deliver them unchanged. `aqmas checkout` refuses a set containing one: a literal `.env` file cannot represent it portably, so use `run` or `checkout-shell` for such a set. Since 0.15.0 the broker records, when it seals each value, whether a checkout file can carry it (bare, single-quoted with `--quote`, or not at all), and refuses such a checkout before the owner is asked; for values stored earlier the refusal still comes after the release was approved and collected (API.md, "Checkout files"). Imports accept quoted values that span lines (API.md, "Dotenv import").

**Original proposal: owner writes, never browses plaintext.** Admin pages show org/service/set, key names, revision and last change. No reveal endpoint (superseded above by the owner's 2026-11-22 decision). Start with `aqmas set import PATH --from .env`, `aqmas set put PATH KEY` (hidden prompt or stdin) and `aqmas set unset PATH KEY`; a write-only web form can use the same protocol. Parse bounded UTF-8 literal assignments, no evaluation/interpolation, no duplicate names, NULs or unsupported quoting; fail with a key/line number, not the line. Limit counts, key/value lengths and total bytes. Show whether the proposal adds, replaces or removes each key. Import does not delete the source; after verifying the new set, the owner retires the old encrypted repo file, backups and keys according to their retention policy. Rotate anything previously exposed.

Use a short-lived **edit draft** so `decide` cannot substitute a different value behind identical masked dots. Owner starts the import/edit from a signed-in admin page, receiving a random, short-lived single-use upload ticket for one path, operation and base revision. Submit values from the owner's trusted CLI on the pinned connection (also require an admitted enrolled owner device for CLI uploads); store only the ticket hash, never put it in a URL or argv. Stage encrypted, bounded data, with no effect on the live set; only that web session may challenge it. Expire unused drafts. For an edit, the submitting tool generates a fresh secret 256-bit salt and computes SHA-256 over a versioned length-prefixed encoding of salt, immutable path IDs, base revision and sorted `(operation,key,exact value bytes)` entries. Send salt inside the secret payload; persist it only encrypted. The CLI shows the commitment and Ref for comparison with the card; a web form computes its own expected commitment before submission. No unsalted hash of a guessable secret in the DB, audit or browser history. The confirmation describes the names and changes, not the values; the digest binds bytes, it does not tell the owner they typed the right password. At apply decrypt and recompute, verify base revision and exact manifest, commit the new revision and consume draft atomically.

Bind each draft and upload ticket to the draft ID, session, admission generation and base revision as well as its path. Removing and re-adding the host must not make an old ticket work again. At commit, cancellation or timeout, delete the draft and its wrapped data key from the live catalogue. On superseding a revision, retain the manifest and delivery history but drop the old blob/key when no longer needed for issuer cleanup. This removes the broker's read path. It does not promise forensic erasure: SQLite free pages, WAL segments and earlier backups can retain both ciphertext and wrapped key, recoverable with the corresponding master key.

## Secrets on the bastion
**Superseding proposal:** [Sealed mode and approval UX](SEALED.md) replaces the startup master-key credential and plaintext CA/parent storage below, and specifies offline recovery and org-scoped approval windows.

Today the SQLite store has no bearer values. `setupCloudflare` reads two separate printable tokens at start from systemd `LoadCredential=` or the existing uid/mode-checked file option. M2 persists upstream child IDs, not child values. Keep CA private keys in their existing protected files. For env revisions, drafts and imported CF parents, encrypt **before SQLite** (including its WAL, journals and temp tables). Persist metadata such as names, recipients, reasons and timestamps in clear; treat the database and redacted CF snapshots as sensitive even without keys.

Use a versioned envelope: one random 256-bit data key per immutable secret blob, authenticated encryption (XChaCha20-Poly1305 with a fresh random 192-bit nonce) for the payload and separately for wrapping the data key under the active master key. Bind authenticated associated data to format/purpose, org/service/set IDs, kind, revision and blob role (draft, values, proxy parent or minter parent); on unwrap also bind key ID. Reconstruct these fields from the expected authorised object, not from the ciphertext header alone. Never reuse nonces or share a parent credential between roles. Keep decryption at point of use; no decrypt/list-all diagnostic. Disable body tracing/core dumps, restrict ptrace and swap, clear transient buffers where possible (Go/runtime copies cannot be guaranteed wiped). No values in challenge text, audit, snapshots, pushes, panic messages or example config.

Provision the independent random master key out of band, preferably as a systemd encrypted credential unsealed into `$CREDENTIALS_DIRECTORY` at startup; a separately protected root-only key file delivered by `LoadCredential=` is a simpler fallback. Never place it in SQLite, the repo, environment strings or a DB backup. Never generate a replacement on startup. Missing/wrong key, unknown format or authentication failure locks secret operations and alerts the owner; no plaintext fallback. A DB-only thief gets metadata and ciphertext. A running-process or root compromise gets keys and plaintext and can act as the broker across orgs; envelope encryption and passkeys do not fix that compromise.

Back up a consistent SQLite online backup, config, CA material and any retained snapshot files, encrypted with independent backup credentials. Escrow required master **key versions** separately under owner control, including a portable recovery copy if hardware-sealed. Test restoring and authenticating every live blob in isolation, without minting or serving. Loss of all copies of a master key means recovering values from issuers. For routine master rotation provision both keys, wrap new writes with the new one, rewrap each data key transactionally and resumably, verify inventory and backup restore, then retire the old online key. Keep separate recovery keys for retained backups. Suspected disclosure calls for new upstream values/parents and data keys, review of grants/host and passkey trust, and revocation at issuers; rewrapping cannot protect an old backup already stolen.

At key provisioning, store a small authenticated key-check record bound to the installation and key version. Verify it before accepting even the first post-restart secret write. A locked store still permits signed revocation and queues issuer cleanup; it cannot release secrets or report a child deleted until confirmed.

## Wire contract and approval UI

Keep agent and web listeners separate. Propose `/v2/catalogue` (admitted paths and IDs only), `/v2/requests` (org/service/set IDs, expected revision, existing typed request payload or env delivery mode, TTL, reason, requester), and versioned status/cancel/grant-list views. Use the existing long-poll pattern. Return the resolved path, IDs, kind, revision and validity for CLI comparison; mismatched parents, mode or grant kind fail closed. Add `aqmas sets [ORG]`, scoped `status`/`list` and an explicit `--service ORG/SERVICE` for CF tools. Never infer an org from cwd. Keep global enrollment, login and update distribution global.

Env status and list endpoints return metadata **only**. `POST /v2/grants/{id}/collect` is the sole env release path: live issuing host ID and same peer address, current admissions/policy, matching active grant/revision/mode, before expiry. Atomically mark consumed and audit release before returning names/values once with `Cache-Control: no-store`. Simultaneous calls cannot both win; lost response requires a fresh approval. CLI verifies exact grant ID, manifest and revision before use. Browser decision responses and host `status --json` must never serialize that response type. Do not copy the M2 child-token cache/print options for env sets.

Give each CF service a catalogue, proxy base path, proxy/minter credential handles, resource map, protected-host rules and snapshot namespace. Select the service *before* selecting a grant or injecting a token. Reject mixed-service grant lists, scope hints and synthetic account responses outside the service. Filter shim refresh, implicit read requests, grant reuse, account discovery and token caches by service. Scope snapshot lists, IDs, sensitive-scope checks and pruning by service and original host **ID**, not merely host name; preserve M2 redaction, private-scope restrictions and same-host visibility. Scope in-memory tunnel versions, permission caches and child deletion/reconciliation by service/issuer too. Do not delete a token in another service because its name looks orphaned. A dedicated upstream account per organisation, with provider-limited parents, is **recommended** (decision `261205-093808-01` item 2): a broad parent, including for account-wide list or admin calls, cannot provide a narrower org boundary merely by renaming it.

*As built (decision `261205-093808-01`):* the "service" of these checks is the Cloudflare **item** (one set, one token, one account), in any organisation. Each item has its own catalogue, proxy instance (token from its own bucket, its account, its names), snapshot directory (`cf-snapshots/sets/<set id>/`), tunnel versions and cf.admin zone checks; the proxy selects the item from the offered grants before anything else and refuses a grant list that spans items (`mixed_items`); synthetic answers name the item's account; the CLI filters shim refresh, implicit reads, grant reuse and its token cache by item. The same Cloudflare account may back items in several organisations: their organisations' vaults stay independent (paths, names, grants), but the account's guard rails are one shared setting of the account, rewritten in every item's CA-signed chain at once and ending every item's grants there, and every card of a shared account says so. Child tokens stay the personal item's only, so no orphan sweep can reach another item's tokens.

**Canonical v2.** Extend the Go builder/parser and TS verifier together. Retain [API.md's challenge rules](API.md#approval-challenge-the-security-boundary): flat, sorted UTF-8 JSON with exact scalar keys, SHA-256 challenge, fresh nonce, two-minute single-use challenge bound to session, endpoint, verb and object; WebAuthn user verification, origin/RP checks. Dispatch on `(v,object,action,kind)`; unknown kind, missing/extra key, duplicate or noncanonical byte encoding is an error. No negotiated downgrade of a scoped decision to v1. A stale page must refuse and reload.

| Actions | What the signature binds, beyond `v,object,action,id,issued_at,nonce` |
|---|---|
| `request` approve/deny, `grant`/`standing` revoke | Full org/service/set IDs and signed slugs/titles, resource and policy revisions, kind, enrolled host ID/name/class and observed address; retain **all** applicable SSH or CF fields and TTL/standing semantics from API.md §§2, 5.4. Env adds revision, sorted key manifest and delivery (`process` or `file`). |
| SSH and CF access details | Pin the resolved authority, not just a name: SSH CA/key fingerprint, target address/port, pinned host-key fingerprint (or explicit missing pin), effective principal and cert profile; CF account ID, resolved resource IDs, scope/params/mode, template permissions/resources and IP condition for mint. A change of the configuration behind them is held back until the owner reviews it and starts the affected sets on a new revision (see [Configuration changes](#configuration-changes)). |
| `organisation`, `service`, `credential_set` create/edit/archive | Parent IDs and labels to the applicable depth, allocated object ID even for create, expected old revision (0 for create), old/new slugs/titles, kind, full typed public configuration diff, resulting revision. Org creation includes initial owner and policy. Secret-bearing edits additionally sign draft ID, edit commitment and sorted key operation manifest. No unspecified side effects or untyped JSON patch. |
| `org_policy` replace; `org_host` admit/remove | Org ID and signed label, expected policy revision, old/new defaults, maxima, standing limits and exact set/scope/mode selections changed. Admission/removal signs exact host row ID, cert fingerprint, name, class, admission generation and old/new membership. For admit, sign the resulting auto-approved set IDs, scopes, parameter restrictions, modes and effective TTL ceilings (empty list if none). Recompute at apply; changed policy or catalogue means fresh review. No wildcard host names. |
| Future `org_approver` add/remove; host class | Org ID/label, person ID/display identity, exact role and previous/new membership revision. Keep owner membership protected. Enrollment/class actions remain global, explicitly signing class, CSR/enrollment identity and replacement identity; do not bundle implicit org access with enrollment. |
| `migration` activate | Personal org/owner IDs, source schema and config fingerprint, selected host IDs/fingerprints, exact mappings, policies/auto rules and retirement of outstanding authority. Sign one bounded plan; refuse oversize plans in the first release. No activation by a bare config flag. |

Lists/manifests above are scalar strings with a specified per-action encoding: sorted restricted identifiers for names, otherwise canonical typed records encoded as a string (fixed field set and byte order; parse and reserialize in both languages). Before shipping each action publish its exact schema and positive/negative vectors in API.md. The UI checks the entire card and choices against the parsed canonical, checks its hash against the options, then renders **from those signed fields**: org first, destination and requesting host distinct, visible IDs/Ref, duration, risk, mode and standing/auto consequences. Decode structured fields into human-readable rows; never ask the owner to approve an opaque config hash. Keep escaping/bidi isolation and independent CF scope descriptions, including where minting is broader than proxying. Reason and command are untrusted context; neither restricts use.

Use session-protected `/api/ui/` read views and the existing `challenge` → `decide` pattern for admin changes. Never accept replacement values/config at decide. Reparse stored canonical, compare all immutable bindings, signing identity, membership and current versions, then apply exactly once in an immediate transaction with append-only audit. Stale (rename, rotation, concurrent revoke or config change) → 409, require fresh review. Auto decisions reference the exact signed policy/rule; collection is execution of a grant, not another owner decision. Push the applied org/path, action, duration and Ref to the owner; never send key values or free-form reasons. Add admin pages for org policy/admissions, services and sets/revisions, and a server-side org filter for Activity (including a separate global/legacy view). Keep counts, recent-similar queries, notification recipients and future approver views within authorised orgs; a client-side filter is not access control.

## Cutover and delivery order

### Inventory preview in this branch

`aqmasd -config CONFIG organisations-plan BACKUP` prints the proposed personal catalogue as JSON.
Use a **standalone SQLite online backup** from v0.1.1 (schema 5), a matching validated config,
and the installation's CA files. Run as the broker user. For example, in a private backup directory:

```sh
umask 077
sqlite3 -readonly /var/lib/aqmas/aqmas.db ".backup 'before-organisations.sqlite'"
aqmasd -config /etc/aqmas/config.toml organisations-plan before-organisations.sqlite > personal-plan.json
```

Keep the DB backup and plan private. Compare the enrollment IDs, classes and fingerprints (not
just host names), SSH target bindings, named Cloudflare resources and which proxy scopes can be
auto-approved. Check outstanding certificate expiries and resolve child-token provenance against
the original issuer's records. An old grant ID, target name or scope alone proves no current
service binding. Plans larger than 128 KiB (compact JSON) or 512 rows in any inventory are refused.
The preview changes neither the backup nor the running catalogue. Re-run it after configuration,
enrollment or grant changes.

**From the approval page:** **Settings → Setup → Switch to organisations** ([SETUP.md](SETUP.md))
performs the supervised activation below with one approval plus the activation signature:
backup, fenced review mode, restart, and a restore of the backup if the broker is unhealthy
afterwards.

**Supervised activation:** Disable the automatic updater and prevent service-manager restarts for
the maintenance window. Stop the broker, drain traffic, and wait for the old process (including
mints, proxy calls and sweepers) to exit. Keep the old binary, signed-in owner's passkeys, config,
both CAs, credential files and retained snapshot directories with the installation's recovery
materials. Reconcile any live child IDs with the original issuer; an orphan name is not proof.
Run `aqmasd -config CONFIG organisations-cutover` as the broker user with its normal RP origin
and listeners. This mode holds the data-directory lock and both ports, fences the agent API,
runs no sweeper or update poller, and saves a private consistent `pre-organisations-*/aqmas.db`.
Copy that recovery point to independently encrypted backup storage and compare its SHA-256 to
the logged digest. Do not change config, keys or host records during review.

Sign in at the normal approval origin, open **Settings → Setup**, review the full personal plan and recovery
digest, then activate with a passkey. A changed host inventory, elapsed validity boundary, or
changed recovery file invalidates the review: restart maintenance and review the new point.
The backfill, retirement, activation marker, audit and version 6 commit together. Stop maintenance
and restart `serve`; check the personal catalogue with an admitted host before re-enabling updates.
Before activation an aborted run leaves schema 5 usable. After activation fix forward unless it
is proven safe to restore the matching recovery point (never lower `user_version` by hand).

Old CF snapshots stay owner-only. New snapshots have a dedicated service directory and are
identified by the writer's enrollment row. **All current M2 child-token templates are disabled
at cutover:** none enforces the complete resource and write restrictions independently of the
proxy. Zone DNS tokens, for example, cannot enforce the DNS guard rails; account Worker tokens
cannot enforce a script name. The plan lists the affected templates. Use proxy mode instead.
No minter is opened and no legacy child is deleted by an unverified parent. Issued children
can continue to work until provider expiry; verify/revoke them with the original issuing parent.

**After activation:** Use **Settings → Organisations** to create an organisation, list its
services and sets, edit grant/standing policy, and admit or remove a specific enrollment.
An admission previews which accesses need no additional owner tap, or **none**. New
organisations have no hosts. New application services and credential sets contain only
public metadata. Env import and delivery are deferred until the separately designed
passkey-unlocked sealed store exists. Current aqmasd still loads the CA files and CF
proxy credential on startup; these phases do not provide a sealed or locked state.

### Configuration changes

The cut-over pins a fingerprint of the public configuration (`personal_cutover.config_sha256`:
the CA pins, `public_base_url`, `[ttl]`, every `[[targets]]` entry, `[cloudflare]` and its
effective scopes). A broker whose file no longer matches the pin **starts and holds back what
changed** instead of refusing (decision `261130-112000-01-config-review-held-parts.md`):

| What changed | Held back until the owner approves |
|---|---|
| a `[[targets]]` entry added, removed or changed (any key) | that target: no request, approval or certificate (none already signed either), not listed, not in approval windows; denying and revoking still work |
| `[ttl]` | nothing is held: the pinned `[ttl]` stays in use everywhere (grant limits, expiries, the bastion's caps); after the re-pin SSH and Cloudflare wait for the restart that applies the new values |
| `[cloudflare]` or its effective scopes | Cloudflare (not set up; a reviewed change serves after the next restart). Its items cannot be decided one by one meanwhile: the re-pin ends them, revoking the host ends its grants |
| the pinned configuration cannot be read back with its own fingerprint, or the shown changes do not reproduce the new fingerprint | everything the fingerprint covers; an incomplete difference cannot be approved (restore the file) |
| the SSH CA or internal CA pin, `public_base_url` | not reviewable: the broker refuses to start, as before |

Env sets, secrets, signers, SSH keys, the bastion, enrollment and passkeys are not covered by
the fingerprint and keep working. Seal import, the bucket migration, a format-1 sealed store and
recovery still refuse a mismatching configuration. An agent asking for something held gets HTTP
409 `config_review` (CLI exit 3); asking again does not help. A host with no admission hears the
uniform `not_found`/`not_admitted` instead.

**Settings → Configuration** shows the difference key by key (TOML key, pinned value,
value in the file; a key a newer broker adds, such as a target's `source_address`, appears like
any other; an added target's `false` and `0` values and an unpinned `host_key` are shown, with a
warning for the host key and for names with look-alike characters), what is held, what
approving does to the catalogue and both fingerprints. The broker checks that the pinned
configuration plus exactly the shown changes gives the new fingerprint. **One
passkey tap over exactly that text** re-pins (API.md "Configuration change review"; never a
window, batch or auto-approval): `config_sha256` moves to the new fingerprint; a removed target's
set is archived (and dropped from saved approval-window policies), an added one is created (or
its archived set restored, with the default policy: the set ID is derived from the name), a
changed one gets a new set revision, and requests, grants and auto-approvals bound to the old
revisions end. The sets of removed targets and of targets whose own entry changed are also
removed from every command template (`docs/EXEC.md` §7) as a new template revision, a template
left without targets is deleted, and the signed review lists them (`command_templates`); a
`[ttl]`-only change keeps the templates. Add a template back with a signed change.
A changed target whose high-risk or `source_address = false` status changed gets its policy
row's standing flag derived again, as an added set's. The fleet service keeps its revision, so
unchanged targets keep their approvals.
Each re-pin is audited, pushed and appended to `config_repins`, **signed by the SSH CA** (the tap
opens it for an instant on a sealed broker) with the owner's assertion kept for forensics; at
start every row must verify against the SSH CA key or the broker refuses to start, so a database
writer without the CA cannot move the pin. A sealed store's activation manifest may name any pin
of that history. Settings shows the pin, how many re-pins there were and the last one. A
configuration file changed again since the start, or a pin that moved meanwhile (another tab), is
a 409 conflict: restart and review again.

**A Cloudflare configuration made on the approval page** (CLOUDFLARE.md §8.1, decision
`261203-141315-01`) is a `[cloudflare]` section with `Source = "web"` that lives in the pin
itself: when the file has no enabled `[cloudflare]`, the broker serves the pinned web section,
so the file and the pin still agree. Each web change (setup, configure, Replace with another
account, removal) is a re-pin by its own tap over the same `Diff` the Settings card shows,
with the same effects (the set's requests, grants and rules end) and, in addition, the end of
open approval windows that include Cloudflare. It is refused while a file change waits here.
An enabled `[cloudflare]` in the file wins: its review shows the web section being replaced.
Every re-pin also writes the pin's head to `<data_dir>/config-pin.head`; a pin found behind it at
start (newest re-pins deleted, or an older database restored without the data directory) holds
Cloudflare until the owner confirms its configuration in the Vault (decision `261203-151653-01`;
it does not stop a writer who can also rewrite that file). A re-pin approved here meanwhile is
applied but neither moves that file nor clears the hold.

**Discarding** a change is restoring the reviewed file and restarting aqmasd: the broker never
edits its own configuration. The owner's procedure is in [SETUP.md](SETUP.md#changing-the-configuration).

### Delivery sequence

1. **Inventory and dry run, personal only.** Append migrations after the current `PRAGMA user_version` 4 (coordinate numbering with owner-device work). Generate a repeatable plan from a consistent backup and validated config: one personal org, one owner, live enrollment IDs admitted to personal only, `[[targets]]` → fleet sets, optional `[cloudflare]` → one service and its mode sets. Carry principal, users, host key, TTL/risk and all scope narrowing, named-ID bindings, IP conditions, deny/guard rules and snapshot settings forward. Disabled features stay disabled. Retain the SSH CA, global principal uniqueness, client TLS pins, enrollment certificates, RP ID and passkey handles. No [host trust](HOSTS.md) change.
2. **Review then activate.** Stage schema and catalogue metadata without issuing new authority. Keep personal-only legacy operation until cutover. Before signing the final plan, pause mutations, fence and drain polls, mints, proxy calls and sweepers, and make a consistent recovery point. Recheck source versions and host inventory in the activation transaction; abort on drift. Initially leave CF parents behind fixed personal service handles using the existing loader. Pin the public config revision; changed role mappings, account or policy require signed review, never an unsigned live override. Operational settings like listeners stay in config.
3. **Backfill and close old authority.** Preserve IDs, SSH serials and sequence high-water mark, validity and deletion records. The historic CF rows have no issuer/account ID; current config and a matching scope are not proof of origin. Use verified issuer inventory or operator records, and verify reused SSH target names too. Keep ambiguous records owner-only, inert and unassigned; report unresolved children through expiry, don't try another minter. Expire pending requests and v1 action challenges; revoke legacy standing approvals and active broker grants. Report delivered certs outstanding until expiry and reconcile verified children with the original minter. Index old snapshots only when service and original enrollment are proven from grant history; otherwise archive owner-only. Don't rewrite append-only audit rows: attribute legacy events via verified object-ID joins or show separately. An audited atomic activation marker selects the new path on restart.
4. **Compatibility gate.** `/v1/requests`, polls, lists, CF paths/catalogue/snapshots and `/v1/ssh-ca` resolve *only* immutable migrated personal aliases. Require route namespace, active admission and enrollment ID in store lookups **before constructing status or minting**, including when the host is admitted to both orgs. An old CLI uses personal SSH/CF without changes; unknown aliases fail. Qualified paths on a v1-only server get “upgrade required”, never a stripped request. Namespace new SSH/CF caches by server pin, enrollment, org/service/set ID, revision and target/scope. Ignore unscoped caches in v2; no offline reuse for scoped access. Old clients can still reuse unexpired personal SSH certs offline. [UPDATES.md](UPDATES.md) is separate; don't require simultaneous agent upgrades.
5. **First useful addition:** pilot one client env set (`run`, trusted CLI import, rotate, revoke). Gate on Go/TS canonical interop, pre-M2 and current DB fixtures, wrong-key restore, interrupted rewrap, and two-org tests with identical names. Exercise stale signatures, remove/re-add, dual-admitted host on v1, parallel collection and mixed grant headers (same failure for foreign and unknown IDs). Check logs/WAL/output with sentinel values. Add RAM-file delivery only after platform cleanup tests. Move CF parents into encrypted storage in a **separate** signed cutover: stage the existing loader's bytes as role-specific blobs, bind commitments, verify reader and restore, switch references, retire old sources and rotate upstream. No second CF account until service scoping and cleanup are tested.
6. **Later kinds.** A git host, project-management service or drive can add `http-proxy` sets with fixed upstream origin, header slot, allowed routes/methods and redaction; prohibit arbitrary URLs, redirects and caller-supplied auth headers. An `oauth` set pins issuer, client, audience, subject, scopes and token lifetime; keep refresh credentials encrypted on the bastion and return only scoped short-lived access (or proxy it). Each needs typed canonical fields, independent UI descriptions, provider-specific revocation and safe delivery tests. Defer delegation, additional signers and audit export until needed.

**Release gate for minting.** Record an issuer-bound mint intent before the upstream call. On completion record the upstream ID and recheck live admission, service revision, grant and deadline before returning a value. Withhold on failure and queue deletion; reconcile a crash between mint and ID recording using the exact intent and issuer. Disable mint entirely if a required restriction is enforced only by the proxy (for example, limiting D1 access to one database). A warning cannot narrow an upstream token.

**Rotating the minter.** Each deletion job records the issuing parent credential version and provider identity alongside the child ID. A matching Cloudflare account ID does not prove a replacement minter sees the same user's tokens. Drain outstanding jobs with the original parent before retirement, or verify the successor can see and manage those specific children. A 404 from an unverified successor is not proof of revocation. If the original parent was lost, report unresolved children and their provider expiry rather than marking deletion successful.

**First-import prerequisite.** The CLI pilot depends on signed owner-device enrollment. In order: create the empty org, sign admission for the owner's upload device, create the service and empty set, then import and sign revision 1. Admit a workload host separately if it needs to request the set. If owner-device classification is not available yet, postpone CLI import; do not substitute a caller-supplied class or admit every fleet host.

**Rollback.** Restore an older binary only with its matching pre-activation recovery point and proof no intervening authority changes are lost. Otherwise fix forward. On disaster recovery reconcile issuer tokens, host revocations, passkeys and rotated secrets in isolation; expire sessions/challenges/rules/grants and review admissions before reopening. Preserve post-backup audit separately. Never serve a stale allow-list.

## Owner decisions (2026-11-20)

**Cloudflare duration clarification (2026-11-21):** Migration preserves every
existing limit. A signed policy can explicitly relax an ordinary **proxy**
scope's duration, including offering indefinite as a separate choice. An
explicitly configured per-scope ceiling always wins. `cf.admin` can never
exceed one hour; `cf.read.private` can never exceed two hours. Neither can be
indefinite. Indefinite access is expected to be rare: it is never the default
and must not result from a policy-auto or standing match.

1. **Durations are per-organisation policy, edited under Settings → Organisations and policies** (passkey-signed), for each
   organisation and optionally per service/set: a default, a **soft cap** and whether
   **indefinite** is offered. Starting values for a new organisation: default **1 hour**, soft cap
   **24 hours**, indefinite available but never preselected. Choosing a duration above the soft cap
   is marked on the card and in the canonical ("beyond soft cap"); choosing indefinite needs a
   separate explicit selection and is shown prominently on the card, in the activity log and in
   the active-access list. Standing approvals are configured the same way (default, soft cap,
   indefinite allowed or not). This replaces the earlier 10 min / 30 min proposal.
   **Standing since issue #23:** a 24-hour ceiling for every kind was decided on 2026-12-15
   (`decisions/261215-150000-01-dont-ask-again-24h.md`) and reversed by the owner on
   2026-12-17 (`decisions/261217-120000-01-dont-ask-again-owner-answers.md`): owner devices keep
   their longer rules (`owner_max_standing_hours`, 720 hours by default), Cloudflare rules may
   be "until revoked" where the policy's `standing_indefinite` says so (a new organisation
   starts with it off), and the kinds without a limit of their own have `[ttl]
   rule_max_hours` (24 hours unless set; since the release after 0.24.0 every one of those kinds
   follows it above 24 hours too, decision `261217-163555-01`). Policy auto-approvals (policy
   auto, above) lapse after `[ttl] auto_approval_hours` (24 unless set) until the owner renews
   them with a tap.
   - What "indefinite" means per kind: proxied grants (e.g. Cloudflare) and env-set grants stay
     active until revoked, and the broker checks them on every use, so revocation works. **SSH
     certificates cannot be recalled once issued**, so indefinite SSH certificates require a
     revocation mechanism first: a KRL (OpenSSH key revocation list) published by aqmasd and
     installed by every trusting host (`RevokedKeys`), refreshed on a timer, with hosts refusing
     certificates when the KRL is stale. Until that ships, SSH durations above the soft cap are
     capped at the soft cap, and indefinite is not offered for SSH. Owner devices with mosh rarely
     need it: an open session outlives its certificate anyway.
2. **No host gets de facto unfettered access to any organisation, including the owner's own.**
   Every organisation requires explicit, signed admission per enrolled host, and every request
   still needs approval except scopes the owner explicitly marks as policy-auto for that
   organisation. Migration admits the currently enrolled hosts to the owner's organisation only;
   their requests keep needing approval as today. Client and club organisations start with no
   admitted hosts.
3. **Env-set delivery commands** (CLI-first):
   - `aqmas run <org>/<service>/<set> [--ttl] --why "..." -- <command>`: values only in the child
     process environment (as designed above).
   - `aqmas checkout <set> [--file .env]` (alias `co`): materialise the RAM-backed `.env` (as in
     the file-only design above) and return; `aqmas checkin <set>` (alias `ci`) removes it and ends
     the grant early. `checkin` is also what the holder does at expiry.
   - `aqmas checkout-shell <set>` (alias `cos`) and `aqmas checkin-shell <set>` (alias `cis`):
     print `export`/`unset` statements for the current shell, used as
     `eval "$(aqmas cos client-a/paas/staging-env --why ...)"`. This deliberately relaxes the
     "no export script" rule above for the owner's convenience, so it comes with guards: refuse to
     print when stdout is a terminal (only into `eval`/a pipe), shell-quote every value safely,
     refuse names that would change shell or loader behaviour (`PATH`, `LD_*`, `BASH_ENV`,
     `PROMPT_COMMAND`, ...), record that a shell-mode release happened, and remind that every
     command started from that shell inherits the values until `cis` runs (and that they remain
     readable to the same user via `/proc` while set).
4. **Recovery and rotation:** the owner holds the offline recovery copy of the master key. No
   rotation-rehearsal tooling for now: upstream rotation is a blanket replacement of a set with
   newly supplied values (the client supplies them), or a custom process for the club's systems.
   aqmas only needs `aqmas set import` to replace a set wholesale and to record which revisions
   were released to whom.
5. **Approvers:** the structure supports several approvers per organisation; the owner is the only
   approver for the foreseeable future. **No per-organisation audit export for now.**

## Appendix: SQLite sketch

Logical columns, not DDL. Keep STRICT tables, foreign keys, WAL, UTC Unix milliseconds and immediate transactions. Opaque IDs externally; retain numeric `hosts.id` and grant serials internally. Make parent+child tuples unique for composite FKs; do not store independently writable org IDs beside a set ID. Reject invalid kind/role combinations in both store constraints and handlers.

| Relation | Key columns and constraints |
|---|---|
| `people`, `org_approvers` | Person ID, unique WebAuthn handle, owner flag (one); `passkeys.person_id` FK. Membership PK `(org_id,person_id)`, role, revision. Session continues to reference login passkey. |
| `organisations`, `org_hosts` | Org ID, unique slug, title, policy revision, archived. Admission PK `(org_id,host_id)` → exact enrollment-backed `hosts` row, active flag and monotonic generation retained across removal. Sign expected generation on admit/remove; bind it in scoped actions and tickets. No inheritance by replacement. |
| `org_policies`, `org_rules` | `(org_id,revision)` immutable defaults/max per use and standing ceiling; eligible `(org_id,revision,set_id,scope,mode,auto_allowed,standing_allowed)` entries. No rule means no silent access. |
| `services`, `credential_sets` | Service ID, org FK, slug/title, provider type and immutable config revision; set ID, service FK, slug/title, kind, current revision, archived. Unique `(parent_id,slug)` at each level. Provider config revisions contain public bindings and role-specific secret references only. |
| `set_revisions`, `secret_blobs`, `edit_drafts` | `(set_id,rev)` immutable manifest, service revision, optional encrypted payload reference. Blob: role, format/key ID, wrapped key and wrap nonce, ciphertext/tag and nonce. Draft: session, exact parent IDs, base rev, ticket hash, manifest/commitment, blob, expiry and consumed marker. Retire old plaintext capability; keep revision metadata for audit, not indefinite decryptable history. |
| `requests`, `grants`, `standing` | Add bound set revision, policy revision and service revision; derive org from immutable ancestry or enforce consistency by composite FK. Retain host FK, peer, typed M1/M2 fields, `grants.request_id` unique, `standing.source_request_id`, `requests.standing_id`. Env adds delivery mode and `consumed_at`; CF deletion work includes issuer/service binding. Index live lookups by host + set + exact match fields. |
| `audit`, snapshot index | New audit rows carry nullable org/service/set IDs, revision, host/person and signing key ID or signed rule reference, action, request/grant Ref and time. Link reason via request ID; warn never to include secrets there. Snapshot metadata links service, original grant and enrollment; no parent tokens or env payloads. Keep global security events global and retain audit update/delete prohibitions. |
