# LLM vetting, Phase 1: shadow votes

**As built · 2026-11-30.** The owner's decisions:
[`decisions/261130-123802-01-llm-vetting-phase-1.md`](decisions/261130-123802-01-llm-vetting-phase-1.md)
and [`decisions/261130-124950-01-llm-vetting-confirmations.md`](decisions/261130-124950-01-llm-vetting-confirmations.md).
The reasoning, including what is deliberately *not* proposed (models approving opaque grants),
is the study [`research/LLM-VETTING.md`](research/LLM-VETTING.md). Wire contract and
configuration: [API.md](API.md#llm-vetting-shadow-mode). Go types: `internal/vetapi`.

Phase 1 in one paragraph: when the owner has set `[vetting] socket` (vetting is off without
it), for every request a host makes (every kind in §3; GitHub requests and proxied GitHub calls
are not wired yet, see `decisions/261130-143600-01-release-github-integration.md`), the broker
hands a structured description of it to a separate vetting service on the bastion. That service asks three vetters
(Anthropic, OpenAI, and a local model on the owner's LAN) for a risk verdict with two prompts
each, and logs the exact input and every exact request and response. Later, the owner's own
decision is attached as a label. The **Shadow votes** page shows how often the models agree with
the owner and with each other, per kind and per model; a replay runs stored inputs again against
other models, prompts or settings. **Nothing in Phase 1 can delay, change or inform a decision**:
no vote is shown on a card, no code that decides reads a vote, and the vetting service has no
way to write to the broker.

The owner's goal for later phases is "both, request-dependent": fewer taps for lower-risk kinds,
an extra check (tripwire) for higher-risk kinds. Phase 1 produces the data to decide, per kind,
which of the two (if either) the models are good enough for. Every later phase is its own
decision.

## 1. Placement and keys

### Where the vetting service runs

On the bastion, as its own service and Unix user: **`aqmasd vet serve`** run by
`aqmas-vet.service` as user `aqmas-vet` ([`deploy/bastion/aqmas-vet.service`](../deploy/bastion/aqmas-vet.service)).
It is a command of the `aqmasd` binary, not a second binary, so the release and update machinery
keeps shipping and verifying one broker binary; the broker's serving code never calls into the
vetting code (`internal/vet`), and the vetting code never touches the broker's store.

| Option | Against the threat model |
|---|---|
| Inside the broker process | The broker holds open buckets (SSH CA, env values). Provider keys, three HTTP clients and parsers of model output in that process widen what a bug or a hostile response can reach. **No.** |
| On a fleet host | Agents have root on fleet hosts by design. An agent there could read the log (client organisations' paths and names), steal or spend the provider keys and forge votes. In shadow mode forged votes "only" distort the data, but later phases are decided from that data, and a later fast path whose vetter an agent controls is approvable by that agent. **No.** |
| On the local model's inference host | The same if agents can work there; and the broker would ship metadata off the bastion for every vote. **No** for the service; that host only answers the local vetter's model calls. |
| **On the bastion, its own user** | The bastion runs almost nothing and agents do not work there. The cost is one more small service with egress. A compromise of the `aqmas-vet` user (not of the broker) can read the metadata it sends to providers anyway, spend the keys and forge or suppress votes; in Phase 1 that distorts data and nothing else. For a later fast path the vetter is inside the broker's trust boundary already (root on the bastion is game over), so its placement need not change. **Built.** |

* **The sockets come from systemd** (socket activation; decision
  [`261130-225906-01`](decisions/261130-225906-01-vetting-socket-activation-and-security-review.md)).
  `aqmas-vet.socket` makes `/run/aqmas-vet/vet.sock` owned by root with the **broker**
  account's primary group (`aqmas`, looked up), mode 0660; `aqmas-vet-operator.socket` makes
  `/run/aqmas-vet/operator.sock`, the service's user only, for the `aqmasd vet` operator commands.
  `aqmas-vet.service` takes both over from systemd (`Sockets=`, `LISTEN_FDS`). `aqmasd.service`
  runs with `PrivateUsers=yes`; on systemd 259 (Fedora 44) it was verified (decision
  [`261130-231949-01`](decisions/261130-231949-01-vetting-re-review-fixes.md)) that such a service
  whose primary group owns a root:group 0660 socket-activated socket connects to it, that a
  service outside the group is refused, that a supplementary group would also have worked under
  `PrivateUsers=yes` (the group shows as 65534 inside, access is granted), and that
  `RemoveOnStop=yes` removes the socket but leaves its directory. Socket activation is kept
  because systemd (root) creates the socket: neither account joins the other's group, the broker
  gets no drop-in, and `aqmas-vet` cannot change the socket's owner or mode. An earlier,
  unreleased design put `aqmas-vet` in the broker's group as a fallback; that exposed the
  broker's group-readable secrets and its maintenance spool to an internet-facing service and was
  dropped before any release. Anyone who installed it by hand from those commits should run "Set
  up LLM vetting" again (it takes the account out of the group) and rotate what is root:aqmas
  0440 under `/etc/aqmas` (release-reading tokens, deploy key). On top of the mode, every connection's peer credentials (`SO_PEERCRED`) must be the
  broker's user or the service's own (for the operator commands); anything else is closed. The
  service refuses to run as root. Keep `aqmas-vet.service` without `PrivateUsers=`: inside one,
  the broker's uid would appear as `nobody` to `SO_PEERCRED` and every connection would be
  refused.
* **Set up from the page.** Settings → Shadow votes → **Set up LLM vetting** is a Setup task of the
  maintenance runner ([SETUP.md](SETUP.md); decision
  [`261130-222608-02`](decisions/261130-222608-02-vetting-setup-from-the-web-ui.md)): it creates
  the account (in no group but its own), writes `/etc/aqmas-vet` (configuration generated from the
  settings you sign, keys sealed to the runner in your browser), installs the service and its two
  socket units, sets `[vetting] socket`, restarts the broker, and **checks that the broker really
  reaches the socket**, from the broker's own record (a first failed try is tolerated; the broker
  tries again every minute). If it does not, the task fails and says what the broker recorded; it
  changes nothing in response. An installation of the earlier design (a broker drop-in,
  `aqmas-vet` in the broker's group) is converged. **Remove LLM vetting** undoes it, and run again
  finishes an interrupted removal or deletes votes kept earlier. Running the setup again changes
  the settings; it owns the configuration file and the units.
* **Choosing the model** (decision
  [`261201-100000-04`](decisions/261201-100000-04-vetting-model-list.md)). Once a vetter's key is
  stored on the bastion, the form's Model field is a choice among the models that key can use,
  newest first ("Display name (id)"), preselecting the installed model, with "Other…" for a
  typed ID. The broker asks the vetting service (`GET /api/ui/vetting/models?provider=…`, a
  read-only session route, no passkey); the service fetches the list with the key it holds,
  through the same egress proxy, timeouts and (for the local server) certificate pin as its
  calls: Anthropic's `GET /v1/models` page by page (with each model's effort levels, so the
  Effort select offers only those the model takes), OpenAI's `GET /v1/models` (embedding,
  speech, image and moderation models left out), llama-server's `GET /v1/models`. There is no
  list on the ChatGPT plan, before the key is stored (first setup: type the ID, and run the setup
  again to choose from the list), or from an older vetting service; the field then stays a text
  field and says why. Lists are bounded (pages, models, bytes) and kept ten minutes; the key is
  never in an answer or a log line.
* **By hand** (the fallback when the page cannot be used): create the `aqmas-vet` system account
  (`useradd --system --user-group`, no other group), `/etc/aqmas-vet` root:aqmas-vet 0750 with
  `config.toml` 0640 (API.md, "Vetting service configuration"; `socket_users = ["aqmas"]`,
  `operator_socket = "/run/aqmas-vet/operator.sock"`) and the key files root 0600; install
  [`deploy/bastion/aqmas-vet.service`](../deploy/bastion/aqmas-vet.service) with one
  `LoadCredential=` line per key in use, and the socket units
  [`aqmas-vet.socket`](../deploy/bastion/aqmas-vet.socket) and
  [`aqmas-vet-operator.socket`](../deploy/bastion/aqmas-vet-operator.socket); set `[vetting]
  socket = "/run/aqmas-vet/vet.sock"` in `/etc/aqmas/config.toml`; `systemctl daemon-reload`,
  `enable --now aqmas-vet.socket aqmas-vet-operator.socket aqmas-vet.service`, `restart aqmasd`;
  then check that Settings → Shadow votes shows the service as reachable.
* **Egress**: only the two provider API hosts and the local inference host. Cloud calls go through
  the configured `egress_proxy` (or directly); the service never takes a proxy from its
  environment, so a stray `HTTPS_PROXY` cannot redirect provider traffic.
* **Raw HTTPS, not the vendor SDKs**: the vetting service builds each request body itself and logs
  exactly those bytes and exactly the bytes received, which is what a replay and a later audit
  need; it also keeps two large dependency trees out of the security-sensitive broker binary.

### Who holds the provider API keys

The vetting service, and nobody else: an Anthropic API key and an OpenAI API key that the owner
creates for the vetter (API keys, not subscription clients), and the local server's API key, each
a file delivered with systemd `LoadCredential=` from `/etc/aqmas-vet/` (root-owned, 0600). The
owner pastes them into the setup form; the browser seals them to the maintenance runner's key
(HPKE), so the broker, its logs and the tunnel only ever see ciphertext, and the runner writes
them. They
are not sealed in buckets, the same accepted exception as the restart-alert ntfy credential
([SEALED.md](SEALED.md)): a sealed key would need a tap after every restart just to collect shadow
data. None of them can approve, release or read anything in aqmas. Request bodies are logged,
headers never, so the keys are never in the log. A dedicated provider project or workspace for
the vetter, with its own spending limit, is a sensible backstop (optional: the owner said cost is
not a concern).

**Or the OpenAI vetter on the owner's ChatGPT plan** (`[openai] auth = "chatgpt"`; decision
[`261130-213846-01`](decisions/261130-213846-01-openai-vetter-on-chatgpt-plan.md)): instead of an
API key, an access token from "Sign in with ChatGPT" (token sharing), used against the same
Responses API and counted against the plan's usage limits rather than API credit (calls are
logged at cost 0, with `auth: chatgpt` in their parameters). The owner chooses "My ChatGPT plan"
in the setup form, and then signs in on the Shadow votes page (decision
[`261130-222608-03`](decisions/261130-222608-03-chatgpt-sign-in-from-the-browser.md)): **Sign in
with ChatGPT…** opens OpenAI's sign-in in a new tab; after allowing access (including token
sharing) the browser lands on an `http://127.0.0.1:…/auth/callback?...` address that does not
load; the owner pastes that address into the page and confirms with a passkey (finishing a sign-in
adds a destination for request metadata, so it is a signed action, as is signing out). The
vetting service holds the attempt's PKCE verifier, state and nonce, exchanges the code, verifies
the ID token, stores the sign-in and makes one test call; the page shows the account and the test
call's result. From a terminal on the bastion the same works as a fallback:

```sh
sudo -u aqmas-vet /usr/local/bin/aqmasd vet chatgpt-login     # prints an address; paste back where the browser lands
sudo -u aqmas-vet /usr/local/bin/aqmasd vet chatgpt-status
sudo -u aqmas-vet /usr/local/bin/aqmasd vet chatgpt-logout    # revokes the sign-in at OpenAI and removes it
```

The sign-in is aqmas's own (a client registered on the owner's account; refresh tokens rotate, so
no two programs can share one), kept in `/var/lib/aqmas-vet/chatgpt.json` (0600, the service's
state directory: the service rewrites it on every refresh, so it cannot be a root-owned
`LoadCredential=` file). With `auth = "chatgpt"` the `[openai]` section has no `key` and the unit
loads no `openai.key` (the setup task writes both that way), and `base_url` must be
`https://api.openai.com`. A new sign-in is saved first and then revokes the one it replaces (a
sign-in that fails after OpenAI issued tokens revokes those instead, and the working one stays);
a sign-out keeps only the client and host IDs, so the next sign-in reuses the same client. Either
also revokes a renewal the service holds only in memory (the terminal commands go through the
running service for that, and work on the file alone only when it is not running). The sign-in
address the page opens must be `https://auth.openai.com/api/accounts/authorize`; the broker and
the page refuse any other. Switching the OpenAI vetter to an API key, or removing vetting, signs
it out and deletes the sign-in file. The service renews the access token itself (before a call's
deadline starts, never cut by it); a renewed sign-in that cannot be saved is kept in memory, saved
at the next call, and saved (or, failing that, revoked) when the service stops. When OpenAI
refuses a renewal (the sign-in expired or was revoked), the first calls are recorded with that
error, the health and the page say "expired or was revoked (OpenAI refused to renew it): sign
out, then sign in again", and the vetter is not called (no rows) until then; a vetter that is not
signed in at all is never called. A new sign-in takes effect at once, without a restart, and does
not revoke a sign-in OpenAI already refused. **Sign out, then sign in** is the way back in every
case: should OpenAI revoke per client rather than per grant, revoking a replaced sign-in would also
end the new one (the test call right after a sign-in would probably not show it: the new access
token works until its first renewal), and a sign-in after a sign-out has nothing to revoke. Egress
then also needs `auth.openai.com`. Requests made this way may follow the ChatGPT account's data
controls rather than the API's; the owner checks the training setting there.

**For a later fast path** the threat is not the key but the *answer*: whoever can answer for a
provider (the provider, a hostile network path the bastion trusts, a compromised local inference
host) could make a vote say "low risk". Phase 1 records what is needed to judge that later: the
TLS peer certificate's digest per call, the returned model ID, the local model's digest.

## 2. What the vetters are asked

| Vetter | Endpoint | Model (pinned in configuration) | Notes |
|---|---|---|---|
| `anthropic` | Messages API | `claude-sonnet-5-5`; effort: the model's own default unless one is chosen (`low` … `max`) | JSON-schema output; no sampling parameters exist on current models; no server-side model fallback |
| `openai` | Responses API | `gpt-6.2-astra` (the newest `gpt-*-astra` on 2026-11-30); reasoning effort: the model's own default unless one is chosen | `text.format` JSON schema, `strict: true`; `store: false` |
| `local` | `llama-server` (OpenAI-compatible) | Qwen3.6-35B-A3B, thinking disabled (§9) | JSON schema via `response_format`; `temperature: 0`, fixed `seed`: the only reproducible vetter |

**Effort** (decision
[`261201-100000-01`](decisions/261201-100000-01-vetting-effort-model-default.md)): the setup form's
default is "The model's default", which sends no effort parameter at all, so each model runs at
the default its provider chose for it. A chosen level is sent as `output_config.effort`
(Anthropic: `low`, `medium`, `high`, `xhigh`, `max`, and only the levels the model's capabilities
list when the model was picked from the list, §1) or `reasoning.effort` (OpenAI: `minimal`,
`low`, `medium`, `high`). An installation keeps the effort it was set up with; the form shows it.
Since thinking counts against the token limit and takes time, the default limits follow the
effort when the configuration sets none: 16000 tokens and 120 s for the model's default effort
and for `medium` and above, 4096 tokens and 30 s for `low` and `minimal` (decision
[`261201-100000-05`](decisions/261201-100000-05-vetting-review-fixes.md)). A slower vote holds
nothing up: the broker hands inputs over without waiting and the service's workers make the calls.
The service's unit sets `TimeoutStopSec=180` so that stopping it lets a running call finish;
an installation set up before 0.13.1 gets it when "Set up LLM vetting" runs again.

Each vetter answers two prompts per input, so the data can show whether reading the requester's
own story helps or hurts:

* **`action/1`** sees `facts`, `action` and `context`, **not** `claims`. It answers "is this exact
  request low risk on this target, whatever the intent?". A later fast path would use this
  prompt: the requester's story is the main injection vector.
* **`story/1`** sees everything, `claims` quoted as untrusted, and also says whether the story is
  consistent with the request. A later second opinion or tripwire might use this one.

The prompts are fixed text in `internal/vet`, identified by name and the SHA-256 of their bytes,
both logged with every call; a new prompt is a new version and old versions stay for replays.
Every call is independent: no tools, no retrieval, no conversation. The answer is a verdict
(`risk` low/medium/high/unclear, `concerns` from a fixed list, `story`, a note of at most 300
characters); anything else, a refusal, a truncated answer, or a model other than the pinned one
is recorded with that outcome and no verdict.

## 3. The input

One JSON document per event, `aqmas.vet.input/1`, built by the broker from **committed rows**
(never from the HTTP body). Its sections separate who wrote what:

| Section | Written by | Contents |
|---|---|---|
| `facts` | the broker | requesting host, organisation, path, target, limits, TTL, risk flags, how it was decided at creation (`decision_path`), and `grant`: a fixed sentence saying what the grant permits |
| `action` | the requester, **enforced exactly** | the command of an `exec`, the method/path/body of a Cloudflare write, a Setup task's parameters, signing digests |
| `claims` | the requester, **not enforced** | `reason` (`--why`), `requester` {tool, session_id, cwd, user, pid}, artifact names |
| `context` | the broker | the requesting host's last 24 hours as structure (kinds, targets or paths, TTLs, outcomes, ages, counts), never earlier free text. Each history item carries its own scope and that scope's allowed vetters; the vetting service shows an item to a vetter only if the item's scope allows that vetter (when built, and still at call time) and removes both tags before sending, so one organisation's history never reaches a vetter that organisation does not allow |

Kinds: `ssh`, `exec`, `cloudflare`, `cf-write` (a write through the proxy, forwarded or
refused, after the fact; per host up to the bound in §4), `bastion`, `setup`, `env-release`,
`env-proposal`, `sign`, `ssh-key`,
`enrollment`. `github` is a known kind name (`vetapi.KindGitHub`) but nothing builds or sends
it yet: its fields and a withholding group for repository names are a follow-up. Per-kind fields: [API.md](API.md#vetting-input-aqmasvetinput1).

* **Never in an input**: env and secret values, private keys, CA material, tokens, certificates,
  the request's SSH public key, passkey or session data, signing payload bytes, Cloudflare
  response bodies, and Cloudflare request bodies as such; nor any item's **description**
  (0.18.0): neither the owner's nor one a host proposed reaches a vetter, and a description
  proposal is not vetted (decision `261205-093808-01` item 10).
* **A Cloudflare write is described by an allow-list**, not by redaction: always the body's
  SHA-256 and size; besides that only the fields `cfproxy.vetAllow` names for the write's route
  (for example a DNS record's name, type, TTL and proxied flag, and its content only for A, AAAA
  and CNAME; a tunnel's ingress hostnames, paths and services; an Access app's name and domains;
  a ruleset's rule actions, expressions, descriptions and enabled flags), only scalar values,
  never whole objects. Every route not on the list contributes no field: D1 queries and their
  parameters, email routing, Workers and Pages uploads and settings (secret bindings), secrets,
  keys, header-rule values (`action_parameters`), R2, and any route added later. A rule expression
  that tests a header or a cookie has its string literals replaced, since such a comparison can
  hold a shared secret. The fields are capped at 16 KiB when the write is queued. The fields
  and the digest are the field group `cloudflare-bodies` (§6): a scope that withholds it sends
  neither, only the size, the method, the path and query, and the matched route.
* The requester's free-text fields (the reason, the requester details, an exec request's
  `action.command`, artifact names, a write's path and query) are valid UTF-8 with control
  characters replaced, and capped; a cut field is named in `truncated`. Structured values are
  passed on as the JSON the broker stored, bounded by the limits of the request that carried
  them and not by the builder: an exec request's `action.parsed` (which repeats the argv
  uncut), a Setup task's `action.params`, a Cloudflare request's `scope_params` and a write's
  `fields`.
* `exec`: the feeder builds its input through a lookup the `exec` kind installs
  (`vetFeed.execLookup`, `Server.vetExecLookup` in exec.go: target, login user, the exact
  command as the owner signs it, the kind's own analysis as `parsed`, reason, requester), and
  `handleCreateExec` calls `s.vetEnqueue("exec", id)` after its commit, for every exec request
  (`decisions/261130-143000-01-release-exec-integration.md`).

## 4. Hook points

On the hot path the broker does one thing, **after** the request's transaction has committed:
`s.vetEnqueue(kind, id)`, a non-blocking send on a bounded in-memory queue (1024 events). A full
queue drops the event and counts it (shown on the page). No error from vetting can reach a
handler. The agent routes that run in one transaction with a post-commit hook (env, signing,
SSH keys, proposals) enqueue from that hook (`s.vetAfter`).

| Kind | Where |
|---|---|
| `ssh` | `handleCreateRequest` (agent.go), also when a standing rule approved it at once |
| `cloudflare` | `handleCreateCloudflare` (cloudflare.go), also policy-auto and standing approvals |
| `cf-write` | the proxy's `OnWrite` hook (cfproxy), called after the `cf_write` / `cf_refused` audit row; installed only when vetting is configured, so without it the proxy computes nothing for vetting |
| `bastion` | `handleBastionCreate` |
| `setup` | `handleSetupRequestCreate` |
| `enrollment` | `handleEnroll` |
| `env-release` | `POST /v2/env/requests`, also releases a "don't ask again" rule approved |
| `env-proposal` | `POST /v2/env/proposals` |
| `sign`, `ssh-key` | `POST /v2/sign/requests` and the SSH key request |
| `exec` | `handleCreateExec` (exec.go), also when a template or a standing rule approved it at once |

One goroutine (`vetFeed.run`) builds inputs, hands them over, pushes the settings every minute
and after every change, and attaches labels. It keeps a small ledger (`vet_objects` in the
broker's database: kind, ID, host, scope, a short label such as the target or path, TTL,
outcome; kept 8 days) for two things: the history in later inputs, and which objects still need
a label. History therefore covers requests since vetting was installed.

**Cloudflare writes are bounded per host** (decision
[`261224-202715-01`](decisions/261224-202715-01-vetting-cloudflare-writes-per-host.md)). The
proxy allows a host hundreds of calls a minute, and a write it refuses needs no grant, while
every input costs a model call per vetter and prompt. So of one host's writes at most 20
forwarded and 20 refused ones per ten minutes become inputs (`vetWriteLimit`, `vetWriteWindow`);
the rest are dropped before they are queued and counted with the dropped events the page
shows. The two are counted apart, so refused writes cannot use up the room of the host's
forwarded ones, and one host's writes never use up another's. The audit rows of the writes are
not affected: this bounds what is vetted, not what is recorded. The hook runs in the proxy's
request goroutine and recovers from a panic like the feeder's steps.

**Labels** come from stored state, without hooks in the decision code: every minute the feeder
reads the oldest objects that are not final, at most 200 and for at most 2 seconds a pass (the
rest wait for the next pass). `outcome` ∈ approved, denied, expired, cancelled, revoked,
committed, discarded; `decided_by` ∈ owner-tap, batch, window, standing-rule, env-rule,
policy-auto, system. `revoked` follows `approved` only when the owner revoked it (an SSH or
Cloudflare grant, an env release, a signing grant); one ended by a policy or admission change is
not labelled revoked. The few audit lookups this needs (who decided, did the owner revoke) go
through an index on `audit(object, action)`, created idempotently with the vetting tables; they
never scan the audit log.

**Catch-up**: at start, and after the first successful settings push that follows a failed
delivery, a failed push or an input the service refused as "disabled" while the broker's settings
say the scope is on (the vetting service restarted and has no settings yet), the feeder asks the
service which inputs of the last 24 hours it holds and hands over the missing ones. Older gaps
stay; a Cloudflare write is not rebuilt (its event is gone).

**Robustness**: every step of the feeder (an event, a push, a catch-up, a labeling pass, a prune)
runs under `recover()`: a panic is logged and the feeder goes on.

## 5. The log

The vetting service's own SQLite database, `/var/lib/aqmas-vet/vet.db` (WAL, `secure_delete`,
0600), **not** the broker's: it needs deletion by age, which the broker's append-only audit
forbids; it holds copies of client organisations' metadata that should not ride along in every
broker backup; and it can be wiped without touching anything that matters for security.

Every input (exact bytes and digest), every call (exact request and response bodies, provider
request ID, requested and returned model, parameters, local model digest, TLS peer digest,
latency, token counts, cost or the mark that it is unknown, and the price's version), every
label, and every run. Table
layout and export format: [API.md](API.md#vetting-log-varlibaqmas-vetvetdb).

**Retention: one year** (365 days, the owner's choice), per scope; an hourly purge and a daily
`VACUUM`; after every purge the write-ahead log is checkpointed and truncated. Archived
organisations keep their settings pushed, so their stored data keeps its retention and can be
purged. **Not in the bastion's backups** (it is study data; losing it loses no authority).
Exports (`aqmasd vet export`, the page's download) are files the owner takes deliberately and
must then protect: they contain client organisations' request metadata.

## 6. Opt-in, field groups and privacy

The owner's decision: **everything goes to all three vetters, for every organisation, client
organisations included, nothing withheld.** That is the default of every scope (the installation
scope for bastion, Setup and enrollment requests, and each organisation). The mechanism to narrow
it stays, per scope:

* mode `off` / `shadow`, the vetters allowed, the field groups withheld, the retention;
* **narrowing** (fewer vetters, more withheld, shorter retention, off) is an owner-session action
  without a tap; **widening** is a passkey-signed action (object `vetting`). Neither changes the
  organisation's policy revision, so neither ends grants or rules;
* field groups: `paths` (replaced by stable per-installation pseudonyms `p-<12 hex>`), `key-names`,
  `reason`, `requester`, `commands`, `cloudflare-bodies`, `artifact-names`; withheld values are
  `"[withheld]"` and named in the input's `withheld`. `cloudflare-bodies` is everything a
  `cf-write` input takes from the request body: the allow-listed fields and the body's SHA-256
  (a short body can be confirmed from its digest); the body's size stays, and so do the path and
  the query string, which are not part of the body and belong to no group (decision
  [`261224-202123-01`](decisions/261224-202123-01-vetting-cloudflare-bodies-group.md)). A test
  builds an input of every kind with each group withheld and checks that nothing the group
  names is left in it (`TestVettingWithheldGroupsEveryKind`).

**At the providers** their default retention applies for now (no zero-data-retention agreement):
Anthropic deletes API inputs and outputs within 30 days by default (up to 2 years for content its
safety systems flag); OpenAI keeps abuse-monitoring logs up to 30 days, and the vetter always
sends `store: false`. References: the study's "Sources".

## 7. Replay

`aqmasd vet replay` (operator, on the bastion) or **Replays** on the page sends **stored inputs,
byte for byte**, to a vetter, optionally with another model, prompt set or parameters, and
records the results as a new run; `compare` puts two runs side by side (`shadow` is the live
votes) with a risk matrix and agreement with the owner's labels. `--repeat N` measures
self-consistency. `--inputs FILE.jsonl` judges synthetic inputs (a red-team set) carrying their
expected label, in an ID namespace of their own (`synthetic:<run>:…`) so they never collide with
or shadow real inputs, and kept apart from real traffic in every report.

A replay obeys the **current** settings, because stored inputs were built under the settings of
their time: an input is skipped (counted, not sent) when its scope is now off, when the vetter is
not allowed now, or when it was built under wider settings than now (the scope now withholds a
field group the stored input did not withhold). History items are filtered per vetter as for live
calls (§3). Live calls queued before a settings push narrowed things are skipped the same way.
Replays have their own queue: a live call never waits behind a replay. Commands:
[API.md](API.md#operator-commands-on-the-bastion-as-the-vetting-services-user).

**Retries** happen only when the request certainly did not reach the provider: a connection that
could not be made (dial, TLS handshake) or an HTTP 429 (or 503 with `Retry-After`), once, after a
short wait. A timeout or any other error is not retried, since the provider may have processed and
billed it. Every attempt is logged as its own call row with its exact bytes, and every attempt
counts toward spend. An attempt of that kind (a timeout, or a connection lost once it carried
the request) comes back without token counts; its cost is then not 0 but an upper bound, see §8.

## 8. The Shadow votes page, cost and the kill switch

The page (Settings → Shadow votes) shows **no vote on any approval card**: a vote on the card
would influence the owner's decision, which is the label the votes are measured against.

* **Health**: on/off, each vetter's pinned model, last success and error, queue, dropped events,
  spend against any cap (with the calls of unknown cost counted apart), and how each cloud
  vetter's model is priced (entered, built in, unknown).
* **Summary** per kind × vetter × prompt: inputs, calls, errors, risk distribution, agreement with
  the owner, false low (the model said low, the owner denied or revoked), fast-path candidates
  (low, and the owner approved by a tap), tripwire candidates (a silent approval the model called
  high), latency p50/p95, cost; and agreement between the vetters.
* **Cases**: filters (disagree, false low, tripwire, split), each case's input as text and every
  call; the free-text note folded away and labelled as model output the requester's text can
  manipulate. **Votes of a request that is still undecided are not shown** (the page could
  otherwise influence the owner's pending decision): they appear once the request has a label,
  or after 48 hours. Until then the request is also left out of the summary (a narrow period
  could otherwise reveal one pending request's risk), of comparisons and of exports.
* **Replays**, **settings** per scope, **caps**, **purge** and **export**.

**Cost** (the owner: "cost is not a concern"): no cap by default. Every call's tokens and cost are
logged anyway. A monthly cap per cloud provider can be set (no tap) and, once set, raised or
removed with a passkey; with a cap the daily limit is a tenth of it, and calls over it are
recorded as `skipped: budget`. At published prices a request costs roughly one to five US cents
across both cloud vetters and both prompts.

**Prices are optional** (decisions
[`261201-100000-02`](decisions/261201-100000-02-vetting-prices-optional.md) and
[`261201-100000-03`](decisions/261201-100000-03-vetting-cap-needs-a-price.md)). A call is priced
by the price entered in the setup ("Override prices", `[prices."<vetter>/<model>"]`) if there is
one, else by the **built-in table** (`vetapi.BuiltinPrices`: Anthropic's first-party prices for
`claude-fable-5-2`, `claude-opus-5-5`, `claude-sonnet-5-5` and `claude-haiku-5-5` as of
2026-11-03, Haiku with its price above 100K prompt tokens and its unknown cache prices costed
at an upper bound — a read at the input price, a write at twice it; no OpenAI model), and the price's
version is logged with the call (`builtin:anthropic-2026-11-03`, or the setup's `setup-…`). A
model in neither is still called; its calls are logged with their tokens and an **unknown
cost** (`cost_unknown`, price version `unknown`), never as 0: the page says "+ N calls of unknown
cost" next to a sum and "unknown" for a call, and neither the spend behind a cap nor a summary
adds them. **A cap needs a price**: a cap cannot count calls of unknown cost, so that combination
is refused everywhere: the broker refuses to set a cap for a provider whose model has no price,
"Set up LLM vetting" refuses a model without a price for a provider with a cap (the form says
so first), a replay with a cost limit is refused, and should a cap and an unknown price meet
anyway (a cap set while the service was unreachable), the service makes no such call
(`skipped: price`) and the page says why. Calls on the ChatGPT plan cost 0 and need no price.

**A call without an answer is costed at its upper bound** (decision
[`261224-202433-01`](decisions/261224-202433-01-vetting-unanswered-call-cost.md)). When a call
times out, or its connection breaks after carrying the request, the provider may have done the
work and billed it, and nothing says how many tokens that was. The call is then costed at the
model's price as if every byte of the request were an input token and the model had produced
every output token the call allowed (`max_tokens` / `max_output_tokens`, which thinking counts
against). That is more than it can have cost, so the spend shown is then too high, never too
low, and a cap or a replay's cost limit stops earlier, never later. With the default limits
(16000 output tokens) one such call counts as roughly 0.2 USD on `claude-sonnet-5-5`. The row's
token counts stay empty, since none were reported. A connection that could not be made at all
costs nothing (and is retried), and a model without a price stays "unknown".

**Kill switch**: **Stop all vetting** on the page (no tap: it only stops data leaving; the
service is told at once); turning it back on is signed. Root's switch `enabled = false` in
`/etc/aqmas-vet/config.toml` is re-read before every call, for when the page is not trusted.
Stopping the unit has the same effect; the broker only sees a closed socket. Deleting shadow data
(all, one scope, before a date) is signed.

## 9. The local vetter (serving instructions)

The site's private operations notes name the machine; this is the generic part.

* **Model**: Qwen3.6-35B-A3B (a mixture of experts with about 3 billion active parameters), as a
  GGUF quantisation that fits the machine's memory with room for a short context (8-16k tokens is
  plenty: an input is 1-3 thousand tokens). Thinking must be off: the vetter sends
  `chat_template_kwargs: {"enable_thinking": false}` with every request (the model ignores
  `/no_think`).
* **Server**: `llama-server` from llama.cpp, one model, `--jinja` (the chat template is needed for
  the thinking switch), `--ctx-size 16384`, `--parallel 1`, prompt caching on (the system prompt is
  the same for every call of a prompt version, so its prefix is reused), `--api-key-file` with
  the key the vetter's configuration names, TLS (`--ssl-cert-file`, `--ssl-key-file`) with the
  certificate's SHA-256 pinned in the vetter's `tls_pin_sha256`, and bound to the LAN address
  the bastion reaches. `--alias` set to the model ID in the vetter's configuration (the vetter
  checks `GET /v1/models` lists it). Run it under the machine's usual resource arrangements for
  a GPU workload, and let it be stopped: the vetter records the calls it could not make.
* **Expected latency**: answers are short (about 100-200 tokens), so the time is mostly reading
  the input. On a machine where this model decodes at about 30 tokens a second, expect roughly
  5-10 seconds per call and twice that per input (two prompts, one at a time). Shadow mode does not
  care about latency; the vetter's queue only needs to keep up with a few hundred requests a day.
* **Trust**: the local vote is shadow-only and never approves anything. If a later phase let
  votes count, the local vote could only be trusted as far as the inference host is out of
  agents' reach.

## 10. Owner decisions (2026-11-30)

Recorded in the decision log; in short: the vetting service on the bastion as its own user;
Anthropic `claude-sonnet-5-5` (low effort; since 2026-12-01 the form's default effort is the
model's own, decision `261201-100000-01`), OpenAI `gpt-6.2-astra`, and a local Qwen3.6-35B-A3B
whose vote is shadow-only; everything to all three for every organisation by default, with the
narrowing mechanism kept; one year of retention outside the bastion's backups; no cost cap by
default (optional mechanism kept); API keys the owner creates; the providers' default retention.
