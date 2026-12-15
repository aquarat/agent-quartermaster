# Forgejo's container registry through aqmas: a local /v2/ proxy, owner-scoped grants

- Date: 2026-12-15
- Decided by: a contributor (AI agent), working on Forgejo issue #18 ("aqmas fj: push and
  pull container images (docker credential helper or /v2/ proxy)"). The owner was asked three
  design questions on the issue. The answers built here are the recommended ones, and each is
  easy to change.
- Status: first version on branch `issue-18-fj-registry`
- Changes: `docs/FORGEJO.md` §6, `docs/API.md` "Forgejo", `docs/AGENTS.md`; the `registry`
  capability, `registry` owners on grants and `registry_url` in the bounds (`fjaccess`);
  `ANY /fj/v2/{path}` on the agent API; `aqmas fj registry`

## The problem

To push an image to the Forgejo registry, `docker push` speaks the OCI distribution API at
`/v2/` and needs a credential with package write. The only way today is a `docker login`
with a token on the host, which is what aqmas exists to avoid. The issue's constraints:

- the bot's token never reaches the host;
- the grant is scoped to an owner or organisation and to read or write, and it is gated like
  other Forgejo grants;
- layers can be gigabytes, so transfers stream, and the upstream address and port are
  configurable (the :443 ingress cuts uploads after about 10 minutes, so the fleet pushes
  through a separate port);
- a push can last longer than one 1-hour grant;
- pulls of private images work too.

## Options

1. **A docker credential helper** (`docker-credential-aqmas`) that docker calls for the
   Forgejo host. A helper can only return a username and password that docker then sends
   to the registry itself. With no proxy in between, that has to be a real registry
   credential (a token from Forgejo's `/v2/token` or the bot's token): the token reaches the
   host and lives there for its lifetime (Forgejo's registry tokens last 24 hours). With a
   proxy, the helper adds nothing over writing the proxy's password into a per-run docker
   configuration.
2. **A local `/v2/` registry proxy** on 127.0.0.1 with a per-run password, forwarding every
   call over the mutual-TLS agent channel to aqmasd, which checks the grant, adds the bot's
   credential and streams to Forgejo. This is the `aqmas gh` model, without TLS interception:
   docker treats `127.0.0.0/8` registries as insecure (plain HTTP) by default, so the images
   are named `127.0.0.1:PORT/OWNER/IMAGE:TAG` and nothing needs a CA.

**Chosen: 2.** The helper is deferred. It could later point docker at the local proxy for
the real host name, but that needs DNS or `/etc/hosts` changes, which is not worth it now.

## Decisions

### Grants: a `registry` capability plus the owners it reaches

A registry belongs to an owner (a user or an organisation), not to a repository. A grant
gains an optional `registry` list of owners (`fjaccess.Access.Registry`), present exactly
when the grant has the new capability `registry`:

- `read` pulls (manifests, blobs, tags, referrers); `write` also pushes (upload sessions,
  manifest PUT). Deleting a manifest or blob also needs `packages`, the existing high-risk
  capability for deleting packages.
- `registry` is **normal risk**: pushing is a write, like pushing code, and it can be
  approved for up to the item's longest TTL, with "don't ask again" where the bounds allow
  it. This matters for long pushes. The owner may choose high risk instead (question 1).
- An owner is within the bounds when the bounds' patterns cover `owner/*` (`*/*` does). The
  capability must be in the bounds' `caps`. New items get it, like every capability.
  **Existing items' bounds name their capabilities explicitly, so they do not get it until
  the owner adds it.**
- A repository grant never reaches the registry, and a registry grant never reaches a
  repository. Reusing `owner/*` repository patterns for this would have given every
  registry grant write on all of that owner's repositories.
- The card lists the owners under "Container registry of" and the owner can narrow them.
  The signed record gains `requested_registry` and `registry` **only when the request named
  owners**, so every other grant's canonical bytes are as before. The page builds the same
  record (web/src/forgejo.ts).

### Where the registry is: `registry_url` in the signed bounds

`fjaccess.Bounds.RegistryURL` is `https://HOST[:PORT]` (lower case, no path). It is empty by
default, which means the origin of the item's base URL. It is part of the bounds because
the bot's credential is sent there, so it must be the owner's signed choice. Changing it is
a bounds tap and, as for any bounds change, ends the item's grants. It is the setting for a
port that bypasses an ingress that cuts long uploads. `omitempty` keeps the signed bounds of
existing items unchanged.

### The broker handles the token exchange

Forgejo answers `/v2/` with `401` and `WWW-Authenticate: Bearer realm=".../v2/token"`. The
broker asks `/v2/` without a credential, then fetches a token from the realm with the bot's
login and token (HTTP Basic). It sends the credential to the realm only when the realm's
origin is the registry's or the Forgejo site's, because Forgejo names its realm with its
public address, which may differ from the registry port. The token is kept in the broker's
memory for at most 10 minutes (or three quarters of `expires_in`), keyed by item, token
digest and registry address. A `401` on a call without a body makes the broker forget the
token, exchange again and repeat the call once. A `401` on a body is passed back, and
docker retries. A `Basic` challenge is answered with the bot's login and token directly.
Neither the bot's token nor the registry token is ever sent to a host.

### Streaming

Bodies stream both ways: the CLI's `proxyHTTP` client, the agent server's request body and
the registry client's request all use `io.Reader`s with fixed buffers. Nothing is read
whole, and there is no body limit. The existing proxies set one deadline for the whole call
(30 minutes for GitHub, 10 for Forgejo). The registry route uses an **idle deadline**
instead: every read of the body and every write of the answer pushes both connection
deadlines 5 minutes ahead, with a hard cap of 8 hours per call. While the broker waits for
the registry's answer after a large upload (the digest check, up to 15 minutes for the
response headers), a ticker keeps the deadlines alive. This matters because an expired read
deadline on an idle HTTP/1.1 connection cancels the request's context. Tests stream 192 MiB
through the broker and 128 MiB through the local proxy, and check that the heap stays
within 64 and 48 MiB of its baseline.

### Long pushes: a check at the start, renewal before the end

- **A call is checked when it starts.** Once forwarded it runs to its end, even if the grant
  expires meanwhile. The token was attached when the call started, so the item's bucket
  closing does not matter. Every new call needs a live grant.
- **Revoke cuts.** The owner's Revoke cancels the grant's registry calls in flight. A host
  ending its own grant, or the grant expiring, does not.
- **So does any other way the owner takes a grant back** (review, 2026-12-15). Revoke alone
  missed calls on a grant that a "don't ask again" rule approved when the owner revoked the
  rule (the CLI's renewals are such grants), a call that passed its check in the moment the
  Revoke committed, and the owner revoking the host's enrolment or admission, changing the
  item's bounds or token, or deleting the item. A call in flight now looks at its grant
  again every 15 seconds and is cut when the grant is revoked with time left, the host's
  enrolment is revoked, or the item's binding for the host changed or is gone. The host's
  own end sets the grant's end to that moment, so it does not count as taken back.
- **The CLI renews.** When a call comes in during the last 5 minutes of the grant (or the
  last half of a short one), the local proxy looks for a later open grant that covers the
  same access, or asks for a new one. That is a card, or automatic under "don't ask again".
  It keeps using the current grant meanwhile. Once that grant has ended, calls wait for the
  next one. A denied or expired renewal is not asked for again in the same run. After it,
  calls already under way finish and new ones are refused. Renewal happens only while calls
  come in, so an idle proxy asks nothing.

### Scope checking (`fjscope.ClassifyRegistry`)

The path below `/v2` is parsed from its end (`…/manifests/REF`, `…/blobs/DIGEST`,
`…/blobs/uploads/[UUID]`, `…/tags/list`, `…/referrers/DIGEST`). Whatever precedes the route
is the repository name. Its components follow the distribution spec, and the first one is a
valid Forgejo owner. The following are refused: percent-encoding, `.` and `..` segments,
empty segments, unknown routes, any method other than the route's, unknown query keys, and
repeated keys. The query is forwarded as parsed and re-encoded. `_catalog` is refused,
because it would list everything the bot can see. A cross-repository mount (`mount`, `from`)
whose source owner the grant does not reach is forwarded as an ordinary upload: the
specification's own fallback, and better than a refusal that would fail the push.

### The local proxy and docker's configuration

`aqmas fj registry push|pull IMAGE` and `aqmas fj registry --owner O -- COMMAND` start the
proxy on `127.0.0.1:0` with a random 32-byte password (user `aqmas`). It answers only that
password (a `Basic` challenge otherwise), answers `/v2/` itself and refuses browser requests
(`Origin`, or a `Host` other than its own address, as after DNS rebinding). It forwards only `Accept`, `Content-Type`, `Content-Range`, `Range`,
`If-None-Match` and `User-Agent`, never `Authorization`. A per-run `DOCKER_CONFIG` in
`$XDG_RUNTIME_DIR` (0700, removed at the end) keeps the user's `currentContext`, aliases and
plugin settings, and links `contexts` and `cli-plugins`. It never copies the user's
credentials (`auths`, `credsStore`, `credHelpers`). `REGISTRY_AUTH_FILE` names the same file
for podman, skopeo and buildah, and `AQMAS_REGISTRY` gives the proxy's address. `push` tags
the local image `127.0.0.1:PORT/OWNER/IMAGE:TAG`, pushes it and removes that alias. `pull`
pulls it, tags it with the site's host (or the host given) and removes the alias.

### Accounting

Registry calls have their own limits: 1200 a minute and 16 at once per host. A push makes a
few calls per layer, and Forgejo's API limits (60 writes a minute) would stop a large image.
Every call is counted on its grant. A manifest written and anything deleted are audited
(`forgejo_registry_write`); upload calls and reads are only counted and logged. Refused
writes are audited as for the API proxy (`forgejo_call_refused`).

## Threats

- **A compromised host** can push images as the bot to an owner it holds a write grant on,
  and other hosts may then pull and run them. That is the reason pushes need `write`, the
  card says so in plain words, and manifests are audited.
- **Other local users** can reach 127.0.0.1, but not without the per-run password. That
  password is in the per-run configuration, which only the user can read, and it is useless
  after the run.
- **The realm** could point the bot's credential elsewhere. It is accepted only on the
  registry's or the site's origin, and redirects are never followed.
- **A storage redirect** (`Location` on another site, for example a signed object-store URL
  for a blob) is passed back unchanged, without any credential. A `Location` on the registry's
  own origin is made relative, so docker comes back through aqmas.

## Deferred

- A docker credential helper, and with it docker using the real host name.
- An MCP tool for the registry (agents use the CLI).
- Refusing to overwrite an existing tag, which would need a manifest HEAD before each PUT.
  Tag overwrites are audited, not prevented.
- BuildKit `--push` from a `docker-container` builder, which cannot reach the host's
  127.0.0.1. Build, then `aqmas fj registry push`.
- Remote docker daemons (`DOCKER_HOST` on another machine): the daemon has to reach the
  proxy at 127.0.0.1.
- Podman needs `--tls-verify=false` for 127.0.0.1.

## Questions for the owner (asked on the issue)

1. Normal risk for `registry`, with owners on the grant (built), or high risk?
2. `registry_url` in the signed bounds (built)?
3. Calls under way finish after the grant ends, the CLI asks for the next grant 5 minutes
   before the end, and Revoke cuts (built)?

The bot's token also needs the `write:package` scope (`read:package` for pulls only), and
the bot needs package write on the organisation. The owner replaces the token with the
item's "Replace token".
