# GitHub access through an aqmas proxy

**Design · 2026-11-30, revised the same day · phase 1 (not built).** The owner's decision is
[`decisions/261130-120027-01-github-pat-proxy.md`](decisions/261130-120027-01-github-pat-proxy.md);
the design decisions are the other `261130-120027-*` records. Wire contract:
[API.md](API.md#github-proxy). An earlier design with GitHub App installation tokens
(`261130-104617-*`) is superseded and deferred: it may return for the owner's own repositories.

The owner must reach **every repository their account can reach**, including organisations of
employers or clients that will not install a GitHub App. So aqmas holds one owner-created
**classic personal access token** (PAT) in its sealed store, and the token **never leaves the
bastion**. Agents get time-boxed grants for named repositories at an access level; `aqmas gh`
runs `gh`, `git` or `curl` on the host through a loopback proxy that forwards each GitHub call
over the existing mutual-TLS agent channel to aqmasd, which checks the call against the grant
and injects the token, as the Cloudflare proxy does ([CLOUDFLARE.md](CLOUDFLARE.md)).

```sh
aqmas gh --repo acme-dev/web --access write --why "push the fix for issue 42 and open the PR" \
    -- sh -c 'git push -u origin fix-42 && gh pr create --fill'
```

Everything done through it **acts as the owner**: commits pushed, pull requests, comments and
reviews show the owner's account. Organisations' own rules still apply to the token: an
organisation with SAML SSO needs the token authorised for it on GitHub, and an organisation may
restrict or forbid classic PATs (its PAT policy); aqmas cannot work around either.

## 1. The Vault item

A new item kind **`github`** (for example `personal/github/owner`) under an ordinary application
service. It holds:

* **the main token**: a classic PAT. Recommended scopes `repo` and `read:org` (gh needs it);
  **not** `workflow`, `delete_repo`, `admin:*`, `user`, `write:packages`, `gist`, `codespace`.
  Scopes are a second wall behind aqmas's own rules (§3);
* **optionally a workflow token**: a second classic PAT, the same scopes plus `workflow`, used
  only by grants at access level `workflows`. GitHub refuses a push (and a contents or
  `createCommitOnBranch` write) that creates or changes a file under `.github/workflows/` made
  with a token without the `workflow` scope. That is how aqmas keeps workflow changes behind
  their own level without unpacking pushes (§3.4);
* public metadata: the GitHub login and user ID both tokens authenticate as, their scopes
  (`X-OAuth-Scopes`) and expiry (`github-authentication-token-expiration`), a short digest of
  each token (first 8 bytes of SHA-256, hex) to tell replacements apart, when they were checked;
* **bounds**, signed (§2.6).

Storage: a bucket of a **new bucket kind `github-pat`** in the item's organisation scope, one
record per token with role `github-pat` (`info` binds the set, the slot `main`/`workflow` and
the user ID). A table rebuild migration adds the kind to the `buckets` CHECK. The set row is an
application set with a marker table `github_items`; every env, secret, signer and SSH-key
resolver excludes it explicitly, and a test asks every agent route for a `github` item's path
and expects `not_found`. Even a path that forgot the exclusion could not release it: an env
collection opens only `env-entry` records, and a `github-pat` record does not open under that
role. No route returns a token; there is no reveal.

**Entering the token.** Vault → Add item → GitHub: the owner pastes the main token (and
optionally the workflow token). The page encrypts them to a one-time broker key (Vault
transport encryption, purpose `github-pat`). Before the tap the broker calls `GET /user` with
each token and returns login, user ID, scopes and expiry; both tokens must belong to the same
user; a main token with `workflow`, `delete_repo` or an `admin:*` scope is shown red (the owner
may still store it; the card says which protection then rests on aqmas alone). One tap
(`github-create`) signs those facts and the initial bounds; the tokens are sealed to the new
bucket's public key (nothing opens). **Replace** (`github-replace`) does the same for new
tokens of the **same user ID** and bumps the revision (ending grants). Ten days before a token
expires the Vault and a push say so. GitHub has no API to create PATs: rotation is the owner
creating a new one on GitHub, replacing, then deleting the old one there.

## 2. Requests, cards, limits

### 2.1 What an agent asks

`aqmas gh [--item PATH] [--repo OWNER/NAME ...] [--access LEVEL] --why ... -- COMMAND`:

* `--item` names the Vault item; without it the broker uses the one `github` item among the
  organisations that admit the host, and answers `not_found` when there is none or several
  (open question 1);
* `--repo`, repeated, 1 to `max_repositories` exact names; `OWNER/*` only where the bounds allow
  wildcards. Without `--repo` the CLI takes the `github.com` remotes of the git repository in
  the current directory (`origin`, then `upstream`), prints them, and sends them as explicit
  names: the card always shows exact names;
* `--access` one of the levels below (default `read`);
* `--ttl` (default the bounds' default, 1 h).

A grant is reused like an SSH login grant: later `aqmas gh` calls on the same host for the same
item, a subset of its repositories and a level not above it reuse it without a tap and without
`--why` until it expires or is revoked.

### 2.2 Access levels

| Level | Allows (on the granted repositories only) | Risk |
|---|---|---|
| `read` | every read the route catalogue knows: code, git fetch/clone, LFS download, issues, pull requests, reviews, checks, Actions runs and logs, releases, ... | normal |
| `write` | `read` plus writes to code (push, contents API, branches, tags, releases and assets, LFS upload), issues, pull requests (create, edit, merge, review), comments, labels, milestones, check runs, statuses, reactions | normal; the card warns that pushes start workflows, which may use the repository's secrets |
| `actions` | `write` plus dispatching, re-running and cancelling workflows, deleting runs and logs | **high**: runs code with the repository's secrets |
| `workflows` | `actions` plus changes under `.github/workflows/` (made with the workflow token, §3.4) | **high**; needs the item's workflow token |

High: red card, TTL at most 1 h, never "don't ask again", never in a batch or window. The
bounds say which levels an item offers at all; `actions` and `workflows` are off for a new
item.

Never through aqmas in phase 1, whatever the level (§3.3): repository settings and
administration, deleting, transferring, renaming or changing visibility, branch protection and
rulesets, secrets and variables of any kind, webhooks, deploy keys, collaborators and
invitations, self-hosted runner tokens, environments' configuration, the user's keys, emails,
tokens, gists and settings, and organisation administration. Organisation-level access is a
later phase.

### 2.3 Refusals before a card

The broker resolves the item for the host's admission (404 / `not_admitted`), then answers 403
`forbidden`, with a precise message and no card, when a repository is outside the bounds'
patterns, the level is not offered, a wildcard is not allowed, the count or TTL is over the
limits, or `workflows` is asked for without a workflow token. Repositories are not looked up:
aqmas does not tell whether a repository exists. Refusals are audited (`github_refused`), not
pushed, and count towards the host's hourly limit; the CLI exits 3.

### 2.4 The card and what the owner signs

Organisation › service › item, the GitHub login the calls act as (**"acts as you"**); the host,
class and address; each repository on its own line (a wildcard in red); the level with the
page's own words for what it allows and the never-list; the TTL; "the token stays on the
bastion; revoking ends access at the next call"; the Ref; the reason, marked unverified. The
owner may **narrow**: untick repositories, lower the level, shorten the TTL, choose "don't ask
again". Never widen.

The signature is a v3 Vault review canonical, actions `github-approve`, `github-deny`,
`github-revoke`, `github-standing-revoke`; the request record (API.md) binds the item, its
revision and login, the host binding, the requested and approved repositories (sorted, lower
case) and levels, the TTL and the standing choice. The broker rebuilds it at finish and applies
only if byte-identical.

### 2.5 Pre-approval

No policy-auto. **"Don't ask again"** (owner, 2026-11-30): allowed for **any non-high-risk**
request, 1, 6 or 24 hours up to the item's `standing_cap_seconds`, which is 0 (off) for a new
item. A rule matches the same enrolment and address, item revision, a subset of the signed
repositories, a level not above the signed one and a TTL within it. It keeps the item's bucket
open while it lives (BUCKETS.md §5); after a restart the first matching request is a card,
whose tap re-arms it. **Batches and approval windows never decide GitHub requests** in this
phase.

### 2.6 Bounds and limits

Signed at `github-create`, changed by `github-bounds` (one tap, no bucket; a revision bump that
ends the item's grants, rules and pending requests):

| Bound | Default | Range |
|---|---|---|
| `repositories`: patterns a request may name (`owner/name`, `owner/*`, `*/*`) | `*/*` (the owner's whole reach) | ≤ 100 patterns |
| `levels` offered | `read`, `write` | any of the four |
| `wildcards`: may a request name `owner/*` | false | |
| `max_repositories` per request | 10 | 1-100 |
| `default_ttl_seconds` / `max_ttl_seconds` | 3600 / 3600 | 60-28800; high-risk ≤ 3600 |
| `standing_cap_seconds` | 0 | 0-86400 |

Per host: 5 pending (shared), 30 requests an hour; proxy rates 600 calls a minute, 60 writes a
minute (as Cloudflare). Git pushes up to 2 GiB, release assets up to 2 GiB, other bodies 8 MiB.

## 3. The proxy

### 3.1 On the host: `aqmas gh -- COMMAND`

The CLI gets (or reuses) a grant, then starts a **local proxy** and runs COMMAND as its child
(not `exec`), exiting with its status. The proxy:

* listens on `127.0.0.1:<random port>` and accepts only requests carrying a per-run bearer (32
  random bytes) as proxy credentials (`Proxy-Authorization: Basic aqmas:<bearer>`) and refuses
  any with a browser `Origin`;
* holds a **per-run CA** (ECDSA P-256, private key in memory only, 1-day validity, name
  constraints to the GitHub hosts) and makes leaf certificates for `github.com`,
  `api.github.com` and `uploads.github.com` on the fly;
* on `CONNECT` to one of those three hosts on port 443, terminates TLS with that leaf and
  forwards every request on the connection to aqmasd (§3.2) with the host's client certificate
  and `X-Aqmas-Grant`, streaming bodies both ways;
* on `CONNECT` to any **other** host, opens a blind tunnel (no inspection, no token: release
  asset and LFS downloads redirect to pre-signed storage URLs, and the child's other traffic
  keeps working); plain `http://` requests pass through unchanged;
* drops the client's `Authorization`, `Cookie` and `Proxy-*` headers and forwards a fixed list
  (`Accept`, `Accept-Encoding`, `Content-Type`, `Content-Encoding`, `Content-Length`,
  `Git-Protocol`, `User-Agent`, `X-GitHub-Api-Version`, `If-None-Match`, `If-Modified-Since`,
  `Range`).

The child's environment is the CLI's own plus:

| Variable | Value | For |
|---|---|---|
| `HTTPS_PROXY`, `https_proxy` | `http://aqmas:<bearer>@127.0.0.1:<port>` | gh, curl, most HTTP clients |
| `NO_PROXY`, `no_proxy` | the inherited value without GitHub hosts | |
| `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` | a bundle file: the system's roots plus the per-run CA | Go (Linux), OpenSSL, curl, Python |
| `NODE_EXTRA_CA_CERTS` | the per-run CA alone | Node |
| `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`/`_VALUE_n` (appended to inherited ones) | `http.https://github.com/.proxy` = the proxy URL; `http.https://github.com/.sslCAInfo` = the bundle; `credential.https://github.com.helper` = `` (empties the list, so no stored token is sent); `url.https://github.com/.insteadOf` = `git@github.com:` and `ssh://git@github.com/` | git: scoped to github.com only |
| `GIT_TERMINAL_PROMPT` | `0` | git |
| `GH_TOKEN`, `GITHUB_TOKEN` | the per-run bearer (gh will not run without a token; the proxy strips it) | gh |
| `GH_HOST` | `github.com` | gh |

`GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN` are removed. The files (bundle, CA) are
public certificates in a 0700 directory under `XDG_RUNTIME_DIR` (or the temporary directory),
removed at exit. Nothing on the host ever holds the PAT; the bearer is worthless outside this
run's proxy, which ends with the command.

Why a TLS-terminating forward proxy (decision `-03`): remotes, URLs and tools stay unchanged
(`github.com` in every remote, `gh` in its normal mode, `curl https://api.github.com/...` works),
and one mechanism covers REST, GraphQL, git and uploads. Rejected: gh's enterprise mode
(`GH_HOST=127.0.0.1:port`) makes gh treat every repository as one on another host and does not
help git or curl; rewriting git URLs to a plain-HTTP loopback address works for git only.
**Known gap:** on macOS, Go programs (gh) verify TLS with the system keychain and ignore
`SSL_CERT_FILE`, so gh does not trust the per-run CA there; git and curl do (`sslCAInfo`,
`CURL_CA_BUNDLE`). Open question 3 lists the fixes.

### 3.2 On the bastion: `ANY /gh/{host}/{path}`

On the agent listener (mTLS required), like `/cf/client/v4/`. aqmasd:

1. normalises: host one of `github.com`, `api.github.com`, `uploads.github.com`; methods
   `GET HEAD POST PUT PATCH DELETE`; the escaped path checked and forwarded byte for byte (the
   Cloudflare rules of CLOUDFLARE.md §3.1: no `..`, `//`, `;`, `\`, bounded query);
   method-override headers refused;
2. picks the first offered grant that is the caller's, kind `github`, live, from the same
   address, and whose repositories and level allow the call (§3.3); none → 403 `no_grant` with
   `X-Aqmas-Needs` (`--repo acme-dev/web --access write`) when a grant would;
3. needs the item's bucket open (else 423 `locked`); takes the main token, or the workflow
   token for a grant at level `workflows`;
4. forwards to `https://{host}{path}` with `Authorization: token <PAT>` (API hosts) or
   `Authorization: Basic base64(<login>:<PAT>)` (git on `github.com`), a fixed `User-Agent`
   suffix, the forwarded headers; streams bodies; **never follows redirects** (a 3xx goes back
   to the client, whose next request passes the proxy again, or a blind tunnel for storage
   hosts);
5. returns GitHub's status, body and headers except `Set-Cookie`, plus `X-Aqmas-Grant-Used`;
6. audits writes (`github_write`: host, grant, method, host, path template, repository, status;
   for a push the ref updates, §3.4) and pushes a short notice for pushes, merges and releases;
   reads are logged, not audited. The token is never logged; bodies are never stored.

aqmas's own refusals have GitHub's error shape
(`{"message":"aqmas no_grant: …","documentation_url":""}`) so `gh` and `git` print them; git
sees them as `HTTP 403` with the message on stderr.

### 3.3 The route catalogue (`internal/server/ghscope`)

Built into the code, like `cfscope`. Every call maps to **one repository** (or to the small
account set below) and to the level it needs; a call that maps to no rule, or to a repository
outside the grant, is refused.

* **REST, `api.github.com/repos/{owner}/{repo}/...`**: the repository is the path's (compared
  case-insensitively). GET/HEAD need `read`; POST/PUT/PATCH/DELETE need `write`, except the
  `actions` routes (`/actions/workflows/{id}/dispatches`, `/actions/runs/{id}/rerun*|cancel|
  force-cancel|approve`, `DELETE /actions/runs/{id}` and its logs) which need `actions`, and
  `PUT|DELETE /contents/{path}` under `.github/workflows/`, which needs `workflows`. Refused at
  every level: `PATCH|DELETE /repos/{o}/{r}`, `/transfer`, `/hooks*`, `/keys*`,
  `/collaborators*` writes, `/invitations*`, `/actions/secrets*`, `/actions/variables*`,
  `/actions/permissions*`, `/actions/runners*`, `/environments*` writes and all secrets and
  variables under them, `/dependabot/secrets*`, `/codespaces/secrets*`, `/branches/{b}/protection*`,
  `/rulesets*` writes, `/vulnerability-alerts` and `/automated-security-fixes` writes,
  `/pages` writes, `/autolinks*` writes, `/interaction-limits` writes, `/forks` POST (a fork
  creates a repository under the owner: later), `/topics` writes, `/lfs` writes.
* **REST, other API paths:** `GET /repositories/{id}[/...]` maps the ID to a name with a cached
  lookup (`GET /repositories/{id}` with the main token; GitHub answers renamed repositories with
  a redirect there). Allowed without a repository (any grant): `GET /user` (gh's login check),
  `GET /rate_limit`, `GET /meta`, `GET /users/{login}`. `GET /search/issues|code|commits` only
  when the `q` has at least one `repo:` qualifier, every one granted, and no `org:`, `user:` or
  `is:`-across qualifier that widens it (an unparseable query is refused). Everything else
  (`/user/*`, `/users/{u}/*` writes, `/orgs/*`, `/gists*`, `/notifications*`, `/issues`,
  `/authorizations`, `/applications`, `POST /user/repos`, `/markdown`, ...) is refused.
* **`uploads.github.com/repos/{o}/{r}/releases/{id}/assets`**: `write`.
* **Git smart HTTP, `github.com/{owner}/{repo}[.git]/...`**: `info/refs?service=git-upload-pack`
  and `POST git-upload-pack` need `read`; `info/refs?service=git-receive-pack` and
  `POST git-receive-pack` need `write`. **LFS** (`.../info/lfs/objects/batch`): the JSON
  `operation` `download` needs `read`, `upload` `write`; lock routes `write`. The storage
  URLs in the batch answer carry their own short-lived authorisation and go through blind
  tunnels. Any other `github.com` path (the website, `/login`, `/settings`) is refused.
* **GraphQL, `POST api.github.com/graphql`**, parsed against an embedded copy of GitHub's public
  schema (`schema.docs.graphql`) with a GraphQL parser:
  * one operation per document (`operationName` must select it), no subscriptions, no
    introspection beyond `__typename`, at most 64 KiB, depth 15, 500 selected fields;
    variables are substituted before checking;
  * **queries:** top-level fields allowed are `repository(owner:, name:)` naming a granted
    repository, `node(id:)`/`nodes(ids:)` whose IDs resolve to granted repositories (below),
    `viewer` with identity fields only (`login`, `id`, `databaseId`, `name`, `url`,
    `avatarUrl`), `rateLimit`, and `search` under the REST search rule. Inside, a field that
    reaches **another** `Repository`, `User`, `Organization` or `Team` (a pull request's
    `headRepository`, an author, `owner`) may select only identity fields (for a repository:
    `id, name, nameWithOwner, owner { login }, url, isFork, isPrivate, defaultBranchRef { name }`);
    connections to more repositories (`repositories`, `forks`, `owner { repositories }`,
    `viewer.repositories`) are refused. gh's own queries fit this; each is a test vector;
  * **mutations:** only those on an allowlist with their level (`createPullRequest`,
    `updatePullRequest`, `mergePullRequest`, `closePullRequest`, `reopenPullRequest`,
    `markPullRequestReadyForReview`, `convertPullRequestToDraft`, `enablePullRequestAutoMerge`,
    `disablePullRequestAutoMerge`, `addPullRequestReview`, `submitPullRequestReview`,
    `addPullRequestReviewThread`, `resolveReviewThread`, `requestReviews`, `createIssue`,
    `updateIssue`, `closeIssue`, `reopenIssue`, `addComment`, `updateIssueComment`,
    `addLabelsToLabelable`, `removeLabelsFromLabelable`, `addAssigneesToAssignable`,
    `addReaction`, `removeReaction`, `createCommitOnBranch`, `createRef`, `updateRef`,
    `deleteRef`: all `write`; `createCommitOnBranch` touching `.github/workflows/` needs
    `workflows`). Every argument of type `ID` (inside `input` too) is resolved to its node's
    repository and must be granted; IDs of users, bots and teams (assignees, reviewers) are
    accepted without a repository; any ID that resolves to neither is refused. A mutation not on
    the list is refused;
  * **ID resolution:** one `nodes(ids:)` query with the main token asking each node's
    `__typename` and repository (`... on Repository { nameWithOwner }`, `... on
    RepositoryNode { repository { nameWithOwner } }`, and the few types that hold a repository
    elsewhere), cached per item for 10 minutes (an issue moved to another repository changes its
    answer).

  The schema is refreshed with releases; a field or mutation the embedded schema does not know
  is refused (fail closed).

### 3.4 Pushes and workflow files

A push's request body starts with the ref updates (`old new refname` packet lines) before the
pack; aqmasd reads them (bounded) and records them in the audit row and the push notice
(`aqmas: build-1 pushed acme-dev/web refs/heads/fix-42`). It does not unpack the pack: a thin
pack refers to objects only GitHub has, so finding changed paths would need the repository.
Changes to `.github/workflows/` are therefore kept behind the `workflows` level by **GitHub**:
grants below it use the main token, which lacks the `workflow` scope, and GitHub refuses such a
push with "refusing to allow a Personal Access Token to create or update workflow ... without
`workflow` scope". If the owner stored a main token that has the scope, aqmas says so on the
item and on every `write` card, and that protection is gone.

### 3.5 Lost contact, restarts, revocation

The grant lives on the bastion; the host holds nothing reusable. Revoking (owner, admission
change, bounds edit, item replace or delete, host revoke) stops the next call; a call already
forwarded finishes. A broker restart closes the bucket: calls answer 423 until a tap reopens it
(Security → Buckets, or the next approval), grants keep their deadlines. A lost connection
fails the calls in flight; the child sees network errors. The App-token design's restart
residual (tokens living an hour after a restart) does not exist here.

### 3.6 MCP and discovery

`aqmas_with_github {why, command[]}`, optional `item, repositories[], access, cwd, ttl_seconds,
timeout_seconds, approval_timeout_seconds`: runs the command as `aqmas gh` does and returns
`{exit_code, stdout, stderr, truncated?, timed_out?, grant: {ref, until, repositories, access},
note}`. Discovery lists a `github` item with its login, bounds (patterns, levels, wildcards,
limits) and whether it has a workflow token.

## 4. Buckets

| Action | Bucket | Hold |
|---|---|---|
| `github-approve` | the item's | `grant` hold until the grant ends (as a Cloudflare proxy grant) |
| ... with "don't ask again" | the item's | + standing hold until the rule ends |
| `github-create`, `github-replace` | sealed to the bucket's public key | none |
| deny, revoke, standing revoke, bounds, delete | none | — |

The PAT is decryptable in the running broker while some grant or rule of the item lives;
Security → Buckets shows it.

## 5. Threats

* **A compromised host with a grant**, for the grant's life: every call the level allows on the
  granted repositories, **as the owner**, but only from that host's address and only through
  aqmasd, which audits writes and stops at revocation. At `write`: push to unprotected
  branches, delete branches and tags, force-push where allowed, merge, release, comment as the
  owner, and reach CI secrets through push-triggered workflows. Mitigations outside aqmas:
  branch protection or rulesets on default and release branches, required reviews, no secrets
  in workflows that run on pushes to arbitrary branches. Because the calls carry the owner's
  identity, an approval by "the owner" on GitHub can come from an agent: required reviews must
  not be satisfiable by the owner's own account where agent work needs a human check.
* **The PAT** (a running broker with the bucket open, or the recovery identity plus a backup):
  everything the owner's account can do within its scopes, from anywhere, until revoked on
  GitHub. That is why the scopes should be narrow and the workflow scope on a separate token.
  Response: revoke it on GitHub, make a new one, `github-replace`.
* **Mis-attribution in the proxy** is the main design risk: a route or GraphQL field that
  reaches another repository without a rule would leak or write outside the grant. Hence a
  closed catalogue (unknown routes, fields and mutations refused), identity-only traversal in
  GraphQL, ID resolution for every mutation ID, and refusal of anything unattributable.
* **The local proxy** accepts only its bearer on loopback; another user on the host cannot use
  it without that bearer; the same user can (the host is one trust domain). Its CA is per run,
  name-constrained to GitHub hosts and never written with its key.
* **The approval page** is trusted as everywhere; the CLI prints the Ref, repositories and level
  it asked for and, after approval, what was granted.

## 6. Testing

* **`internal/testutil/fakegh`** (like `fakecf`): REST routes for repositories, issues, pull
  requests, contents, releases and uploads, `/user` with `X-OAuth-Scopes`, `/repositories/{id}`
  with a rename redirect, search; GraphQL answering canned results and `nodes` lookups for ID
  resolution; git smart HTTP for bare repositories through `git http-backend` with Basic auth
  checking the PAT, plus the workflow-scope refusal on pushes that touch `.github/workflows/`;
  an LFS batch endpoint returning storage URLs on a second fake host. Failure injection: 5xx,
  slow answers, redirects. A `cmd` wrapper for interop.
* **`ghscope` tables**: every route and level, every always-refused route at every level,
  method overrides, path tricks (`%2e`, case, trailing `.git`), search queries, GraphQL vectors
  (gh's real queries recorded from `gh pr create|view|list|merge`, `gh issue`, `gh repo view`,
  `gh run list`; traversal and mutation attacks; aliases; fragments; variables; unknown fields).
* **Server**: grant selection, address binding, 423 after restart and Reopen, revocation at the
  next call, workflow-token selection, audit rows and notices, no token in DB, WAL, logs, audit
  or pushes (sentinel search), the item unreachable through every env, secret, signer and SSH
  route.
* **Client**: the proxy's bearer and Origin checks, CONNECT MITM and blind tunnels, the child's
  environment, real `git clone`/`push` (with a stored credential helper that must not be
  asked) and `curl` through the fake; `gh` where installed (Linux); MCP tool.
* **Interop** (`test/interop/github.sh`): real aqmasd and aqmas, `fakegh`, the soft
  authenticator: create the item, approve a `write` grant with narrowing, push, `gh api`,
  GraphQL mutation, refusal outside the grant, revoke stops the next call, restart → 423 →
  Reopen. Production code knows only the three GitHub hosts (signed nowhere, fixed in code);
  tests reach the fake through `Options`, interop through binaries built with the `fakegh` tag
  (decision `-06`).

## 7. Not in phase 1

Organisation-level access (org settings, members, projects), forks, gists, repository creation,
fine-grained PATs, GitHub Enterprise Server, the App installation-token design (deferred),
batches and windows, policy-auto, unpacking pushes.
