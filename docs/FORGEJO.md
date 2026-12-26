# Forgejo access through aqmas

**Design · 2026-12-11.** Owner decision [`261211-140000-01`](decisions/261211-140000-01-forgejo-access.md).
Modelled on [GITHUB.md](GITHUB.md); where this page is silent, GitHub's rule applies with
"Forgejo" for "GitHub".

Agents get Forgejo's REST API (issues, pull requests, Actions runs and logs, releases, and
everything else the API offers) through aqmas, approved by the owner with a passkey:

```sh
aqmas fj issue create --repo aquarat/agent-quartermaster --title "…" --body-file notes.md --why "…"
aqmas fj issue list --repo aquarat/agent-quartermaster --why "find the open bastion issues"
aqmas fj run log 4121 --repo aquarat/agent-quartermaster --why "why did the release build fail"
aqmas fj api -X PATCH /repos/aquarat/x/issues/3 -f state=closed --access write --why "…"
```

**Acting as a bot, not the owner.** An item holds the token of a **dedicated Forgejo user**
(for example `aqmas-agent`), never the owner's: everything agents do shows as that user, and
what the bot cannot reach on Forgejo (it sees only repositories it is a collaborator on) no
grant reaches. aqmas refuses a token whose user is a site administrator. The token never
leaves the bastion: the CLI sends each API call to aqmasd over the mutual-TLS agent channel,
aqmasd checks it against the grant and forwards it to Forgejo with the token.

**Git stays on SSH.** Clones and pushes use Forgejo's SSH server with aqmas SSH certificates,
as today; this page is about the API. A push does not go through these checks (workflow files
in particular): that is what the SSH grant to the forge is for.

## 1. The Vault item (kind `forgejo`)

Vault → Add item → **Forgejo bot**. The guided form says how to make the bot (run on the
Forgejo host as an administrator; the page fills in the name):

```sh
forgejo admin user create --username aqmas-agent --email aqmas-agent@localhost --random-password
forgejo admin user generate-access-token --username aqmas-agent --token-name aqmas \
    --scopes write:issue,write:repository,read:user,read:organization,write:notification --raw
```

then to add the bot as a collaborator (Read for issues only, Write for code work) on each
repository agents may use. The owner pastes the base URL (`https://…`, the address the
bastion reaches Forgejo at) and the token. The broker checks them before the tap:
`GET /api/v1/version` (a Forgejo) and `GET /api/v1/user` (the bot's login and id; refused
when `is_admin`). The tap signs `forgejo-create` with the URL, the login, the id and the
bounds; the token is sealed in the item's bucket. **Check again** repeats the checks;
**Replace token** (`forgejo-token`) swaps the token for the same login. Bounds change with
`forgejo-bounds` (one tap; a revision bump ends the item's grants, rules and pending
requests).

For the container registry (§6) the token also needs `write:package` (`read:package` if
agents only pull), and the bot needs package write on each organisation it pushes to: add it
to a team with that permission. A token made before needs **Replace token**.

## 2. Requests, cards, limits

### 2.1 Grants

`POST /v2/forgejo/requests {item, binding, access: {repositories, level, caps}, ttl_seconds,
reason}`, the same as GitHub's (§2.1–2.5 there): levels `read` and `write`; the
capabilities below; refusals before a card; the card lists each repository, the level, each
capability (high ones red), the TTL and the reason; the owner may narrow, never widen; "don't
ask again" for grants without a high-risk capability; vault canonical actions
`forgejo-approve`, `forgejo-deny`, `forgejo-revoke`, `forgejo-standing-revoke`.

`write` is `read` plus ordinary writes: issues and comments, pull requests (create, edit,
comment, review without approving, merge), labels, milestones, releases and attachments,
branches and tags, file contents outside workflow directories, wiki, reactions, commit
statuses, tracked time, notifications of the granted repositories.

| Capability | Allows | Risk |
|---|---|---|
| `account` | the bot's account-wide lists and searches: its repositories with their metadata, organisations and teams by name, notifications, stars and watches, activity feeds (the bot's, a team's, another user's), its tracked time, an owner's packages by name, issue, repository and user search, other users' and organisations' public data; at `write` marking notifications read, starring and following. Not limited to the granted repositories (below) | normal |
| `forks` | fork a granted repository | normal |
| `approve` | approve pull requests as the bot | **high** |
| `actions` | dispatch, re-run and cancel workflows; delete runs and artifacts | **high** |
| `workflows` | change files under `.forgejo/workflows`, `.gitea/workflows`, `.github/workflows` through the API, and apply patches (`diffpatch`) | **high** |
| `secrets` | Actions secrets and variables (with `org` for an organisation's, `user` for the bot's) | **high** |
| `admin` | repository settings, collaborators, teams, webhooks, deploy keys, branch and tag protection, push mirrors, topics, avatar, runners and their registration tokens; also reading hooks, keys, collaborators and runners | **high** |
| `delete` | delete, transfer or rename a repository | **high** |
| `create` | create repositories (each named in the grant): for the bot, in an organisation, from a template, by migration | **high** |
| `org` | administration of an organisation that owns a granted repository | **high** |
| `packages` | delete packages of an owner of a granted repository, link and unlink them | **high** |
| `user` | the bot account's own profile, settings, emails, keys, tokens, applications, blocks, hooks | **high** |
| `registry` | the container registry of the owners the grant names (§6): pull at `read`, push at `write` | normal |

Site administration (`/admin/…`) and ActivityPub are never proxied.

**`account` reaches beyond the repositories a grant names.** Its calls name no repository,
and Forgejo answers them from everything the bot can read: issue search returns issues and
pull requests with their text, and notifications, activity feeds and tracked time carry
titles, comment text and commit messages. It returns no file contents and opens no
`/repos/{owner}/{repo}/…` route. The card says so. What limits it is what the bot can see on
Forgejo, and the item's bounds: leave `account` out of them where a host must see only the
repositories it is granted. It is normal risk, so a "don't ask again" grant may include it.
Decision [`261224-202807-01`](decisions/261224-202807-01-forgejo-account-card.md).

### 2.5 Bounds and limits

As GitHub's (`repositories`, `levels`, `caps`, `wildcards`, `max_repositories`, TTLs,
`standing_cap_seconds`), plus `issues` (may hosts file issues with their exact text, §2.6;
default on) and `registry_url` (where the bastion reaches the container registry, §6.1;
empty by default). Per host: 30 requests an hour, the shared pending limit, 10 issues an hour;
proxy 600 calls and 60 writes a minute, 16 in flight; per grant 1500 calls an hour. Request
bodies 8 MiB, responses 64 MiB.

### 2.6 Issues filed with their exact text

`POST /v2/forgejo/issues {item, binding, repository, title, body, labels, reason}` needs no
grant. The broker checks the item's bounds (`issues` on, the repository covered), the form
(title ≤ 255 characters on one line; body ≤ 64 KiB with the footer; ≤ 10 labels; all of it
plain text as `docs/API.md` "Plain text" defines it: no control characters but newlines and
tabs in the body, no format or invisible characters, so no direction controls, zero-width or
tag characters, and no emoji written with a joiner or a variation selector; the refusal names
the character and its position). Labels are resolved when the
issue is filed (the item's bucket may be closed when the request arrives): a label the
repository lacks makes filing fail after approval, with that reason. It
appends the footer `\n\n---\n_Filed through aqmas by an agent on HOST (Ref REF)._` and puts
up a card: the repository, the title, the body as plain text (in a box that scrolls; when the
body is longer than the box shows, a line under it gives the number of lines), the labels,
the host and the reason. The owner approves or denies; the text cannot be edited (deny with a reason
instead). The signature is a v3 vault canonical, action `forgejo-issue-approve` or
`forgejo-issue-deny`, whose record carries the item, its revision, the bot's login, the
host binding, the repository, the title, the labels and the SHA-256 of the body; the page
hashes the body it shows and refuses a mismatch. On approval the broker files the issue
(`POST /repos/{o}/{r}/issues` with label ids) and records its number and URL; the agent's
status (`GET /v2/forgejo/issues/{id}`) says `filed` with them, or `failed` with Forgejo's
error (the card is not shown again; the agent may ask again). A filed issue is audited
(`forgejo_issue_filed`).

## 3. The proxy

`ANY /fj/api/v1/{path}` on the agent API, with `X-Aqmas-Grant: ID`: the host's live grant from
its own enrolment and address. aqmasd classifies the call (§3.1), refuses with 403 and
`X-Aqmas-Error: refused` plus `X-Aqmas-Needs` (the `aqmas fj` flags a grant would need) when
the grant does not cover it, counts it, forwards it to `{base}/api/v1/{path}?{query}` with
`Authorization: token …` and only `Accept`, `Content-Type` and `If-*` headers of the
caller's, never follows a redirect, and streams the answer back (status, `Content-Type`,
`Content-Disposition`, `Link`, `X-Total-Count`, `Location`; at most 64 MiB). Writes are
audited (`forgejo_call`, with the route template), reads counted.

### 3.1 The route catalogue (`internal/server/fjscope`)

`fjscope.Classify(ctx, Request, Resolver) (fjaccess.Need, error)` decides what a call needs
from the method, the escaped path (below `/api/v1`), the query and, for the routes that need
it, the body. Rules:

* The path must be canonical: non-empty segments, no `.` or `..`, valid percent-encoding, no
  encoded `/`, `\` or NUL anywhere, only URL path characters; owner and repository segments
  are lower-cased and must be valid names. The query is checked the same way.
* `GET` and `HEAD` read, `POST`, `PUT`, `PATCH`, `DELETE` write, except the rendering calls
  (`POST /markdown`, `/markdown/raw`, `/markup`), which read; any other method is refused.
* Every operation of Forgejo's API description is classified (a test reads the list in
  `fjscope/testdata/routes.txt`); anything else is refused: "aqmas does not know this route".
* A repository is named by `/repos/{owner}/{repo}/…` or `/repositories/{id}` (resolved); its
  current name is confirmed with the Resolver (a renamed or transferred repository is the
  grant's only under its new name).
* Bodies the decision depends on are read whole (≤ 8 MiB), parsed strictly (no duplicate
  keys, valid UTF-8, one value) and forwarded re-serialised (`Need.Body`): contents (workflow
  paths), `PATCH /repos/{o}/{r}` (`name` → `delete`), pull request reviews (`event`
  `APPROVED` → `approve`), and the creating calls (the new repository's name must be in the
  grant).
* What a new branch, tag or release starts from (`old_ref_name` or the older
  `old_branch_name`, `target`, `target_commitish`) must be a branch or tag the repository
  has. The broker asks Forgejo for it by name (the branch, then the tag; a plain name is the
  branch when both exist) and forwards its full name (`refs/heads/NAME` or
  `refs/tags/NAME`), which is what Forgejo's answer then shows; `old_branch_name` goes on as
  `old_ref_name`, and both at once are refused. Empty is the default branch. Refused
  whatever exists: a pull request's or AGit ref, a revision expression, and a name git could
  read as a commit ID (4 or more hex digits, or ending in `-g` and hex digits as
  `git describe` prints). Decision
  [`261224-202523-01`](decisions/261224-202523-01-forgejo-ref-sources-by-lookup.md).
* Merging a pull request or updating its head (`POST …/pulls/{n}/merge`, `…/update`) needs
  `workflows` when the pull request changes a workflow file. The broker reads the list of
  changed files first, page after page until an empty one (a Forgejo set to small pages
  answers with fewer entries than asked for); more than 1000 files or 100 pages, or a list
  that cannot be read, refuses the call.

## 4. The CLI

`aqmas fj` gets (or reuses) a grant like `aqmas gh` and makes the calls itself; no child
process and no local proxy.

* `aqmas fj api [-X METHOD] [-H 'Name: value'] [-f key=value]… [--input FILE|-] PATH` prints
  the response body (JSON as received); a status ≥ 400 exits 1 after printing it.
* `aqmas fj issue create --title T (--body B | --body-file F) [--label L]…` (§2.6; prints the
  URL); `issue list [--state open|closed|all] [--label L] [--limit N]`; `issue view N
  [--comments]`; `issue comment N (--body B | --body-file F)`; `issue close|reopen N`.
* `aqmas fj pr list|view N|create --head H --base B --title T [--body …]`.
* `aqmas fj run list [--limit N]`; `run view ID` (the run and its jobs); `run log JOB`.
* `aqmas fj show` (the item, live grants), `aqmas fj end` (end this host's grants).
* Common flags: `--item PATH`, `--repo OWNER/NAME` (repeatable; without it, the repository
  in the API path, else the `git remote` of the current directory whose host is the
  item's), `--access`, `--cap`, `--ttl`, `--why`, `--json` (raw output for the curated
  commands).

MCP: `aqmas_forgejo_api` (method, path, body, repositories, access, caps, why) and
`aqmas_forgejo_issue` (repository, title, body, labels, why).

## 5. Threats (beyond GitHub's)

* **A compromised host** can ask; it gets nothing without a card, and with a grant only what
  the grant names. Issues it files carry its name in the footer.
* **The bot** is the ceiling: a stolen token (only from the bastion's sealed store) is the
  bot's reach, not the owner's. The owner keeps the bot out of repositories agents should not
  touch.
* **Pushes over SSH** bypass the API checks by design; workflow files arrive that way too.
* **Renames and redirects**: names are confirmed current before the grant check; redirects
  are passed back, never followed.
* **Workflow code by other routes.** Forgejo, unlike GitHub, does not refuse ref updates that
  change workflow files. So branches, tags and releases are made only from a branch or tag
  of the repository by name (never a pull request's ref, an AGit ref or a commit ID), and
  merging or updating a pull request whose files include a workflow file needs `workflows`.
  Git reads a plain name in several ways and reads some names as commit IDs, so the broker
  confirms with Forgejo that the name is a branch or tag, sends the full ref name, and
  refuses a name git could read as a commit ID even where a branch or tag has it (§3.1).
* **Bodies Forgejo reads differently.** Forgejo takes a token or `sudo` from a form or
  multipart body as well as the query: form bodies are never forwarded, multipart only to an
  attachment upload with the single part `attachment`; bodies a decision reads are
  forwarded as parsed (JSON keys equal after case folding are refused).
* **Lookups.** A repository the grant does not name is refused before the broker asks
  Forgejo about it, so a grant does not reveal which repositories the bot can see. A
  repository or team named by ID (`/repositories/{id}`, `/teams/{id}`) has to be looked up
  first: when the grant does not cover what the ID stands for, the refusal is the one for an
  ID Forgejo does not know and names nothing.
* **Runner registration tokens** are a lasting credential Forgejo makes on first read: reading
  one counts as a write (audited) and needs `admin`, `org` or `user`.

## 6. The container registry

Decision [`261215-142624-01`](decisions/261215-142624-01-forgejo-registry.md), Forgejo #18.
Agents push and pull container images on Forgejo's registry as the bot, through aqmas:

```sh
aqmas fj registry push forge.example.com/acme/dev:ruby4.0 --why "share the dev image with the fleet"
aqmas fj registry pull forge.example.com/acme/dev:ruby4.0 --why "use the shared dev image"
aqmas fj registry --owner acme --access write --why "push the build's images" -- \
    sh -c 'docker tag app "$AQMAS_REGISTRY/acme/app:1.2" && docker push "$AQMAS_REGISTRY/acme/app:1.2"'
```

### 6.1 Setting it up (the owner)

* The bot's token needs `write:package` (or `read:package` for pulls only), and the bot
  needs package write on the organisation (§1).
* The item's bounds must include the capability `registry`. New items have it. Items made
  before have their capabilities listed explicitly, so add it with a bounds change. An owner
  is within the bounds when the repository patterns cover `owner/*` (`*/*` does).
* **Registry address** (`registry_url` in the bounds): `https://HOST[:PORT]`, lower case,
  without a path. Empty means the base URL's host. Use it when long uploads must avoid a
  proxy or ingress that cuts them (for example `https://forge.example.com:8443`, a port that
  reaches Forgejo directly). The bot's token is sent there, so it is signed with the bounds;
  changing it ends the item's grants. The registry is at `/v2/` of that address. Hosts on
  an aqmas older than the registry do not see the field and send their binding back
  without it; the broker accepts that (the item's revision still has to match).

### 6.2 Grants

A registry grant has the capability `registry` and names the **owners** (users or
organisations) whose registry it reaches: `FJRequestIn.registry`, `FJGrant.registry`. Owners
and the capability always go together. `read` pulls (manifests, blobs, tags, referrers);
`write` also pushes (upload sessions, manifest PUT). Deleting a manifest or a blob also
needs `packages` (high risk). A repository grant does not reach the registry, and a
registry grant does not reach repositories. The card lists the owners ("Container registry
of"), and the owner may approve fewer. The signed record (`forgejo-approve`, `-deny`,
`-revoke`, `-standing-revoke`) gains `requested_registry` and `registry` only when the
request named owners.

### 6.3 The broker: `ANY /fj/v2/{path}`

With `X-Aqmas-Grant: GRANT` (the host's own live grant, from its enrolment and address):

* `fjscope.ClassifyRegistry` parses the path from its end: `…/manifests/{tag|digest}`,
  `…/blobs/{digest}`, `…/blobs/uploads/`, `…/blobs/uploads/{uuid}`, `…/tags/list`,
  `…/referrers/{digest}`. What precedes it is the repository name. Its components follow the
  distribution spec, and the first is a Forgejo owner. Refused: `_catalog`,
  percent-encoding, `.`, `..` and empty segments, unknown routes, a method the route does
  not take, unknown or repeated query keys (`digest`, `mount`, `from`, `n`, `last`,
  `artifactType` where they belong). The query is forwarded re-encoded. A mount whose `from`
  owner the grant does not reach is forwarded as an ordinary upload.
* The bot's credential: the broker asks `/v2/` without one. On a `Bearer` challenge it
  fetches a token from the realm with the bot's login and token, but only when the realm is
  on the registry's or the Forgejo site's origin. It keeps that token in memory for at most
  10 minutes. On a `Basic` challenge it uses the login and token directly. A `401` on a call
  without a body: the broker exchanges again and repeats the call once.
* Only `Accept`, `Content-Type`, `Content-Range`, `Range` and `If-None-Match` go upstream.
  Back come `Content-Type`, `Content-Length`, `Content-Range`, `Range`, `Accept-Ranges`,
  `Docker-Content-Digest`, `Docker-Upload-UUID`, `Docker-Distribution-API-Version`, `ETag`,
  `Last-Modified`, `OCI-Subject`, `OCI-Filters-Applied`, `Link` and `Location` (made
  relative when it points at the registry or the site; any other address, such as a storage
  service's signed link, is passed back as it is), and `X-Aqmas-Grant-Used`. Never
  `WWW-Authenticate`. Redirects are not followed.
* Bodies stream both ways, with no size limit. A call ends after 5 minutes without a byte
  in either direction, and after 8 hours in any case. The registry's answer to a finished
  upload may take up to 15 minutes.
* Refusals come in the registry's error shape (`{"errors":[{"code":"DENIED",…}]}`), with
  `X-Aqmas-Error` and, for `no_grant`, `X-Aqmas-Needs` (`--owner O`, `--access write`,
  `--cap packages`).
* Limits per host: 1200 calls a minute, 16 at once (apart from the API proxy's). Every call
  is counted on its grant. A manifest written or deleted, and a blob deleted, are audited
  (`forgejo_registry_write`). Refused writes are audited (`forgejo_call_refused`).

### 6.4 Long transfers

A call is checked when it starts and runs to its end even if the grant expires meanwhile;
each new call needs a live grant. The owner's **Revoke** cuts the grant's calls in flight at
once. Every 15 seconds a call in flight also looks at its grant again and is cut when the
owner has taken it back by any other route: Revoke of the "don't ask again" grant that
approved it or of another grant that rule approved (either ends the rule and every grant it
approved), the host's enrolment revoked, its admission or the organisation's policy
changed, the item's bounds or token changed, or the item deleted. Only the grant's natural
end and the host's own `aqmas fj end` let calls run on. The CLI asks for the next grant
before the current one ends (§6.5).

### 6.5 The CLI

`aqmas fj registry` starts a registry on `127.0.0.1` (a random port) that answers only a
random per-run password (user `aqmas`; a `Basic` challenge otherwise). It answers `/v2/`
itself, refuses browser requests (an `Origin` header, or a `Host` other than
`127.0.0.1:PORT` or `localhost:PORT`, as after DNS rebinding), and forwards every other `/v2/` call to `/fj/v2/` with the
grant. It never forwards `Authorization`. Docker treats `127.0.0.0/8` as an insecure
registry by default (plain HTTP). Podman needs `--tls-verify=false`.

* A per-run `DOCKER_CONFIG` (in `$XDG_RUNTIME_DIR`, mode 0700, removed at the end) holds the
  password for that address only. It keeps the user's `currentContext`, aliases and plugin
  settings, and links `contexts` and `cli-plugins`. It never copies the user's credentials.
  `REGISTRY_AUTH_FILE` names the same file; `AQMAS_REGISTRY` is `127.0.0.1:PORT`.
* `push [HOST/]OWNER/IMAGE[:TAG]`: tags the local image as `$AQMAS_REGISTRY/OWNER/IMAGE:TAG`,
  pushes it (a `write` grant on the owner) and removes that alias. `HOST` must be one of the
  item's (the site's host, the registry address's, the clone hosts).
* `pull [HOST/]OWNER/IMAGE[:TAG]`: pulls it (a `read` grant), tags it `HOST/OWNER/IMAGE:TAG`
  (the site's host when none is given), removes the alias and prints the name.
* `--owner OWNER … [--access read|write] [--cap packages] -- COMMAND`: runs any command with
  that environment (read by default).
* Grants: an open grant that covers the request is reused. When a call comes in during the
  grant's last 5 minutes (or the last half of a short grant), the CLI looks for a later
  grant or asks for a new one with the same `--why`, and keeps using the current grant
  meanwhile. After it ends, calls wait for the new one. A denial or an unanswered request
  ends the asking for that run: calls already under way finish, new ones are refused.
* Refusals are printed once, with the flags that would allow the call.

Not supported yet: a docker credential helper; an MCP tool; pushing from a BuildKit
`docker-container` builder (it cannot reach the host's 127.0.0.1: build, then push); a
docker daemon that does not share this host's 127.0.0.1 (one on another machine or in a
virtual machine, or rootless docker without host loopback).
