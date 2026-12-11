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
| `account` | the bot's account-wide lists and searches: its repositories and organisations by name, notifications, stars and watches, issue, repository and user search, other users' and organisations' public data | normal |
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

Site administration (`/admin/…`) and ActivityPub are never proxied.

### 2.5 Bounds and limits

As GitHub's (`repositories`, `levels`, `caps`, `wildcards`, `max_repositories`, TTLs,
`standing_cap_seconds`), plus `issues` (may hosts file issues with their exact text, §2.6;
default on). Per host: 30 requests an hour, the shared pending limit, 10 issues an hour;
proxy 600 calls and 60 writes a minute, 16 in flight; per grant 1500 calls an hour. Request
bodies 8 MiB, responses 64 MiB.

### 2.6 Issues filed with their exact text

`POST /v2/forgejo/issues {item, binding, repository, title, body, labels, reason}` needs no
grant. The broker checks the item's bounds (`issues` on, the repository covered), the form
(title ≤ 255 characters on one line; body ≤ 64 KiB with the footer; ≤ 10 labels; no control
characters but newlines and tabs; no bidirectional controls). Labels are resolved when the
issue is filed (the item's bucket may be closed when the request arrives): a label the
repository lacks makes filing fail after approval, with that reason. It
appends the footer `\n\n---\n_Filed through aqmas by an agent on HOST (Ref REF)._` and puts
up a card: the repository, the title, the body as plain text, the labels, the host and the
reason. The owner approves or denies; the text cannot be edited (deny with a reason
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
* **Bodies Forgejo reads differently.** Forgejo takes a token or `sudo` from a form or
  multipart body as well as the query: form bodies are never forwarded, multipart only to an
  attachment upload with the single part `attachment`; bodies a decision reads are
  forwarded as parsed (JSON keys equal after case folding are refused).
* **Lookups.** A repository the grant does not name is refused before the broker asks
  Forgejo about it, so a grant does not reveal which repositories the bot can see.
* **Runner registration tokens** are a lasting credential Forgejo makes on first read: reading
  one counts as a write (audited) and needs `admin`, `org` or `user`.
