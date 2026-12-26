# GitHub access through an aqmas proxy

**Design · 2026-11-30 · phase 1.** Owner decisions:
[`261130-120027-01`](decisions/261130-120027-01-github-pat-proxy.md) and
[`261130-134500-01`](decisions/261130-134500-01-github-owner-answers.md); design records
`261130-120027-*` and `261130-134500-*`; the guided setup, check again and rotation
`261130-220718-*`. Wire contract: [API.md](API.md#github-proxy). An
earlier GitHub App design (`261130-104617-*`) is superseded and deferred.

The owner must reach **every repository their account can reach**, including organisations
that will not install a GitHub App, and "everything currently possible should be possible, but
approved via aqmas". So aqmas holds one owner-created **classic personal access token** (PAT)
in its sealed store, and the token **never leaves the bastion**. Agents get time-boxed grants
for named repositories at a level, plus capabilities; `aqmas gh` runs `git`, `gh` or `curl` on
the host through a loopback proxy that forwards each GitHub call over the mutual-TLS agent
channel to aqmasd, which checks the call against the grant and injects the token, as the
Cloudflare proxy does ([CLOUDFLARE.md](CLOUDFLARE.md)).

```sh
aqmas gh --why "push the fix for issue 42 and open the PR" --access write \
    -- sh -c 'git push -u origin fix-42 && gh pr create --fill'
```

(Without `--repo` the CLI takes the `github.com` remotes of the current git repository; without
`--item` the broker uses the host's only GitHub item.)

**Everything acts as the owner**: pushes, pull requests, comments, reviews and approvals show the
owner's account. An approval through aqmas is therefore indistinguishable on GitHub from one the
owner gave in person, which is why approving pull requests is a high-risk capability.
Organisations' own rules still apply to the token: an organisation with SAML SSO needs the token
authorised for it on GitHub, and an organisation may restrict or forbid classic PATs.

## 1. The Vault item

A Vault item of kind **`github`** (for example `personal/github/owner`) under an ordinary
application service holds:

* **the main token**, a classic PAT. Recommended scopes, so that every capability can work:
  `repo`, `read:org`, `gist`, `notifications`, `user`, `read:packages`, `project`,
  `delete_repo`, `admin:repo_hook`, `admin:org`, `admin:public_key`, `admin:gpg_key`,
  `admin:ssh_signing_key`, `codespace` — **not** `workflow`;
* **optionally a workflow token**: the same scopes plus `workflow`, used only by grants with the
  `workflows` capability (§3.4). Without it, `workflows` is offered only when the main token has
  the `workflow` scope (and then nothing on GitHub's side keeps ordinary writes away from
  workflow files: the item and every `write` card say so);
* public metadata: the login and user ID both tokens authenticate as, each token's scopes
  (`X-OAuth-Scopes`), expiry (`github-authentication-token-expiration`) and digest (first 8
  bytes of SHA-256, hex), when they were checked;
* **bounds**, signed (§2.5).

A missing scope surfaces as GitHub's own refusal (403 or 404). When GitHub's answer names the
scopes it wanted (`X-Accepted-OAuth-Scopes`) and the token lacks them, aqmasd adds
`X-Aqmas-Warning: the token lacks the scope ...` and `aqmas gh` prints it, so the owner knows to
replace the token with one that has it.

**Storage** (decision `-02` of 261130-134500): the tokens are one sealed record in the item's
own bucket, stored the way SSH keys are: a `signer_keys` row with the scheme `github-pat` (its
`public_key` a random 32-byte item identifier), bucket kind `signer`, record role `signer-key`
bound to the set, scheme and identifier, plus a marker table `github_items`. Rekey, recovery,
the drill, the bin and purge treat it like any signer. No scheme `github-pat` exists in the
signer registry, so `aqmas sign`, `aqmas ssh-agent` and every signer route answer `not_found`
for it; env and secret routes never resolve a set with a signer row. No route returns a token;
there is no reveal.

**Entering and replacing.** The page encrypts pasted tokens to a one-time broker key (Vault
transport encryption, purpose `github-pat`). Before the tap the broker calls `GET /user` with
each token and returns login, user ID, scopes and expiry (both must be the same user). One tap
(`github-create`) signs those facts and the initial bounds; the record is sealed to the new
bucket's public key. **Replace** (`github-replace`) takes new tokens of the same user ID and
bumps the revision, ending grants. The page around these two taps is a guided flow (§1.1-1.3,
decision `261130-220718-01`); the taps, the signed facts and the routes they use are unchanged.

### 1.1 The guided setup

Vault → Add item → GitHub, also reached at `#/vault/new-github`, from the Vault's empty pane
while no GitHub item exists ("Set up GitHub…"), from search ("Set up GitHub"), from Help, and
named by `aqmas gh`'s `not_found` message. It starts in a service with the slug `github` when
one exists. Five steps, one tap:

1. **What it is**: one classic token of the owner's account, never on a host, every call checked
   against a grant, everything acts as the owner; why classic (fine-grained tokens and GitHub
   Apps reach only organisations whose owners approve them); SSO and organisations that forbid
   classic tokens.
2. **Main token**: a link opens GitHub's new-classic-token page in a new tab with the
   recommended scopes ticked and a note `aqmas main token (ORG/SERVICE), DATE`:
   `https://github.com/settings/tokens/new?scopes=repo,read:org,...&description=...`. The
   `scopes` (comma-separated) and `description` parameters are **community-documented, not in
   GitHub's documentation** (GitHub documents prefill parameters only for fine-grained tokens),
   so the page also lists the scopes to check by hand and says what to do if nothing is ticked.
   Expiration: **90 days** recommended (aqmas reminds ten days before; "No expiration" works but
   a leaked token stays valid). Keep GitHub's tab open until the item exists (GitHub shows a
   token once). The paste field judges the string's shape as it is typed, before anything is
   sent: `github_pat_` (fine-grained) and `ghu_`/`ghs_`/`ghr_` (app tokens) are refused, `gho_`
   (an OAuth token such as `gh auth token`'s) and other shapes are warned about.
3. **Workflow token (optional)**: why it exists (GitHub refuses pushes that touch
   `.github/workflows` from a token without `workflow`; aqmas cannot see the paths in a pushed
   pack), its own link (the same scopes plus `workflow`, note `aqmas workflow token ...`), the
   same expiry as the main token. Skipping it means agents cannot change workflow files.
4. **What GitHub says**: one `POST /api/ui/github/check` (both fields cleared at the click),
   then in plain words: the account it acts as; each recommended scope ticked or missing; for
   each missing scope what GitHub will refuse and which level or capabilities (§1.2's table)
   stop working fully; extra scopes nothing needs (with the narrower one that would do); the
   expiry with its date. **Refused** (the setup cannot go on): GitHub reported no scopes (a
   fine-grained token), a workflow token without `workflow`, an expired token, two accounts.
   `workflow` **on the main token** is shown red with its consequence (any write grant can
   change workflow files, and through them reach the repository's secrets) and going on needs
   an explicit tick. Missing scopes are warnings, never refusals: the owner may choose a smaller
   token.
5. **Name and limits**: name and slug (`GitHub`/`github` by default), the bounds editor with
   the defaults of §2.5; a capability the token cannot fully serve is marked "the token lacks
   SCOPE" (still offered: GitHub refuses what the scope does not allow). Approve within five
   minutes of the check (the sealed packet is kept that long). One tap.

### 1.2 What each scope is for

| Scope | Without it GitHub refuses | Level / capabilities affected |
|---|---|---|
| `repo` | private repositories, and writes to public ones (`public_repo` covers public ones only) | `read`, `write`; `approve`, `actions`, `secrets`, `admin`, `forks`, `create` |
| `read:org` | organisation membership and teams (gh reads them) | `account` |
| `gist` | gists | `gists` |
| `notifications` | notifications | `account` |
| `user` | profile, emails, follows | `user`, `account` |
| `read:packages` | packages through the API | none of §2.2 |
| `project` | Projects | `write` (project changes), `account` |
| `delete_repo` | deleting repositories | `delete` |
| `admin:repo_hook` | repository webhooks | `admin` |
| `admin:org` | organisation administration | `org` |
| `admin:public_key` | the account's SSH keys | `user-keys` |
| `admin:gpg_key` | the account's GPG keys | `user-keys`, `user` |
| `admin:ssh_signing_key` | the account's SSH signing keys | `user-keys` |
| `codespace` | Codespaces | `secrets`, `user`, `user-keys` |
| `workflow` | changes under `.github/workflows` | `workflows` (the workflow token only) |

A parent scope covers its children (`admin:org` covers `write:org` and `read:org`, `repo`
covers `public_repo`, ...), as GitHub nests them; `X-OAuth-Scopes` reports only the parent. The
table is `web/src/ghscopes.ts`; it describes, it decides nothing: what a call needs is §3.3's.

### 1.3 Status, check again, rotation, expiry notices

The item's **status panel** shows the account, each token's digest, its scopes against the
recommended ones ("12 of 14 recommended scopes; missing ..."), its expiry with the days left,
when GitHub last confirmed the tokens (`checked_at`), and the setup's warnings for the stored
records ("To look at").

**Check again** (`POST /api/ui/github/recheck`, decision `261130-220718-02`): no tap and
read-only. The broker opens the sealed record (the item's bucket must already be open: a live
grant or rule, or a Reopen; otherwise 423 and the page says the bucket is closed, not that the
token is bad), calls `GET /user` with each token and answers what GitHub says now: whether it
still accepts each token, whether it is still the item's user, and the scopes and expiry GitHub
reports now, set against the sealed ones (a classic token's scopes can be edited on GitHub
without changing the token; `workflow` added to the main token there is called out). Only a
401 means the token is bad (deleted, regenerated or expired on GitHub: `refused`, red, with
"Replace the tokens…"); rate limiting (429, or 403 with no requests left), any other status or
an unreadable answer, and no answer at all are warnings to try later (decision
`261130-222617-01`). Nothing signed changes: not the token records, the bounds or the
revision; only `checked_at` moves, and only when every token answered as the item's user. If
the item's tokens changed between reading its records and using them (a Replace meanwhile) the
answer is 409 and nothing is recorded; the page also drops an earlier answer once the item
holds other tokens. Audited `vault_github_check`; at most one check per item every ten seconds
(a 423 does not count).

**Replace, guided** ("Replace (rotate)…"; "Replace now…" when a token is within ten days of
expiry; "Replace the tokens…" after Check again found a token refused): new tokens first (the
same prefilled links; "Generate new token", not "Regenerate", which changes the old token's
value at once and makes calls fail until the Replace), paste, check (the same plain words, plus:
the same account is required, the very tokens the item holds are refused, the scope changes
against the old main token, and a token with `workflow` is required while the bounds offer
`workflows`), one tap. Afterwards the item reminds the owner to delete the old token(s) on
GitHub (`https://github.com/settings/tokens`), naming the old digests and notes, until "Done:
deleted" (page memory only).

**Expiry notices**: from 09:00 on the broker's local clock, once an hour, the serving broker
looks at every live GitHub item; a token that expires within ten days, or expired at most three
days ago, gets a notification (`aqmas: the GitHub main token of ORG/SERVICE/NAME expires in 4
days (4 Dec 2026): make a new one and Replace it in the Vault`), linking to the item, at most
once a local day per token. The day of the last notice is kept in the store
(`github_expiry_notices`), so a restart does not repeat it.

## 2. Requests, cards, limits

### 2.1 What an agent asks

`aqmas gh [--item PATH] [--repo OWNER/NAME ...] [--access read|write] [--cap NAME ...] [--ttl D]
--why ... -- COMMAND`:

* `--item`: the Vault item; without it the broker uses the one `github` item among the
  organisations admitting the host (`not_found` when there is none or more than one);
* `--repo`, repeated: exact names (`owner/*` only where the bounds allow wildcards). Without
  `--repo` the CLI reads `git remote -v` in the current directory, takes the `github.com`
  remotes (HTTPS and SSH forms), prints them and sends them as exact names: the card always
  shows exact names;
* `--access`: `read` (default) or `write`;
* `--cap`, repeated: capabilities (§2.2);
* `--ttl`: default the bounds' default (1 h).

A live grant is reused like an SSH login grant: later `aqmas gh` calls on the same host for the
same item, repositories covered, a level not above and capabilities a subset reuse it without a
tap and without `--why`, until it expires or is revoked.

### 2.2 Levels and capabilities

Levels (on the granted repositories only): **`read`**, every read; **`write`**, `read` plus
ordinary writes: push, branches, tags, contents, releases and assets, LFS, issues, pull requests
(create, edit, comment, review without approving, merge), files attached to them (`gh ...
--attach`), labels, milestones, checks, statuses, reactions. Of Projects, `write` together
with `account` puts an issue or pull request of a granted repository on a project and takes it
off again; nothing else about a project can be changed (§3.3). The `write` card warns
that pushes start workflows, which may use the repository's secrets.

Capabilities add what a level does not:

| Capability | Allows | Risk |
|---|---|---|
| `account` | account-wide lists and harmless account state: your repositories and organisations by name, the metadata of the repositories in an owner's repository list (description, visibility, dates, languages, topics, licence, settings, counts: what `gh repo list` shows, §3.3), notifications, stars, watches, follows, issue and repository search, other users' public data, projects by name, and with `write` putting an issue or pull request of a granted repository on a project or taking it off (no other change to a project, §3.3); never the content of repositories outside the grant (code search and GraphQL traversal stay limited to granted repositories) | normal |
| `gists` | your gists: read, create, edit, delete | normal |
| `forks` | fork a granted repository (the fork must also be granted for pushes) | normal |
| `approve` | approve pull requests as you | **high** |
| `actions` | run, re-run and cancel workflows; delete runs, logs, artifacts and caches | **high** |
| `workflows` | change files under `.github/workflows` (the workflow token, §3.4) | **high** |
| `secrets` | Actions, Dependabot, Codespaces and environment secrets and variables; creating Codespaces (they receive Codespaces secrets) | **high** |
| `admin` | repository settings and visibility, archiving, branch protection, rulesets, webhooks, deploy keys (they outlive this grant), collaborators and invitations, environments, Pages, runners, security settings; also reading webhooks, collaborators, invitations and runners | **high** |
| `delete` | delete, transfer or rename repositories | **high** |
| `create` | create repositories (each named in the grant), also from templates | **high** |
| `org` | administration of an organisation that owns a granted repository: settings, members, teams, organisation secrets, variables and webhooks | **high** |
| `user` | your profile, settings, emails, blocks, social accounts, status | **high** |
| `user-keys` | adds keys that outlive this grant (an SSH key is git access to every repository you can reach), GPG and signing keys, repository access of installations, Codespace exports, and exporting repositories (user migrations) | **high** |

A grant with a high-risk capability: red card, TTL at most 1 h, never "don't ask again", never in
a batch or window. Nothing is refused for ever: every call the token can make maps to a level
and capabilities, and a call aqmas cannot attribute to the grant is refused until a grant covers
it (§3.3).

### 2.3 Refusals before a card

The broker resolves the item for the host's admission (404 / `not_admitted`), then answers 403
`forbidden` with a precise message and no card when the request is outside the bounds (a
repository outside the patterns, a level or capability not offered, a wildcard not allowed, too
many repositories, a TTL over the maximum). Repositories are not looked up: aqmas does not tell
whether one exists. Refusals are audited (`github_refused`), not pushed, and count towards the
host's hourly limit; the CLI exits 3.

### 2.4 The card and the signature

Organisation › service › item and the login the calls act as ("acts as you"); the host, class
and address; each repository on its own line (a wildcard red); the level; each capability with
the page's own words, high ones red; the TTL; "the token stays on the bastion; revoking stops the
next call"; the Ref; the reason, marked unverified. The owner may **narrow**: untick
repositories or capabilities, lower `write` to `read`, shorten the TTL, choose "don't ask again".
Never widen.

The signature is a v3 Vault review canonical, actions `github-approve`, `github-deny`,
`github-revoke` and `github-standing-revoke`; the request record (API.md) binds the item, its
revision and login, the host binding, the requested and approved repositories, level and
capabilities, the TTL and the standing choice. The broker rebuilds it at finish and applies
only if byte-identical.

### 2.5 Pre-approval, bounds, limits

No policy-auto. **"Don't ask again"** for any non-high-risk request: 1, 6 or 24 hours, or 3, 7
or 30 days, up to the item's `standing_cap_seconds`, 0 (off) for a new item, and the configured
ceiling (`[ttl] rule_max_hours`, 24 hours unless set). The owner sets the limit up to that
ceiling; one set under a higher ceiling is kept when the ceiling is lowered (a bounds change may
keep it, not raise it), but rules and the card stop at the ceiling (decision
`261217-163555-01`; Forgejo and Linear items alike). A rule matches the same enrolment and
address, item revision, repositories covered by the approved ones, a level not above, capabilities
a subset and a TTL within the approved one. It keeps the item's bucket open while it lives
(BUCKETS.md §5); after a restart the first matching request is a card whose tap re-arms it.
It ends at its time, on its own Revoke, and when the owner revokes the grant it came with or a
grant it approved (the other grants it approved end too; Forgejo and Linear items alike). A
grant the host ends itself leaves the rule.
Batches and approval windows never decide GitHub requests.

Bounds, signed at `github-create` and changed by `github-bounds` (one tap, revision bump that
ends the item's grants, rules and pending requests):

| Bound | Default | Range |
|---|---|---|
| `repositories` (patterns a request may name: `owner/name`, `owner/*`, `*/*`) | `*/*` | 1-100 |
| `levels` offered | `read`, `write` | `read` or both |
| `caps` offered | all (`workflows` only with a token that can use it) | any |
| `wildcards` (may a request name `owner/*`) | false | |
| `max_repositories` per request | 10 | 1-100 |
| `default_ttl_seconds` / `max_ttl_seconds` | 3600 / 3600 | 60-28800; high-risk grants ≤ 3600 |
| `standing_cap_seconds` | 0 | 0 to `[ttl] rule_max_hours` (24 hours unless set; at most 2592000) |

Per host: 5 pending (shared with every kind), 30 GitHub requests an hour; proxy 600 calls and 60
writes a minute, counted before any work (refused calls count too), and at most 16 calls in flight.
Per grant: 1500 calls an hour, the broker's own ID lookups for it included, so no grant can spend the owner's own GitHub rate
limit (5000 an hour for a classic token). The broker's lookup caches hold at most 10000 entries
each. Bodies: 8 MiB, streamed up to 2 GiB for git packs and release assets and up to 100 MiB
for an attachment.

## 3. The proxy

### 3.1 On the host: `aqmas gh -- COMMAND`

The CLI gets (or reuses) a grant, starts a **local proxy** and runs COMMAND as its child (not
`exec`), exiting with its status. The proxy:

* listens on `127.0.0.1:<random port>` and accepts only requests that carry a per-run bearer
  (32 random bytes) as proxy credentials (`Proxy-Authorization: Basic` of `aqmas:<bearer>`), and
  refuses any with a browser `Origin`;
* holds a **per-run CA** (ECDSA P-256, key in memory only, valid one day, name-constrained to
  the three GitHub hosts) and makes leaf certificates for `github.com`, `api.github.com` and
  `uploads.github.com`;
* on `CONNECT` to one of those three hosts terminates TLS and forwards every request on the
  connection to aqmasd (§3.2) with the host's client certificate and `X-Aqmas-Grant`, streaming
  bodies both ways; on `CONNECT` to any other host opens a blind tunnel (release asset and LFS
  downloads redirect to pre-signed storage URLs; the child's other traffic keeps working);
  plain `http://` requests are refused;
* drops the client's `Authorization`, `Cookie` and `Proxy-*` headers and forwards only `Accept`,
  `Accept-Encoding`, `Content-Type`, `Content-Encoding`, `Content-Length`, `Git-Protocol`,
  `User-Agent`, `X-GitHub-Api-Version`, `If-None-Match`, `If-Modified-Since`, `Range`, and two
  with a check on the value (`api.GHForwardHeader`, decision `261223-144245-01`): `Time-Zone`
  on `api.github.com`, when it is one IANA zone name (GitHub stamps what a write creates in
  that zone), and `GraphQL-Features` on `POST api.github.com/graphql`, cut down to the
  feature names aqmas lists, today `merge_queue` (gh sends it with every call). aqmasd
  applies the same list and checks (§3.2), since a host can call it without this proxy;
* refuses a call with a method-override header (`X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`; 400), which aqmasd refuses too, and says on stderr, once per run and
  header, which other request header was not sent to GitHub (`gh api -H 'X-Custom: 1'`, a
  `GraphQL-Features` name that is not listed, a `Time-Zone` that is not a zone name). Dropped
  without a word: `Authorization`, `Cookie`, `Proxy-*`, the connection's own headers,
  `Pragma`, `Cache-Control`, `Accept-Language`, `Sec-*` and gh's client-side cache settings
  (`X-GH-Cache-TTL`);
* prints aqmas's refusals and warnings (`X-Aqmas-Error`, `X-Aqmas-Warning`, `X-Aqmas-Needs`) to
  stderr as they happen, so the agent sees which grant would cover a refused call.

The child's environment is the CLI's own plus:

| Variable | Value | For |
|---|---|---|
| `HTTPS_PROXY`, `https_proxy` | `http://aqmas:<bearer>@127.0.0.1:<port>` | gh, curl, most clients |
| `NO_PROXY`, `no_proxy` | the inherited value without GitHub hosts | |
| `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` | a bundle: the system's roots plus the per-run CA | Go (Linux), OpenSSL, curl, Python |
| `NODE_EXTRA_CA_CERTS` | the per-run CA | Node |
| `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`/`_VALUE_n` (appended) | `http.https://github.com/.proxy` = the proxy URL; `http.https://github.com/.sslCAInfo` = the bundle; `credential.https://github.com.helper` = `` (no stored token is sent); `credential.http://127.0.0.1:<port>.helper` = `` (git would otherwise hand the proxy's bearer to the user's credential store); `url.https://github.com/.insteadOf` = `git@github.com:` and `ssh://git@github.com/` | git, scoped to github.com |
| `GIT_TERMINAL_PROMPT` | `0` | git |
| `GH_TOKEN`, `GITHUB_TOKEN` | a per-run placeholder, `aqmas_placeholder_` and 32 random hex digits (gh needs a token to start; the proxy drops it). It is **not** the proxy's bearer and opens nothing: tools send this variable in `Authorization` to hosts the proxy only tunnels and print it in debug output | gh |
| `GH_HOST` | `github.com` | gh |

`GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN` are removed. The bundle and CA certificate are
public files in a 0700 directory under `XDG_RUNTIME_DIR` (or the temporary directory), removed at
exit. Nothing on the host ever holds the PAT; the bearer is worthless outside this run, and
it is in the proxy URL only (`HTTPS_PROXY` and git's `http.proxy`), never in a variable a
tool treats as a GitHub token.

**macOS** (owner, 2026-11-30): Linux first. On macOS Go programs (gh) verify TLS with the system
keychain and ignore `SSL_CERT_FILE`, so gh would not trust the per-run CA. There `aqmas gh` sets
everything above, git and curl work, and a COMMAND whose program is `gh` is refused with "gh is
not supported through aqmas on macOS yet; use git, curl or the API". A macOS route for gh is a
later spike.

### 3.2 On the bastion: `ANY /gh/{host}/{path}`

On the agent listener (mTLS required), like `/cf/client/v4/`. aqmasd:

1. checks the host (one of the three), the method (`GET HEAD POST PUT PATCH DELETE`), the escaped
   path and query (CLOUDFLARE.md §3.1 rules, and an encoded slash only where §3.3 "Paths"
   allows one; method-override headers refused);
2. asks the route catalogue (§3.3) what the call needs, reading the start of the body where a
   rule needs it;
3. picks the first offered grant that is the caller's, live, from the same address and allows
   the need; none → 403 `no_grant` with `X-Aqmas-Needs` (the `aqmas gh` flags that would);
4. needs the item's bucket open (else 423 `locked`); uses the workflow token when the grant has
   `workflows` and the item has one, else the main token;
5. forwards to `https://{host}{path}?{query}` with `Authorization: token <PAT>` (API hosts) or
   `Authorization: Basic` of `<login>:<PAT>` (git on `github.com`), streaming the body; **never
   follows redirects** (decision `261130-163000-01` on tokenised download URLs). A GET or HEAD
   whose length is not an explicit 0 is refused, and reads go upstream with no body; the agent
   listener speaks HTTP/1.1 only (decision `261130-173000-01`). Of the request's headers only
   those §3.1 lists go upstream, `Time-Zone` and `GraphQL-Features` under the same value
   checks; every other one is dropped. The path goes upstream as the
   escaped bytes the decision read, never decoded and encoded again (`%2F` stays `%2F`; a
   request target Go would have to re-escape is refused, 400 `bad_path`). A query the decision parsed (search) is forwarded as rebuilt from what
   was parsed. A body the decision had to read (GraphQL, reviews, repository creation,
   forks, LFS batches, settings) is decoded strictly (exact key names, no duplicate key at any
   level, no unknown key where the shape is known, no `Content-Encoding`) and the **re-serialised**
   JSON is what is forwarded, as `application/json`: GitHub never sees bytes the decision did not
   read the same way (decision `261130-150000-01`);
6. returns GitHub's status, body and headers except `Set-Cookie`, plus `X-Aqmas-Grant-Used` and
   any warning;
7. audits writes (`github_write`: grant, method, host, route template, repositories, status, and
   for a push its ref updates) as soon as GitHub has answered, before the answer is passed on (a
   write that cannot be audited is announced to the owner), and pushes a notice for pushes, merges
   and approvals; reads are logged, not audited. Never logged: the token, bodies. The notice
   is decided by the rule that recognises the call, not by the text of the route (decision
   `261224-203244-01-github-write-notices.md`): a push (`git-receive-pack`); a merge (`PUT
   pulls/{n}/merge` and `POST merges` over REST, by whatever write method; `mergePullRequest`
   and `mergeBranch` over GraphQL); a pull request set to merge with no further call
   (`enablePullRequestAutoMerge`, `enqueuePullRequest`); an approving review. It is sent when
   GitHub answers with a status below 300; a git or GraphQL answer can still report a refusal
   inside such an answer, which aqmasd does not read. The text is the host, what it did and
   the Ref of the grant's request, then the repositories and the detail: `aqmas: build-1
   merged [ref ABC123]: acme-dev/web pulls/7/merge`. A REST pull request merge adds
   `pulls/{n}/merge` to its audit row, whose route template reads `pulls/…`. The audit row of
   a GraphQL mutation names every mutation the operation runs, those spread from a fragment
   included. The route's
   first word and a push's object names are the caller's text: an audit row (`github_write`,
   `github_call_refused`) is one line with every control, format or invisible character of it
   written as `⟨U+XXXX⟩`, and a notice has a space for each (`docs/API.md` "Plain text").

Refusals have GitHub's error shape (`{"message":"aqmas no_grant: …","documentation_url":""}`) so
`gh` and `git` print them.

### 3.3 The route catalogue (`internal/server/ghscope`)


Every call maps to the repositories it touches (or to account or organisation state) and to a
level and capabilities; a call that maps to nothing is refused.

* **Strict inputs.** A body a decision reads (GraphQL, reviews, repository creation, generate,
  forks, `PATCH` of a repository, new codespaces, the LFS batch) is decoded token by token:
  valid UTF-8, exact keys (GitHub reads keys exactly; Go would match them ignoring case), no
  duplicate key at any depth, no trailing data, nesting at most 64. The decision is made on that
  value and the proxy forwards it re-serialised (`Need.Body`), never the bytes it was sent; such
  a body must not be compressed (400) and the call must carry no query string (400), which
  GitHub might read in the body's place. A query parameter may appear once and never as
  `key[]`. `POST /graphql` takes exactly `query`, `variables` and `operationName`.
* **Paths.** The escaped path is checked as the Cloudflare proxy checks one: a fixed set of
  characters, valid percent-escapes, no empty segment, and no segment that is or decodes to `.`
  or `..`, or decodes to a value with `\`, a NUL or `/` in it. One exception (decision
  `261223-143507-01`): gh and other clients write a ref, a branch, a tag, a label or a file
  path as one path parameter, its slashes as `%2F` (`git/refs/heads%2Ffix`,
  `contents/.github%2Fworkflows%2Fci.yml`). On `api.github.com`, under `/repos/{owner}/{repo}/`
  or `/repositories/{id}/`, the segments after `branches`, `commits`, `compare`, `contents`,
  `git/ref`, `git/refs`, `git/matching-refs`, `labels`, `readme`, `releases/tags`,
  `rules/branches`, `tarball` and `zipball` may hold `%2F` (the parameters GitHub's REST
  description marks as multi-segment, less those named by SHA, plus a label's name). Such a
  segment is read as the segments it names, so the call is classified **exactly as the same
  path written with `/`**: a `PUT` of `contents/.github%2Fworkflows%2Fci.yml` needs
  `workflows`, `compare/main...OWNER%3AREPO%3Aa%2Fb` touches `OWNER/REPO`. Every segment
  after decoding passes the checks above, so `a%2F..%2Fb`, `a%2F%2Fb` and a trailing `%2F`
  are refused, and in these tails so is a value that still holds a percent-escape after
  decoding (`%252F`: encoded twice). The owner, the repository (or its ID) and the route
  words must be written without any percent-encoding for the exception to apply, and no rule
  that reads a position (`environments/{name}/secrets`, `actions/...`, `issues/{n}/...`,
  `pulls/{n}/...`) is on a listed route, except branch protection, which is recognised
  wherever `protection` follows the first segment of the branch's name. An encoded slash
  anywhere else, and on `github.com` and `uploads.github.com`, is refused (400 `bad_path`).
* **REST under `/repos/{owner}/{repo}/...`** (and `/repositories/{id}/...`, mapped to the name
  through a cached lookup): the repository is the path's. GET/HEAD need `read`, on any route:
  a read the catalogue has no rule for is a read of the repository. Other methods need `write`
  and pass **only on a route and method the catalogue knows** (decision `261224-202332-01`):
  the capability routes below, the routes decided on their body, and a closed list of plain
  writes (`plainWrites` in `rest.go`, one line per route with its methods): issues with their
  comments, assignees, labels, locks and reactions; labels and milestones; pull requests
  (update, merge, `update-branch`, requested reviewers, review comments and replies, updating,
  deleting and dismissing a review); commit comments and statuses, `merges`,
  `branches/{branch}/rename`; git blobs, commits, tags, trees and refs; `PUT|DELETE
  contents/...`; releases, their assets and generated notes; check runs and suites; code
  scanning, secret scanning and Dependabot alerts, code scanning analyses and SARIF uploads,
  dependency snapshots, security advisories and attestations; the owner's `subscription` to
  the repository and its `notifications`. In the list a number must be a number (`issues/{n}`
  does not match `issues/anything`). Any other write under a repository is refused (403
  `refused`), as a GraphQL mutation outside the table is, because its body would be passed on
  unread: a route GitHub adds later, another method on a known route (`POST` or `PATCH` on
  `contents/...`, `PUT` on `codespaces`, `POST` on `compare/...`), a route word with a suffix
  or an escape left in it (`issues.json`), and routes left off the list because they reach
  beyond `write` on the repository (`security-advisories/{id}/forks` creates a repository;
  `secret-scanning/push-protection-bypasses`; `check-suites/preferences`). One listed route
  writes outside the path's repository: `pulls/{n}/update-branch` merges the base branch into
  the pull request's head branch, which is in a fork when the head is one; like the GraphQL
  `updatePullRequestBranch` it is attributed to the base repository alone. The capability
  routes: reading `hooks` (with their deliveries), deploy `keys`,
  `collaborators`, `invitations`, `teams` and `actions/runners` → `admin` even for GET;
  settings (`PATCH /repos/{o}/{r}`), visibility and
  archiving, `hooks`, `keys`, `collaborators`, `invitations`, `branches/{branch}/protection`
  (the branch's name may hold slashes, encoded or not), `rulesets`,
  `environments` writes, `pages` writes, `actions/runners`, `actions/permissions`,
  `vulnerability-alerts`, `automated-security-fixes`, `private-vulnerability-reporting`,
  `interaction-limits`, `autolinks`, `topics`, `properties` → `admin` (any other write method
  on `/repos/{o}/{r}` itself, `POST` or `PUT`, is refused: GitHub has taken `POST` for
  `PATCH`); `DELETE /repos/{o}/{r}`,
  `transfer`, renames (`PATCH` with another `name`) → `delete`; secrets and variables of
  Actions, Dependabot, Codespaces and environments (reads and writes), and creating codespaces
  (`POST codespaces`, `POST pulls/{n}/codespaces`: a codespace receives the Codespaces secrets)
  → `secrets`; workflow dispatch, re-runs, cancels, approvals of runs, deleting runs, logs,
  artifacts and caches, any other write under `actions/`, repository dispatches, deployment
  writes (deployments start workflows with secrets) and re-requested check suites and runs →
  `actions`; `PUT|DELETE contents/.github/workflows/...` → `workflows`; a review or review
  event with `APPROVE` → `approve`; `POST forks` → `forks`, and the fork (the body's
  `organization` or the owner's login, and `name` or the same name) is a repository the call
  touches, so the grant must name it; `POST generate` (from a template) → `create` with the new
  name. Sub-issue changes name the issue by a global ID aqmas cannot attribute and are refused
  (use the GraphQL mutations with node IDs). Issue dependency changes (any write under
  `issues/{n}/dependencies/`) name the blocking issue the same way and are refused, as the
  GraphQL `addBlockedBy` and `removeBlockedBy` are. A CodeQL variant analysis
  (`code-scanning/codeql/variant-analyses`) runs a query over the repositories its body names
  and keeps their results under the repository in the path: any write there is refused, and
  reading one repository's result (`.../variant-analyses/{id}/repos/{owner}/{repo}`) touches
  that repository too, so the grant must name it (decision `261224-201847-01`).
  **Fork network**: `compare/{base}...{head}` (and a
  single ref, `compare/{ref}`) touches the repository a side names as `OWNER:REPO:BRANCH`; a
  side `OWNER:BRANCH` of another owner names a fork aqmas cannot attribute and is refused.
  `POST pulls` (body read): a `head` `OWNER:BRANCH` of another owner needs `head_repo`, which the
  call then touches (`head_repo` `NAME` is in the head's owner), and the head's owner must own
  `head_repo`; a `base` with `:` is refused.
  `POST merge-upstream` reads the fork's parent and is refused. Every sub-path of
  `/repositories/{id}/...` follows exactly these rules.
* **Other REST**: `GET /user`, `/rate_limit`, `/meta`, `/octocat`, `/zen`, `/emojis`, `/versions`,
  `/users/{login}`, `/orgs/{org}` → any grant; `/user/repos` and `/orgs/{org}/repos` creation →
  `create` with the name from the body; `/gists*` → `gists`; adding or removing SSH, GPG and
  signing keys (`POST|DELETE /user/keys|gpg_keys|ssh_signing_keys`: an SSH key is git access to
  everything the owner reaches, and outlives the grant), `/user/migrations*` (repository
  exports), adding or removing an installation's repositories, and a codespace's `exports` and
  `publish` → `user-keys`; the owner's Codespaces secrets (`/user/codespaces/secrets*`, reads and
  writes) → `user` and `secrets`; reading keys, `/user/emails|blocks|social_accounts|interaction-limits`,
  `PATCH /user` → `user`; `/user/codespaces` → `user`, and creating or starting one also
  `secrets` (a new one names its repository by `repository_id` or `pull_request.repository_id`,
  exactly one of them, which the call then touches);
  `/orgs/{org}/...` reads at `read` with `account`, except secrets, variables, hooks, audit log,
  token and migration routes, and all writes → `org` for an owner of a granted repository;
  `/organizations/{id}/...` is resolved to the organisation's login and follows exactly the
  `/orgs/{login}/...` rules, `/user/{id}` follows `/users/{login}`;
  `/user/*` and `/users/*` reads, `/notifications`, `/issues`, `/user/starred`, follows →
  `account`. **Search**: the query is read strictly and rebuilt: tokens separated by spaces
  (tabs, other control and space characters and backslashes refused); a token is a term, one quoted
  phrase `"..."`, or an exact lower-case known qualifier (`repo:`, `is:`, `state:`, `label:`,
  `author:`, `in:`, `language:`, ...) with a bare or one quoted value, optionally negated; no
  bare `and`/`or`/`not` in any case (quote them to search for the word), no parentheses. The
  only parameters are `q`, `sort`, `order`, `per_page` and `page` (and `repository_id` for label
  search, `advanced_search=true` for issue search); `search_type` and anything else are
  refused. GitHub gets `q` rebuilt from the tokens and the parameters re-encoded
  (`Need.Query`), not the caller's query string. **An advanced issue search** (`/search/issues` with
  `advanced_search=true`, which is what `gh search issues|prs` sends; decision
  `261223-144500-01`) also reads the exact words `AND` and `OR` between two terms, and
  parentheses up to five deep, where `(` starts a term and `)` ends one (`( fix )
  repo:acme/web`, `(repo:acme/web OR repo:acme/api)`); a negated group, a parenthesis inside a
  term or an unquoted value, an operator without a term on each side and `NOT` are refused,
  and the query is rebuilt with its groups (`(fix) repo:acme/web`). Without the parameter
  they stay refused: GitHub's legacy grammar reads `(repo:acme/web)` as a word to look for
  across GitHub, not as a limit. A search is **limited** when no `repo:` anywhere is negated
  or names something that is not one `owner/name`, there is no `org:`, `user:` or `owner:`
  anywhere, and the structure proves a bound (in the advanced grammar a space is AND, and AND
  binds tighter than OR): terms joined only by AND or spaces need one bound term, terms with
  an OR among them need every term bound, a group is bound when its content is, and a single
  term is bound only when it is a `repo:` qualifier; without groups that is "at least one
  `repo:`". So `repo:acme/web OR fix` and `(repo:acme/web OR fix) is:open` are not limited,
  and `( fix OR repo:acme/api ) repo:acme/web` is. A limited issue, repository, code or
  commit search needs `read` on **every** repository a `repo:` qualifier names, inside groups
  too. Each name is resolved to the repository's current name (`Resolver.Canonical`, as for
  git and GraphQL: GitHub may answer an old name with the repository it moved to), so the
  search touches both names; a name that does not resolve is refused, and a search may name
  at most 16 (decision `261224-202935-01`). User
  and topic search need `account` whatever the qualifiers (`repo:` does not limit them);
  otherwise issue and repository search need `account`, and **code and commit search are
  refused** (they return repository content). Anything else is refused.
* **`uploads.github.com/repos/{o}/{r}/releases/{id}/assets`** → `write`.
* **`POST uploads.github.com/user-attachments/assets`** (a file attached to an issue, a pull
  request or a comment, as `gh ... --attach` uploads it; decision `261223-150000-01`) →
  `write` on the repository its `repository_id` names. Nothing in the path names a
  repository, so the query is read strictly: exactly `name` (a base name: no path separator
  or control character, at most 255 bytes), `content_type` (`type/subtype`, no parameters)
  and `repository_id` (a positive decimal number), each once; the ID is mapped to the name
  through the cached lookup `/repositories/{id}` uses. An upload without a `repository_id`,
  with one that is not a number or that does not resolve cannot be attributed and is refused
  (403); a resolved repository outside the grant, or a `read` grant, answers `no_grant` with
  the flags that would allow it. The body is the file and nothing else: the call must carry
  exactly one `Content-Type`, `application/octet-stream`, and no `Content-Encoding` (400
  otherwise), so no form, multipart or JSON body that GitHub might read as parameters is
  passed on. GitHub gets the query rebuilt from the three parameters (`Need.Query`),
  `Content-Type: application/octet-stream` and the body as sent, at most 100 MiB (413 beyond
  it, also for a body of undeclared length). Other paths on this host are refused.
* **Git smart HTTP on `github.com/{owner}/{repo}[.git]/...`** (the name resolved with
  `Resolver.Canonical`, since GitHub serves an old name from the repository it moved to: the
  call touches both names; a name that does not resolve is refused): `info/refs?service=git-upload-pack`
  and `git-upload-pack` → `read`; `git-receive-pack` → `write`. **LFS** batch: `download` →
  `read`, `upload` → `write`; locks → `write`. A repository's `archive/...`, `raw/...` and
  `releases/download/...` (GET/HEAD) → `read`. Other `github.com` paths (the website) are refused.
* **GraphQL `POST api.github.com/graphql`**, parsed against an embedded copy of GitHub's public
  schema (octokit/graphql-schema, MIT). Before validation the document's size after expanding
  fragments (memoised, so a fragment bomb costs linear time) is limited to 2000 selections and
  depth 20, at most 12 fields may share a response name in one selection (GitHub's validation
  compares them pairwise), and fragment cycles are refused, so a worst-case document classifies in tens of
  milliseconds; then one operation, no subscriptions, no introspection beyond `__typename`
  and type lookups (below), variables substituted. Validation applies GraphQL's rules except "overlapping fields can be
  merged", which GitHub reads more loosely than the specification and gh relies on (`gh pr
  edit` selects `name` on a User and on a Team under one response name); the walk judges every
  field whatever its response name (decision `261223-150000-01`). The walk is **deny by
  default**:
  * **Own and foreign.** An object is *own* when it belongs to a repository the call touches:
    the result of `repository(owner, name)` (resolved to the repository's current name with
    `Resolver.Canonical`, since GitHub answers an old name with the repository it moved to; the
    call touches both names), a node whose ID resolves to a repository, and the payload of a
    mutation, and the results of a **limited search** (owner decision 2026-12-23, record
    `261223-144500-01`): `search(query:, type:)` of type `ISSUE`, `ISSUE_ADVANCED`,
    `REPOSITORY` or `DISCUSSION` whose query is limited by `repo:` qualifiers, read by the
    same rules as REST search (above). It touches every repository a `repo:` qualifier names,
    each resolved like `repository(owner, name)` (a name that does not resolve is refused; at
    most 16), and its results (issues, pull requests, discussions or repositories of those
    repositories) are read in full, as REST search returns them under a `read` grant. Groups
    and `AND`/`OR` are read for `ISSUE_ADVANCED` only, the type that asks GitHub for the
    advanced grammar (`gh pr list` and `gh issue list` with `--search`, `--author`, `--label`
    and the like send it); with any other type a parenthesis or an operator is refused. Any
    other search (no `repo:`, one widened as above, or a type `repo:` does not limit: users,
    semantic or hybrid issue search) needs `account` and its results are foreign (identities
    only). Each `search` field of a document is judged by itself. The query string goes to
    GitHub inside the document as written; the rebuilt form differs from it only in the
    spaces between its tokens. From an own object,
    only edges the schema keeps inside the same repository stay own (`Repository.issues`,
    `.pullRequests`, `.refs`, `.object`, `.labels`, `.milestones`, `.releases`, ...;
    `Issue.comments`, `.timelineItems`, `.labels`; `PullRequest.commits`, `.reviews`, `.files`,
    `.baseRef`, `.mergeCommit`; `Commit.history`, `.statusCheckRollup`; the table in
    `scope.go`). Any other field whose type can belong to a repository (repositories, anything
    with a `repository` field or implementing `RepositoryNode`, git objects and refs, discussions
    and their comments, releases, checks, statuses, workflow runs, rulesets, linked branches,
    projects and their items, timeline events, and unions and interfaces that include them) may
    select **identity fields only**: `id`, `url`, `resourcePath`, `number`, `title`, `name`,
    `nameWithOwner`, `state`, `closed`, `databaseId`, `oid`, `isFork`, `isPrivate`, `isArchived`,
    `visibility`, `prefix`, and on a `Repository` only its short metadata and the owner's own
    permission (`description`, `sshUrl`, `viewerPermission`, `isEmpty`, `isTemplate`,
    `isInOrganization`, `has*Enabled`, the merge method switches, `deleteBranchOnMerge`: what
    `gh pr create` reads about a fork's parent), with `repository`, `owner` and
    `defaultBranchRef` limited the same way. An owner met in identity mode (a user in search
    results, say) may select owner identity fields, and its `repository(name:)` or
    `repositories` only with `account` and as identities.
    Anything more is refused, with or without `account` (the one exception is the metadata of
    an owner's repository list, below). So a pull request's `headRepository`,
    `headRef`, `closingIssuesReferences`, a commit's `associatedPullRequests`, an issue's
    `linkedBranches`, `subIssues`, `parent`, a cross-reference's `source`, a project's items read
    as identities only.
  * **Owners** (users, organisations, bots, teams, mannequins, enterprises and interfaces of
    them): identity fields (`id`, `login`, `name`, `databaseId`, `url`, `avatarUrl`, `slug`,
    a team's `organization`) are free; any other field of an owner needs `account` (lists:
    repositories, organisations, stars, ...), and what it reaches is foreign. An owner stays
    an owner inside a fragment on a type it shares with repository-scoped ones (`... on
    ProjectV2Owner`, `... on PackageOwner`, `... on Node`): what is selected there needs
    `account` as it does without the fragment (decision `261224-202927-01`). `viewer`,
    `user`, `organization`, `repositoryOwner` and `enterprise` start foreign; `rateLimit`,
    `meta`, `license(s)`, `codeOfConduct(s)` are free; `resource(url:)` is refused; any other
    top-level field needs `account` and is foreign. Gists need `gists`; `Repository.collaborators`
    and `.deployKeys` need `admin`, as their REST reads do; `Repository.viewerPossibleCommitEmails`
    and `.viewerDefaultCommitEmail` answer with your e-mail addresses and need `user`, as
    `/user/emails` does. `Ref.compare` with an `OWNER:` head is refused.
  * **Fields refused whatever the grant** (decision `261224-202157-01`): a field that answers
    with a credential, since the answer would work without the proxy (no address binding, no
    check per call, no audit) and for as long as GitHub honours it, also after the grant is
    revoked. Today `Repository.tempCloneToken` (a token that clones the repository straight
    from GitHub; clone with git through `aqmas gh` instead) and
    `EnterpriseIdentityProvider.recoveryCodes` (single sign-on recovery codes). They are
    refused on a granted repository too, under any alias and through any fragment. A test
    holds the embedded schema to the list: a field whose name looks like a credential
    (`token`, `secret`, `password`, ...) must be refused or listed as looked at, so a schema
    refresh that adds one fails until someone decides. Refused in the same way (decision
    `261224-202927-01`): an organisation's `samlIdentityProvider` (single sign-on settings and
    the identities of its members), `ipAllowListEntries` and `domains`, and an enterprise's
    `ownerInfo` (its administrators, sign-on, allow lists and policies). They are
    administration data; over REST the like needs `org` for an organisation that owns a
    granted repository, and the walk cannot tell which organisation a selection stands under,
    so `account` would have read them for every organisation. The rest of an organisation
    (profile, members, teams by name) reads with `account` as before.
  * **An owner's repository list** (decision `261223-144007-01`): `repositories` of a `User`,
    an `Organization` or a `RepositoryOwner` (`viewer`, `user(login:)`, `organization(login:)`,
    `repositoryOwner(login:)`, an owner node, the owner of an own repository), with any of its
    filters. It needs `account` like every list of an owner, and its repositories are foreign,
    but here a repository may select **metadata** beyond the identity fields, from a closed
    list (`repolist.go`): what `gh repo list [OWNER]` reads, with or without `--json`,
    `--visibility`, `--fork` or `--source`.
    * Scalars: `id`, `databaseId`, `name`, `nameWithOwner`, `url`, `resourcePath`, `sshUrl`;
      `description`, `descriptionHTML`, `shortDescriptionHTML`, `homepageUrl`, `mirrorUrl`,
      `securityPolicyUrl`; `visibility`, `isPrivate`, `isFork`, `isArchived`, `isTemplate`,
      `isMirror`, `isEmpty`, `isLocked`, `isDisabled`, `lockReason`, `isInOrganization`,
      `isUserConfigurationRepository`, `usesCustomOpenGraphImage`; `createdAt`, `updatedAt`,
      `pushedAt`, `archivedAt`; `diskUsage`, `forkCount`, `stargazerCount`; the switches
      `has{Issues,Wiki,Projects,Discussions,PullRequests,Sponsorships}Enabled`,
      `isBlankIssuesEnabled`, `isSecurityPolicyEnabled`, `mergeCommitAllowed`,
      `squashMergeAllowed`, `rebaseMergeAllowed`, `autoMergeAllowed`, `allowUpdateBranch`,
      `deleteBranchOnMerge`, `forkingAllowed`, `webCommitSignoffRequired`; the owner's own
      relation `viewerPermission`, `viewerCanAdminister`, `viewerHasStarred`,
      `viewerSubscription`, `viewerDefaultMergeMethod`.
    * Small objects, with exactly these fields: `primaryLanguage { id name color }`;
      `languages` (`totalCount`, `totalSize`, `pageInfo`, nodes as `primaryLanguage`, an
      edge's `size`); `repositoryTopics` (`totalCount`, `pageInfo`, nodes `id`, `url`,
      `resourcePath`, `topic { id name }`); `licenseInfo { id key name nickname spdxId url
      pseudoLicense }`; `codeOfConduct { id key name url resourcePath }` (not its `body`).
    * Counts: `watchers { totalCount }`, `issues { totalCount }` and `pullRequests {
      totalCount }`, the last two with `states` as their only argument, so a count cannot be
      asked by label, branch, author or mention.
    * `owner`, `parent`, `templateRepository` and `defaultBranchRef` follow the identity rule
      above, exactly as on any foreign repository (`defaultBranchRef { name }`, never its
      `target`): metadata does not extend to a listed repository's parent.
    * The connection itself: `totalCount`, `totalDiskUsage`, `pageInfo`, `nodes`, `edges {
      cursor node }`.

    Everything else on such a repository is refused, with or without `account`, whatever its
    alias and through any fragment: `object`, `ref(s)`, nodes of issues, pull requests,
    discussions, releases, milestones, labels and projects, `collaborators`,
    `assignableUsers`, `mentionableUsers`, `stargazers`, `deployKeys`, `tempCloneToken`,
    vulnerability alerts, rulesets, environments, packages, the templates, `contactLinks` and
    `fundingLinks` (read from files of the repository), `latestRelease`, `openGraphImageUrl`
    (a link that serves the image to whoever holds it), `viewerDefaultCommitEmail` and
    `viewerPossibleCommitEmails` (the owner's e-mail addresses: `user`), and any argument not
    named above. So of the 67 fields `gh repo list --json` offers (gh 2.103.3), 53 work and
    those 14 are refused by name; ask for them on a granted repository with `gh repo view`
    (the two e-mail fields need `user` there as well; `tempCloneToken` is refused everywhere).
    The list is no wider than REST already was: `GET /user/repos`, `/users/{login}/repos` and
    `/orgs/{org}/repos` need `account` and answer with GitHub's whole repository object. The
    rule is for this list only: `repository(name:)` of an owner, `starredRepositories`,
    `watching`, `repositoriesContributedTo`, `topRepositories`, `pinnedItems`, a team's or a
    topic's repositories, forks, parents and search results stay identities, an owner's
    `issues`, `pullRequests` and projects stay as they were (`gh project` is refused), and
    `gh repo list` with `--language`, `--topic`, `--archived`, `--no-archived` or
    `--visibility internal` is a `search` of type `REPOSITORY` and follows the search rule
    above.
  * **Mutations**: a table maps each known mutation to a level and capabilities
    (`addPullRequestReview`/`submitPullRequestReview` with `APPROVE` → `approve`;
    `createRepository`, `cloneTemplateRepository` → `create` with the new name;
    `updateRepository` → `admin`, and `delete` with another `name`; `archiveRepository`,
    environments, branch protection → `admin`; `create|update|deleteRepositoryRuleset` → `admin`
    for a repository's ruleset, `org` for an organisation's (decided by the resolved source or
    ruleset); `createCommitOnBranch` touching `.github/workflows/` → `workflows`; deployments and
    re-requested check suites → `actions`; stars and follows → `account`;
    `changeUserStatus` → `user`; organisation settings mutations → `org`; the rest of repository
    content → `write`). Every `ID` argument (inside `input` too) is resolved and must belong to a
    repository (which the call then touches), or be an owner, a ProjectV2 node (`account`) or an
    organisation's ruleset (`org`); anything that resolves to neither, and an ID that is not a
    non-empty string, is refused. **Projects** (decision `261224-202607-01`): a project belongs
    to a user or an organisation, no repository names it, and the token's `project` scope
    reaches every project the owner can write. So only what ties a call to the grant is
    forwarded, which is what gh's issue and pull request commands send for `--project`,
    `--add-project` and `--remove-project`: `addProjectV2ItemById`, whose `contentId` must be
    an issue or a pull request, and `deleteProjectV2Item`, whose `itemId` must be an item that
    holds one. Both need `account` and `write` on the repository of that issue or pull
    request (an item resolves to it; a draft exists in the project alone, resolves to no
    repository and cannot be removed). `createIssue` with `projectV2Ids` is the same thing in
    one call. Every other Projects mutation is refused whatever the grant: creating, editing
    (title, description, visibility, closing), copying, deleting or templating a project,
    linking it to a repository, its fields, its drafts, archiving and ordering items and
    setting their field values. `gh project` stays refused (its reads are, above). `createPullRequest` with `headRepositoryId` touches that
    repository; a `headRefName` `OWNER:BRANCH` must name the owner of the head repository
    (`headRepositoryId`, else the base repository) and is refused otherwise, as is a
    `baseRefName` with `:`. `requestReviewsByLogin` and `replaceActorsForAssignable` (gh's
    `--reviewer` and `--assignee`, decision `261223-143202-01`) are `write` on the repository
    of the pull request or assignable ID; their logins and `ORG/TEAM` slugs name accounts,
    which GitHub checks against the repository, and attribute nothing; actor IDs are resolved
    like every ID; `agentAssignment` (configuring the agent that assigning Copilot starts) is
    refused there and in `createIssue`, `updateIssue` and `addAssigneesToAssignable`. URL
    arguments
    (`subIssueUrl`, any `*Url` or `URI`) are refused except plain links (`homepageUrl`,
    `detailsUrl`, `targetUrl`, `logUrl`, `environmentUrl`). A mutation not in the table is
    refused.
  * **ID arguments in queries** (`isRequired(pullRequestId:)` on a check, which `gh pr checks`
    sends inside `node(id:)`; decision `261223-143500-01`): the ID-typed arguments of every
    selected field, wherever it stands (under `repository(...)`, under `node(...)` or
    `nodes(...)`, in a fragment), are resolved with the call's other IDs in the one
    resolution and attributed like them: the repository of each is a repository the call
    touches, an owner adds nothing, a ProjectV2 node needs `account`, and an ID that resolves
    to nothing refuses the call. An attributed argument opens nothing: what the selection
    reads is judged by the own-and-foreign rules above.
  * **Type lookups** (decision `261223-143804-01`). gh asks what a type has before it builds
    a query (`PullRequest: __type(name: "PullRequest") { fields(includeDeprecated: true) {
    name } }` before `pr merge`, `pr checks`, `pr status`, `release list`, `issue develop` and
    the search-backed lists) and stops when it gets no answer. The schema is public and names
    no repository, so a query made only of such lookups needs nothing: any grant allows it,
    and it is forwarded, so the answer is the live API's. The form is closed: the query's
    top-level fields are `__type(name:)` (at most four) and `__typename`, nothing else, so
    nothing rides along unjudged; a lookup may select `name`, `kind`, `description`,
    `fields`, `enumValues` and `inputFields`, of those their `name`, `description`,
    `isDeprecated`, `deprecationReason`, `defaultValue`, a field's `args`, and `type` as a
    reference (`name`, `kind`, `ofType`, the same again); no alias inside a lookup. There is
    no way from the type looked up to another type's fields (`interfaces`, `possibleTypes`
    and the fields of a referenced type are refused), so an answer is at most four types'
    own definitions. `__schema`, a lookup beside any other field, and `__type` anywhere but
    the top of a query are refused.
  * ID resolution is one `nodes(ids:)` query (`ghscope.NodesQuery`, read with
    `ghscope.ParseNodes`) with the main token, cached for one minute; it resolves every node type
    the mutation table accepts (repository-scoped types by their repository, labels, milestones,
    refs, checks, deployments and their statuses, releases and assets, review threads, discussion
    comments, commits, trees, tags, workflow runs, linked branches, rulesets by their source,
    projects by their owner's login, a project's item by the repository of the issue or pull
    request it holds (a draft, like a project's fields and views, by the project's owner),
    actors by login, teams by organisation). A field or mutation
    the embedded schema does not know is refused (owner: acceptable); the schema is refreshed with
    releases.
* **Accepted residual.** What an own object returns as its own data is read in full, and some of
  it can mention other repositories: titles and numbers of cross-referenced issues (identity
  fields), REST timelines, sub-issue lists, dependency lists (`issues/{n}/dependencies/...`:
  the issues that block one or that it blocks, where someone other than the host made the
  link) and parents of a granted repository's issues, the summary of a CodeQL variant analysis
  the owner started with the granted repository as its controller (the names and result counts
  of the repositories it ran over), issue
  search results with `account` (REST returns their bodies), notifications and `/issues` with
  `account`, and with `account` the metadata of every repository in an owner's repository
  list (descriptions, topics, language sizes, dates and counts say something about a
  repository the grant does not name; its content stays out). Labels and milestones reached through a timeline event are taken to be the
  repository's own. **Answers are not read**: aqmas passes GitHub's answer on as it came
  (§3.2), so what a REST answer holds is GitHub's choice. GitHub's description of a REST
  repository object names a `temp_clone_token` member, the twin of the GraphQL field refused
  above; whether a classic token's answers carry a value there was not checked against
  GitHub, and if they do, a host with `read` on that repository receives it. **Fork networks**: repositories of one fork network share git objects, so
  a call that names a commit or tree by SHA in a granted repository (the git data API, `createRef`,
  `updateRef`, `mergeBranch`, `createCommitOnBranch`'s `expectedHeadOid`, a push) can reference an
  object first written in another repository of the same network; aqmas cannot tell, and the
  content reached that way is whatever that SHA holds.

### 3.4 Pushes and workflow files

A push's body starts with its ref updates; aqmasd reads them (bounded) for the audit row and the
notice (`aqmas: build-1 pushed [ref ABC123]: acme-dev/web refs/heads/fix-42 new 1a2b3c4`). It does not unpack the pack (a
thin pack refers to objects only GitHub has). The detail is what the host sent, read as GitHub
will read it (decision `261224-204016-01-github-push-detail.md`): a gzip-coded body is
inflated first, and any other `Content-Encoding` on a push is refused (400). When the list
was not read to its end (more ref updates than the first 64 KiB hold, or a body that is not a
push's), the detail ends in `(ref updates not read in full)`, so an empty or short list is
never taken for the whole push. Whether GitHub accepted each update is not in it: git reports
a refused ref inside a 200 answer, which aqmasd does not read. Workflow-file changes are kept behind the
`workflows` capability by **GitHub**: other grants use the main token, which lacks the `workflow`
scope, and GitHub refuses such a push ("refusing to allow a Personal Access Token to create or
update workflow ... without `workflow` scope"). That enforcement costs one optional second token
and one branch in the proxy, so it is kept (decision `-03` of 261130-134500).

### 3.5 Revocation, restarts, lost contact

Grants live on the bastion; the host holds nothing reusable. Revoking (owner, admission change,
bounds edit, Replace, delete, host revoke) stops the next call; a call already forwarded
finishes. A restart closes the bucket: calls answer 423 until a tap reopens it (Security →
Buckets, or the next approval); grants keep their deadlines. A lost connection fails the calls in
flight.

### 3.6 MCP and discovery

`aqmas_with_github {why, command[]}`, optional `item, repositories[], access, caps[], cwd,
ttl_seconds, timeout_seconds, approval_timeout_seconds`: runs the command as `aqmas gh` does and
returns `{exit_code, stdout, stderr, truncated?, timed_out?, grant: {ref, until, repositories,
level, caps}, note}`. Discovery lists a `github` item with its login and bounds.

## 4. Buckets

| Action | Bucket | Hold |
|---|---|---|
| `github-approve` | the item's | `gh:<request>` until the grant ends |
| ... with "don't ask again", or re-arming live rules | the item's | `ghstanding:<request>` until the rule ends |
| `github-create`, `github-replace` | sealed to the bucket's public key | none |
| deny, revoke, standing revoke, bounds, delete | none | — |

## 5. Threats

* **A compromised host with a grant**, for its life: every call the grant allows on its
  repositories, **as the owner**, but only from that host's address and only through aqmasd, which
  audits writes and stops at revocation. At `write`: push to unprotected branches, delete branches
  and tags, force-push where allowed, merge, release, comment as the owner, and reach CI secrets
  through push-triggered workflows. With high-risk capabilities, what the table says. Mitigations
  outside aqmas: rulesets on default and release branches, required reviews that the owner's own
  account cannot satisfy alone where agent work needs a human check, no secrets in workflows that
  run on pushes to arbitrary branches.
* **The PAT** (a running broker with the bucket open, or the recovery identity plus a backup):
  everything the owner's account can do within its scopes, from anywhere, until revoked on GitHub.
  Response: revoke it on GitHub, make a new one, Replace.
* **Mis-attribution in the proxy** is the main design risk: a route or GraphQL field reaching a
  repository the grant does not cover. Hence attribution by path for REST and git, a schema and
  identity-only traversal for GraphQL, resolution of every mutation ID, and refusal of anything
  unattributable or unknown (a GraphQL field or mutation outside the schema and the table, a
  REST write under a repository outside the list of §3.3; REST reads under a repository are
  the exception: an unknown one is a read of that repository). One route is attributed by a
  query parameter alone (an
  attachment's `repository_id`, §3.3): there the query is exactly three known parameters,
  rebuilt for GitHub, and the body may only be the file's bytes, so that nothing else in the
  call can name another repository to GitHub. An encoded slash (`%2F`) is accepted only in
  the tail of the routes §3.3 "Paths" lists, after an owner, a repository and route words
  written without percent-encoding, and is judged as the slash it stands for; GitHub gets
  the path's bytes as they were judged. What rests on GitHub: that in those parameters it
  reads `%2F` as the `/` of a name, as its REST description says, and never as something the
  same path written with `/` would not need.
* **The local proxy** answers only its bearer on loopback; another user cannot use it, the same user
  can (the host is one trust domain). The bearer is handed to the command as proxy credentials
  only; what the command gets as `GH_TOKEN` is a separate placeholder, so a tool that sends or
  prints its GitHub token gives away nothing that opens the proxy. A client that prints its
  proxy URL (an error message naming `HTTPS_PROXY`) still shows the bearer to whoever reads
  that output. Its CA is per run, name-constrained, its key never written.
* **The approval page** is trusted as everywhere; the CLI prints the Ref and what it asked for and,
  after approval, what was granted.

## 6. Testing

* `internal/testutil/fakegh`: REST (repositories, issues, pulls, reviews, contents, releases,
  uploads of release assets and attachments, `/user` with `X-OAuth-Scopes`,
  `/repositories/{id}`), GraphQL with canned answers,
  `nodes` resolution and `__type` lookups answered from the schema, git smart HTTP through `git http-backend` with Basic auth checking the token
  and GitHub's workflow-scope refusal, an LFS batch endpoint. Served under `/{host}/...` so one fake
  stands for the three hosts.
* `ghscope` tables: every rule, capability and level; path tricks; search; GraphQL vectors including
  gh's own queries and traversal and mutation attacks. REST writes under a repository
  (`TestRESTWrites`): every listed route and method, and a table of writes that must be
  refused. Encoded slashes (`encodedslash_test.go`):
  gh's own paths, the refusals, and every listed route, method and tail classified the same
  with `%2F` as with `/`.
* Server: grant selection, address binding, 423 after restart and Reopen, revocation at the next
  call, workflow-token choice, audit and notices, no token in DB, WAL, logs or audit (sentinel),
  the item unreachable through every env, secret, signer and SSH route; check again (423 while
  closed, no tap once open, nothing signed moves, spacing, drift and refusal wording) and the
  expiry notices (`github_guide_test.go`).
* Page: the scope table, nesting, findings, token shapes and the prefilled URL
  (`ghscopes.test.ts`); the guided setup, refusals, the status panel, check again and the
  guided Replace against the mock (`github.dom.test.ts`).
* Client: the local proxy (bearer, Origin, MITM, tunnels), the child's environment, real `git
  clone`/`push` and `curl` through the fake, inference, MCP.
* Interop (`test/interop/github.sh`, run by `make interop`): real binaries, `fakegh`, the soft
  authenticator: create the item, approve with narrowing, clone and push with real git, `gh api`,
  an attachment upload with curl and its refusals, refusal outside the grant, revoke stops the
  next call. Where `gh` is installed it also runs gh's own flows, `--attach` on `pr create`,
  `pr edit`, `pr comment`, `issue create`, `issue edit` and `issue comment` among them (the
  release workflow's image has no `gh`; run the suite where it is installed before a release
  that touches the proxy).
* Upstream: production aqmasd forwards only to the three hosts (constants). Go tests pass a base
  through `Options`; interop binaries (built with `-tags interop`) read a loopback base from
  `AQMASD_GITHUB_TEST_BASE`, under which the fake serves `/{host}/...`.

## 7. Not in phase 1

Fine-grained PATs, GitHub Enterprise Server, gh on macOS, the App installation-token design
(deferred), batches and windows, policy-auto, unpacking pushes.
