# GitHub access through App installation tokens

**Design · 2026-11-30 · phase 1 (not built).** The owner's decision is
[`decisions/261130-103833-01-github-installation-tokens.md`](decisions/261130-103833-01-github-installation-tokens.md);
the design decisions made here are the `261130-104617-*` records next to it. Wire contract:
[API.md](API.md#github-app-installation-tokens).

An agent asks for named repositories and permissions with a `--why`; the owner approves with a
passkey; aqmasd signs a short JWT with a GitHub App's private key, asks GitHub for an
**installation access token** limited to exactly those repositories and permissions, and hands
it to one command on the requesting host (`GH_TOKEN`, a git credential helper). The token is
revoked when the command ends and, at the latest, when the grant ends. The App's private key is
sealed in its own bucket on the bastion and never leaves it; nothing about the App is in the
configuration file.

```sh
aqmas gh acme/github/app --repo acme-dev/web --perm contents:write --perm pull_requests:write \
    --why "push the fix for issue 42 and open the pull request" -- sh -c 'git push -u origin fix-42 && gh pr create --fill'
```

## 1. Model

**One Vault item per GitHub App, one App per GitHub account.** A new item kind `github-app`
(`acme/github/app`: organisation › an ordinary application service › item) holds:

* the App's private key, sealed in the item's own bucket ([BUCKETS.md](BUCKETS.md)). It is
  stored **as a signer**, the way SSH keys are ([SSH-KEYS.md](SSH-KEYS.md)): a `signer_keys` row
  with the scheme `github-app-rs256`, bucket kind `signer`, record role `signer-key`. The
  scheme signs exactly one thing, an App JWT built by the broker itself; `aqmas sign` and the
  SSH routes refuse it (400), so the key is not a signing oracle, and no route returns it. An
  earlier binary sees a signer with a scheme it does not know and signs nothing with it. The
  bucket-kind CHECK and the record format stay as they are;
* public metadata in a marker table `github_apps` (App ID, client ID, slug, owner account and
  its type, whether the App is public, the App's permissions as GitHub last reported them, the
  key's fingerprint, `source` manifest/import) and `github_installations` (installation ID,
  account login and type, repository selection, suspended, when refreshed). This is a copy of
  what GitHub says, changed only by signed Vault actions; it is readable in a DB copy like the
  rest of the catalogue;
* **bounds**: what a host may ask for at all, signed by the owner and stored with the item's
  revision (§3.4). A request outside them is refused before any card exists.

Why one item per App and not "profile" sets that share one App: admission lets a host ask for
**every** set of an organisation ([ORGANISATIONS.md](ORGANISATIONS.md)), so several profile sets
in one organisation would not restrict who may ask; the item's bounds already restrict what
can be asked. A bucket belongs to one scope, so one key cannot serve two organisations. Hosts
that must see different repositories belong in different organisations, each with its own App
(GitHub lets an account own many Apps, each installed on a different selection of
repositories). Profile sets remain possible later if the owner wants different "don't ask
again" limits within one organisation.

Why one App per account: a **private** App can be installed only on the account that owns it.
Covering the owner's user account and two GitHub organisations takes three private Apps (three
items) or one public App. aqmas recommends private Apps: the key's blast radius is then one
account (§7), and nobody else can install it. A public App can be imported (the card says so);
the manifest flow always makes a private one.

Organisation-level permissions (members, organisation projects, organisation secrets, ...) and
user-level permissions are not offered in phase 1: the manifest asks for repository permissions
only, bounds accept repository permissions only, a request naming another is 400.

## 2. Requests, cards and limits

### 2.1 What an agent asks

A request names one item, **one account** (so one installation: a token belongs to one
installation), 1 to `max_repositories` repositories as `owner/name`, and permissions as
`name:level` (`read` or `write`; `metadata:read` is always added, as GitHub does). Two presets
expand on the host before anything is sent: `--access read` (`contents:read, issues:read,
pull_requests:read, metadata:read`) and `--access pr` (`contents:write, pull_requests:write,
metadata:read`). Further: a TTL (default the organisation's default, at most the bounds'
maximum) and `--count`, the number of tokens the grant may make (default 10).

A grant is like an SSH login grant ([SSH-KEYS.md](SSH-KEYS.md)): later `aqmas gh` calls on the
same host for the same item, account and a subset of its repositories and permissions reuse it
without a tap and without `--why`, until it expires, its tokens run out or the owner revokes it.
Each command gets **its own token** for exactly what that command asked (a subset of the grant).

### 2.2 Refusals before a card

The broker resolves the path for the host's admission (404 / `not_admitted` as everywhere),
then checks, in this order, and answers 403 `forbidden` with a precise message and no card:

1. the account has a known, unsuspended installation of this App (refresh, §3.3);
2. every repository matches the bounds' patterns for that account. A repository outside the
   bounds and one that does not exist answer alike ("not among the repositories
   acme/github/app allows"), so bounds do not become an oracle for private repository names;
3. every permission is known to aqmas's catalogue, is a repository permission, and its level is
   at most the bounds' level for it (which is at most the App's own);
4. the count of repositories, the TTL and the token count are within the bounds and the
   organisation's policy; indefinite is refused (a GitHub grant keeps the App key open, §5).

Refusals are audited (`github_refused`), not pushed, and count towards the host's hourly limit.
The CLI exits 3 ("refused: do not rephrase and retry; tell the owner"). Whether GitHub actually
gives the installation access to a repository is only known at the first token (§4.1).

### 2.3 Risk

The permission catalogue is built into the code (Go `internal/github/perms`, web
`web/src/ghperms.ts`), like the Cloudflare scopes: the page describes every permission in its
own words and refuses to sign one it has no description for.

| Risk | Permissions | Consequences |
|---|---|---|
| high | `administration:write`, `workflows:write`, `secrets:write`, `dependabot_secrets:write`, `codespaces_secrets:write`, `environments:write`, `actions:write`, `repository_hooks:write`, `deployments:write`, the Actions-variables permission at `write` | red card, grant at most 1 hour, never "don't ask again", never in a batch or window |
| normal | every other `write`, and `secrets`/`administration` at `read` | ordinary card |
| low | `read` of anything else | ordinary card; "don't ask again" possible if the item allows it |

Why these are high: each one either exposes Actions secrets (a workflow, a dispatch or rerun,
an environment or a deployment runs code with the repository's secrets), redirects data (a
webhook), or changes protections. **`contents:write` is not harmless either:** a push with an
installation token *does* trigger workflows (only Actions' own `GITHUB_TOKEN` is exempt), so on
a repository whose push-triggered workflows use secrets, writing the code those workflows run is
a way to those secrets. The card says so for every `contents:write`. The owner can mark more
permissions high in the bounds; never fewer.

### 2.4 The card

Organisation › service › item, the App (slug, ID) and the GitHub account; the requesting host,
its class and address; each repository on its own line; each permission with its level, its
risk and the page's own description; the TTL and the number of tokens; "Each token is valid for
up to 1 hour at GitHub. aqmas revokes it when the command ends and at the end of the grant
(after a restart of the bastion: only GitHub's hour)"; the bot identity ("acts as
`app-slug[bot]`, not as you"); the Ref; the reason, marked unverified. The owner may
**narrow** before signing: untick repositories, lower `write` to `read`, drop permissions,
shorten the TTL, lower the count, and (when allowed) choose "don't ask again". Never widen.

### 2.5 What the owner signs

A v3 Vault review canonical (API.md, "Vault"), object `vault`, action `github-approve`,
`github-deny`, `github-revoke` or `github-standing-revoke`, `id` the request ID. The metadata
binds the item's target fields, the App and key, the installation, the host binding and the
exact lists (sorted, lower-cased repository names; sorted `name:level` permissions), both as
requested and as approved. The complete key set and an example are in API.md. Deny signs the
same with empty approved lists and zeros. The broker rebuilds the metadata from current rows at
finish and applies only if it is byte-identical; a changed item revision, bounds, admission,
policy or installation is 409 (review again).

### 2.6 Pre-approval

* **No policy-auto** in phase 1: no request is granted without a decision of the owner's.
* **"Don't ask again"** works as for env sets: on the card, 1, 6 or 24 hours up to the item's
  `standing_cap_seconds`, which is **0 (off) for a new item**; the owner raises it in the
  bounds. Never with a high-risk permission. A rule matches the same enrolment from the same
  address, the same item revision and bounds, the same installation, a subset of the signed
  repositories and permissions and a TTL and count within the signed ones. A rule keeps the App
  key's bucket open while it lives (BUCKETS.md §5); after a restart the first matching request
  is a card again, whose tap re-arms the rule.
* **Batches and approval windows** do not decide GitHub requests in phase 1 (each is an
  individual tap, like signing and env releases).

### 2.7 Limits

| Limit | Default | Hard maximum |
|---|---|---|
| repositories per request | 10 | 100 (GitHub's own is 500) |
| grant TTL | the organisation's default, at most 1 h | 8 h; 1 h with a high-risk permission |
| tokens per grant | 10 | 100 |
| token lifetime | fixed by GitHub at 1 h, shortened by aqmas's revocation | — |
| pending per host | 5 (shared with every other kind) | — |
| requests per host | 30 an hour (as signing) | — |
| tokens minted per host | 120 an hour | — |

## 3. Owner setup

### 3.1 Create an App from the approval page (manifest flow)

**Vault → Add item → GitHub App → Create a new App.** The owner picks the place (organisation,
service, name), the GitHub account (their user account, or an organisation by login, which
they must own), the App's name (globally unique at GitHub; the page proposes `aqmas-` plus the
organisation's slug and four random characters) and its permissions from the catalogue, with
the default set preselected:

| Default (preselected) | Offered, off by default | Never |
|---|---|---|
| `metadata:read`, `contents:write`, `pull_requests:write`, `issues:write`, `checks:read`, `statuses:read`, `actions:read` | every other repository permission; high-risk ones are marked | organisation and user permissions; webhook events |

The App's permissions are the ceiling for everything later: ask for what agents will plausibly
need. They can be raised later on GitHub (each installation then has to accept the change on
GitHub, and aqmas's bounds still have to be raised by a signed edit).

1. The page asks the broker for a manifest: `POST /api/ui/github/manifest` (session). The broker
   allocates the new item's ID and a **state** (32 random bytes; only its hash is stored, bound
   to the session, one hour, one use) and returns the manifest: `name`, `url` (the project's
   public repository page), `redirect_url` = `<approval origin>/github/created`,
   `setup_url` = `<approval origin>/github/installed`, `setup_on_update: true`,
   `public: false`, `default_permissions`, `request_oauth_on_install: false`; no
   `default_events`, no `callback_urls`, and a webhook that is off (`hook_attributes` with
   `active: false` and a URL on the approval origin that answers 404, if GitHub requires one).
2. The page POSTs a form with the `manifest` field to `https://github.com/settings/apps/new?state=…`
   (or `/organizations/LOGIN/settings/apps/new?state=…`). The page's CSP `form-action` gains
   `https://github.com` for this (decision `-03`). The owner confirms on GitHub.
3. GitHub redirects the browser to `redirect_url?code=…&state=…`. The page removes both from the
   address bar at once and sends them to `POST /api/ui/github/manifest/convert`. The broker
   checks the state, calls `POST /app-manifests/{code}/conversions` itself (unauthenticated: the
   code is a bearer for the private key, valid for an hour, so it is converted immediately and
   never stored), checks that the returned owner and permissions are the ones in the manifest,
   and keeps the returned PEM in a **stage**: in locked memory only, never written, for at most
   one hour, wiped on commit, discard, expiry, Close all and restart. The client secret and the
   webhook secret in the same answer are dropped unused (aqmas needs neither; GitHub can make new
   ones).
4. The page sends the owner to install the App (`https://github.com/apps/SLUG/installations/new`)
   on the repositories agents should reach. GitHub redirects to `setup_url`; the page asks the
   broker to list the App's installations with the staged key (`GET /app/installations`,
   JWT), so the confirmation can show them. Installing first is optional: an App with no
   installation can be committed and installed later (§3.3).
5. **One passkey tap** (`github-app-create`) signs the App as GitHub described it, the key's
   fingerprint, the installations seen and the initial bounds (§3.4). Only then is the item
   created: set and marker rows, the bucket, the key sealed to it (that needs only the
   organisation's scope public key, which must exist and be tested, as for any new item).

If the stage is lost (restart, an hour passed) the App still exists on GitHub: delete it there,
or import it (§3.2) with a new private key generated on GitHub.

### 3.2 Import an existing App

**Add item → GitHub App → Use an existing App:** the App ID and the private key (`.pem`, dropped
on the page or pasted). The page encrypts both to a one-time broker key (Vault transport
encryption, purpose `github-app-import`). The broker parses the key (RSA, at least 2048 bits),
signs a JWT and calls `GET /app` and `GET /app/installations`; the confirmation shows what
GitHub answered (slug, owner, public or not, permissions, installations) and one tap commits as
above, with `source: "import"`. A key already held by aqmas as any other item is refused (409).
The owner should delete the downloaded `.pem` afterwards; the manifest flow avoids it ever
reaching the owner's device.

### 3.3 Installations

The broker lists the App's installations whenever it already holds the key open for another
reason (an approval, a mint), at most every ten minutes, and on **Refresh** (`github-refresh`,
one tap that opens the key for an instant). A refresh records installations; it changes nothing
a host may ask for, because the bounds name accounts and repositories explicitly. When GitHub
redirects to `setup_url` after an installation changes, the page offers Refresh.

Which repositories an installation covers is chosen **on GitHub** and is a ceiling aqmas cannot
widen. Prefer "Only select repositories". With "All repositories", every repository created
later is covered too, and so is matched by an `owner/*` bound.

### 3.4 Bounds

Signed with `github-app-create` and changed by `github-bounds` (one tap, no bucket):

* `repositories`: patterns `owner/name` or `owner/*`, lower case. Initial: `ACCOUNT/*` for every
  installation's account seen at creation (none when there was none yet: the first bounds edit
  adds them);
* `permissions`: the maximum level per repository permission. Initial: the App's permissions
  without the high-risk ones; adding a high-risk one is an explicit edit, shown red;
* `high_risk`: extra permissions to treat as high (§2.3);
* `max_repositories` (10), `max_ttl_seconds` (3600), `max_tokens` (10), `standing_cap_seconds` (0).

A bounds edit is an authority change: it bumps the item's revision, which ends the item's live
grants (and revokes their tokens), "don't ask again" rules and pending requests.

### 3.5 Key rotation, delete

GitHub has no API to create an App key. Rotate on GitHub (Generate a private key), then
`github-key-replace` (paste it as in §3.2; the broker checks that it authenticates as the same
App ID; one tap; revision bump), then delete the old key on GitHub. **Delete** (Vault bin, as for
every item) ends grants, revokes their tokens and closes the bucket; it does not touch the App on
GitHub: uninstall or delete it there too if it is no longer wanted.

## 4. Tokens and delivery

### 4.1 Minting

On `POST /v2/github/grants/{id}/tokens` from the granted host at the granted address, the broker:
checks the grant (live, tokens left, the asked repositories and permissions a subset of the
grant's, admission, policy and item revision unchanged); needs the App bucket open (else 423
`locked`, the grant keeps its deadline); records a mint intent; signs a JWT (`iss` = client ID,
`iat` = now − 60 s, `exp` = now + 9 min; never stored, never leaves the broker); calls
`POST /app/installations/{id}/access_tokens` with `repository_ids` (the first mint of a grant
uses `repositories` by name and pins the returned IDs, so a rename or a new repository under an
old name cannot redirect later mints) and `permissions`; checks that the answer's repositories
and permissions are **exactly** what was asked, revoking the token and failing otherwise; and
returns `{token, expires_at, ...}` once with `Cache-Control: no-store`. The token value is never
written to the database, the audit log or a push; the broker keeps it in locked memory until it
is revoked or expired, so that it can revoke it. Token strings are treated as opaque (GitHub is
changing their format and length).

### 4.2 Delivery: `aqmas gh PATH ... -- COMMAND`

The CLI does not `exec` the command (unlike `aqmas run`): it stays its parent, as
`aqmas ssh-agent` does, so that it can revoke at the end. The child gets the CLI's own
environment plus:

| Variable | Value |
|---|---|
| `GH_TOKEN`, `GITHUB_TOKEN` | the token (an inherited value is replaced, with a warning that long-lived tokens do not belong on the host) |
| `GH_HOST` | `github.com` |
| `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`, `GIT_CONFIG_VALUE_n` | appended after any inherited entries: `credential.https://github.com.helper` = `` (empties the helper list, so a stored personal token or keychain helper is not used), then `credential.https://github.com.helper` = `!f() { test "$1" = get || exit 0; echo username=x-access-token; echo "password=$GH_TOKEN"; }; f`; and `url.https://github.com/.insteadOf` = `git@github.com:` and `ssh://git@github.com/`, so existing SSH remotes use the token |
| `GIT_TERMINAL_PROMPT` | `0` |

`GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN` are removed. The token is never printed,
never written to a file, never in argv. There is no `aqmas gh token` and no MCP tool that
returns one. A tool that can read neither `GH_TOKEN`/`GITHUB_TOKEN` nor git credentials is not
supported in phase 1.

**At command end** (any exit, or a signal the CLI forwards) the CLI revokes the token itself
with `DELETE https://api.github.com/installation/token` (it holds the token and has egress, or
the command could not have used it), then tells the broker (`POST /v2/github/tokens/{id}/ended`,
audit only; the broker then forgets the value). If its own DELETE failed, the broker revokes.
The CLI exits with the command's status.

**At grant end** (deadline, tokens spent and the last one ended, owner revoke, admission or
policy change, item revision, delete, host revoked) the broker revokes every token of the grant
it still holds, best effort with retries until GitHub answers 204 or 401 or the token expires.

### 4.3 Lost contact and restarts

| Event | What happens |
|---|---|
| The broker is unreachable when the command ends | The CLI's own DELETE still revokes |
| The CLI is killed (SIGKILL), the host reboots | The broker revokes at grant end |
| The broker restarts | The App bucket closes: new mints answer 423 until a tap reopens it (Security → Buckets, or the next approval). **Tokens minted before the restart are no longer known to the broker** and live until the command ends (the CLI's DELETE) or GitHub's hour. Their metadata stays, so Security lists "N tokens could not be revoked by aqmas; they expire by HH:MM". Emergency stop for all of an installation's tokens: suspend the installation on GitHub |
| A command runs longer than 1 h | git and gh fail with 401 after the token's hour; ask again. (Later: the credential helper asks the parent `aqmas gh` for a new token from the same grant.) |

### 4.4 MCP

`aqmas_with_github {path, repositories[], permissions[], why, command[]}`, optional
`access` (`read`|`pr`), `cwd, ttl_seconds, count, timeout_seconds, approval_timeout_seconds`:
runs the command as `aqmas gh` would and returns `{exit_code, stdout, stderr, truncated?,
timed_out?, grant: {ref, until, tokens_left}, note}`. It blocks for the owner unless a grant is
reused. Discovery (`aqmas ls`, `aqmas_list_credentials`) lists a `github-app` item with its App
slug, accounts, repository patterns, maximum permissions and the command to use.

## 5. Buckets and holds

| Action | Bucket | Hold |
|---|---|---|
| `github-approve` | the App's | `github` hold until the grant ends |
| ... with "don't ask again" | the App's | + standing hold until the rule ends |
| `github-refresh`, mint-time refresh | the App's | instant / inside the existing hold |
| `github-app-create`, `github-key-replace` | the new key is sealed to the item's bucket public key | none (the stage held the key, §3.1) |
| `github-deny`, `-revoke`, `-standing-revoke`, `github-bounds`, delete | none | — |

Revocation never needs the bucket: `DELETE /installation/token` is authenticated by the token
itself. So the App key is decryptable in the running broker for exactly as long as some grant
or rule may still mint; Security → Buckets shows it.

## 6. Proxy mode: a later phase, worth it

In proxy mode the token would never leave the bastion: the host calls
`https://<bastion>:8443/gh/...` with its client certificate and grant, and aqmasd injects the
token, as for Cloudflare. That fixes what direct delivery cannot: **installation tokens are not
bound to an address** (GitHub has IP allow lists only for Enterprise organisations), so a token
copied off a compromised host works from anywhere for its hour; and a restart loses early
revocation. A proxy would bind use to the host's address, revoke at once, audit every call, and
could refuse calls a permission allows but nobody should make through aqmas (deleting a
repository, changing rulesets or branch protection, dispatching workflows, writing secrets).
Cost: git smart-HTTP pass-through of large packs, `uploads.github.com`, LFS (its own hosts and
redirects), GraphQL (rules would have to parse queries) and `gh` pointed at a non-github.com
host (a local shim as `aqmas cf env` has). Recommendation: build direct delivery first; build
the proxy when high-risk permissions are needed routinely, and then make those permissions
proxy-only.

## 7. Threats

* **A compromised host with an approved token**, for the token's life (at most the grant, or one
  hour after a restart): everything the permissions allow on the listed repositories, **from any
  address**. `contents:write`: push to unprotected branches, delete branches, force-push where
  not protected, create releases, reach CI secrets through push-triggered workflows (§2.3).
  `pull_requests:write`: open, edit, merge where rules allow, and review. A high-risk
  permission: Actions secrets, webhooks, settings. It can also keep minting within the grant's
  count and TTL. It cannot reach repositories or permissions outside the grant, the App key, or
  other installations. Mitigations outside aqmas: branch protection or rulesets on default and
  release branches that the App cannot bypass (never add it to a bypass list), required reviews
  from people, and no secrets in workflows triggered by pushes to arbitrary branches.
* **The App key** (theft from a running broker with its bucket open, or a recovery identity
  plus a backup): for as long as the key is valid on GitHub, tokens for every installation and
  every repository they cover with every permission the App has; also uninstalling or
  suspending installations and redirecting the App's webhook (`PATCH /app/hook/config`, which
  the JWT may call) to receive installation events. Response: delete the key on GitHub (the App
  settings page), make a new one, `github-key-replace`. A disk or DB copy alone gets a sealed
  record. Keeping the App private, its permissions modest and installations on selected
  repositories is what bounds this.
* **Bot identity.** The token acts as `slug[bot]`: issues, pull requests and comments show the
  bot; commits created through the API are the bot's and verified by GitHub; commits pushed with
  git keep whatever author and committer the host's git config says, only the push is the bot's.
  The owner can review and approve the bot's pull requests (it is not the owner), which suits
  required-review rules. Personal endpoints (gists, stars, notifications, creating repositories
  under the user, `gh auth status`'s user) do not work. Rate limits are the installation's.
* **The approval page** is trusted as everywhere ([SEALED.md](SEALED.md)); the CLI prints the
  Ref, the repositories and permissions it asked for, and after the tap what was granted, so a
  narrowed or substituted grant is visible on the host too. The manifest code passes through the
  browser and the edge; a hostile edge could convert it first and get the key, the same class as
  a hostile edge harvesting KEKs (accepted residual). The import path puts the key through the
  page, encrypted to the broker.

## 8. Testing

* **`internal/testutil/fakegh`**, like `fakecf`: an in-process fake of the API with
  `POST /app-manifests/{code}/conversions` (one use, one hour), `GET /app`,
  `GET /app/installations[/{id}]`, `POST /app/installations/{id}/access_tokens` (verifies the
  RS256 JWT against the App's public key, `iss`, `iat`/`exp` window and lifetime ≤ 10 min; checks
  repositories by name or ID and permissions against the installation; 422 like GitHub; returns
  repositories and permissions), `DELETE /installation/token`, `GET /installation/repositories`,
  `PUT /app/installations/{id}/suspended`, a token-checked `GET /repos/{o}/{r}`, and git smart
  HTTP for a bare repository through `git http-backend` (Basic auth `x-access-token:TOKEN`).
  Failure injection: 5xx, slow answers, a token answer with extra repositories or permissions,
  a conversion for another owner. A `cmd` wrapper serves it for interop.
* **Go tests**: bounds and refusals (each rule, alike answers for unknown and out-of-bounds
  repositories); canonical build/parse with positive and negative vectors in
  `test/vectors/github.json` shared with the web tests; narrowing at approval; grant reuse and
  subset checks; mint pinning of repository IDs; exact-answer checks; revocation at command end,
  grant end, owner revoke, admission change, bounds edit, delete; 423 after restart and Reopen;
  stage lifetime and wipe; no token in DB, WAL, audit, logs or pushes (sentinel token search);
  the key refused by `aqmas sign` and the SSH routes; key import duplicates refused.
* **Client tests**: the child environment (helper reset, insteadOf, inherited `GIT_CONFIG_*`
  appended, `GH_TOKEN` replaced), a real `git` cloning and pushing through the fake with the
  helper and with a pre-existing credential helper configured that must not be asked, signal
  forwarding and revoke on every exit path, MCP tool.
* **Interop** (`test/interop/github.sh`): real aqmasd and aqmas, `fakegh`, the soft
  authenticator: manifest conversion and installation listing, commit tap, bounds edit,
  `aqmas gh -- git ls-remote` and `git push`, reuse without a tap, owner revoke ends the grant
  and the fake sees the DELETE, restart → 423 → Reopen.
* **API base.** Production code talks to `https://api.github.com` and `https://github.com`
  only (constants, signed as `api_base` on every card); there is no configuration key. Go tests
  pass a fake base through `Options`; interop builds the binaries with the `fakegh` build tag,
  which adds a flag for a loopback base (decision `-05`).

## 9. Not in phase 1

Proxy mode (§6); organisation and user permissions; batches and windows; policy-auto; token
renewal for commands longer than an hour; GitHub Enterprise Server; suspending installations
from aqmas (use GitHub's settings page); webhooks of any kind.
