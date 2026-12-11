# Proposal: scoped Linear access through aqmas

**Proposal · 2026-12-11 · not decided.** Forgejo issue #11: "It should be possible for agents
to request a limited linear cli scope and then ideally that agent's linear-cli tool should be
proxied through aqmas, and aqmas should only allow API calls that fall within that restricted
scope." This page is a design for the owner to decide on; nothing here is built. It follows
[GITHUB.md](../../GITHUB.md) and [FORGEJO.md](../../FORGEJO.md): where it is silent, their rule
would apply with "Linear" for "GitHub". §8 lists the decisions only the owner can make.

## 1. What Linear offers (the facts the design rests on)

**One GraphQL endpoint.** Everything goes to `POST https://api.linear.app/graphql`, which
"supports introspection so you can query the whole schema" [1]. There is no REST API to classify
by path, so every check reads the GraphQL document, as `ghscope/graphql.go` does for GitHub.
Two schema facts shape the classifier (from the schema the common CLI pins [6]): there is **no
generic `node(id)`** root field (every entry point is typed: `issue`, `team`, `project`,
`comment`, `document`, ...), and IDs in mutation inputs are mostly **`String`-typed fields named
`…Id` / `…Ids`** (`IssueCreateInput.teamId`, `projectId`, `parentId`, `labelIds`, ...), not the
`ID` scalar GitHub uses, so "resolve every ID" must work from a list of ID-bearing input fields.

**Personal API keys.** Sent as `Authorization: <API_KEY>` with no `Bearer` prefix [1]. Admins,
and members if the workspace allows it, create them under Settings → Account → Security &
access; each key gets full access to what its user can reach **or** a subset of permissions
(*Read, Write, Admin, Create and update issues, Create comments*), and "you can also limit an API
key's access to specific teams in your workspace" [4]. Keys are listed and revoked in the same
place; the docs give no expiry [4]. A key **acts as the user who made it**.

**OAuth 2.0.** Authorize at `https://linear.app/oauth/authorize`, token at
`https://api.linear.app/oauth/token`, revoke at `https://api.linear.app/oauth/revoke`; the token
is sent as `Authorization: Bearer <ACCESS_TOKEN>` [1][2]. Scopes [2]: `read` (always), `write`,
`issues:create`, `comments:create`, `timeSchedule:write`, `admin`, `oauth:create`, and for the
`app` actor only `customer:read|write`, `initiative:read|write`, `customView:read`,
`app:mentionable`, `app:assignable`. The `actor` parameter decides authorship: `user` (default,
"resources are created as the user who authorized the application") or `app` ("created as the
application. Use this for agents and service accounts"); "the actor is not a permission" [2].
Authorization-code access tokens last 24 hours and are renewed with a refresh token that expires
30 days after issue (each refresh returns a new pair) [2]. **Client-credentials** tokens use the
`app` actor, last 30 days, have no refresh token, and the app "has access to all public teams in
the workspace", changeable on the app's details page [2]. OAuth applications are created by
admins (Settings → Administration → API) [4].

**Rate limits** [3]. API keys: 2,500 requests an hour **per user, shared by all that user's
keys**, and 3,000,000 complexity points an hour; OAuth apps: 5,000 requests and 2,000,000 points
per user or app user; any single query over 10,000 complexity points is refused (a connection
multiplies its children by its page size, 50 by default). Exceeding a limit answers 429
`RATELIMITED` with `Retry-After`. Headers report the cost of each query (`X-Complexity`) and
what is left.

**Files.** Private images and attachments are served from `https://uploads.linear.app` with the
same `Authorization` header [6]; uploads go through the `fileUpload` mutation, which returns a
signed URL the client then sends the bytes to (it needs *Create and update issues* or *Create
comments* [4]).

**The CLIs.** The `linear` CLI agents most likely use is `schpet/linear-cli` (formerly a
Deno/TypeScript program published on JSR and npm, rewritten in Rust; 4.2.0-alpha.2 of
2026-12-09 examined) [5][6]. What matters here, from its source and docs [6]:

- Credentials, in order: `LINEAR_API_KEY` (environment or a `.env` file), `api_key` in
  `.linear.toml`, then the logins in the system keyring (API key or OAuth with PKCE, as the user,
  read and write, no admin).
- **The endpoint can be overridden**: `LINEAR_GRAPHQL_ENDPOINT` (process environment first,
  then a project `.env`) takes any http(s) URL without credentials. OAuth logins refuse any
  endpoint but `api.linear.app` or a loopback address set in the process environment; API keys
  go wherever the endpoint points.
- **Proxies and CAs**: reqwest reads `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`; an extra
  CA bundle comes from `SSL_CERT_FILE` (or `DENO_CERT`), on top of the system and bundled roots.
- It sends named operations (`operationName`), has a raw `linear api` command for any GraphQL,
  and runs local "pre-write hooks", which its docs call "guardrails on your machine, not
  enforcement" (`linear api` skips them).
- Downloads from `uploads.linear.app` carry the key to that host directly, not to the endpoint.

Other projects named `linear-cli` exist (`rubyists/linear-cli`, `hypervideo/linear-cli`,
`scmmishra/linear-cli` among them [7]); the ones seen read `LINEAR_API_KEY` or a keyring entry.
They were not examined. Linear's official TypeScript SDK takes either `apiKey` or `accessToken`
[8].

## 2. Whose key

Three ways to hold Linear credentials on the bastion; this is the first owner decision (§8).

| | A. Owner's personal API key | B. An OAuth app, `app` actor (client credentials) | C. OAuth as the owner (authorization code) |
|---|---|---|---|
| Acts as | the owner | the app (a "bot", like FORGEJO.md's) | the owner |
| Linear-side ceiling | the key's permissions and teams [4] | the app's scopes and the teams on its details page [2] | the scopes granted |
| Setup | paste a key | an admin creates the app; aqmas holds client id and secret | a browser consent; aqmas holds a refresh token |
| Renewal | none (no documented expiry) | aqmas asks for a new token every 30 days with the secret | the refresh token rotates daily and dies after 30 idle days |
| Rate limit | 2,500/h shared with every key of the owner | 5,000/h for the app user | 5,000/h for the owner |

**Recommendation: B where the owner administers the workspace, A otherwise.** B matches the
Forgejo decision (agents act as a dedicated identity, never the owner), keeps the agents' quota
apart from the owner's, and Linear itself keeps the app out of teams it was not given. A is the
simplest and works in workspaces the owner does not administer, but everything agents write
shows as the owner, and the key's teams and permissions (set in Linear when it is made) are the
ceiling. C adds a rotating secret for no gain over A and is not recommended.

Either way the Linear-side restriction is the **ceiling** and aqmas grants narrow below it: the
guided setup tells the owner to make the key or app no wider than agents will ever need (only
the teams, no Admin).

## 3. The Vault item (kind `linear`)

Vault → Add item → Linear. The owner pastes the key (A) or the app's client id and secret (B).
Before the tap the broker checks them with one query: `viewer { id name }`, `organization { id
urlKey name }` and `teams { nodes { id key name } }`, which gives the identity the calls act as,
the workspace, and the teams the credential reaches. For A it refuses a key whose user is an
admin when the key has Admin permission, if Linear exposes that (to be checked against the
schema); for B it refuses an app whose token carries the `admin` scope. The tap signs
`linear-create` with the workspace, the identity, the teams and the bounds; the credential is
sealed in the item's bucket and never leaves the bastion. Check again, Replace and bounds
changes work as for Forgejo; a team list that changed at Linear shows on Check again and needs a
tap to accept.

## 4. What a grant names

`POST /v2/linear/requests {item, binding, access: {teams, projects, level, caps}, ttl_seconds,
reason}`; the card, narrowing, signatures (`linear-approve`, `linear-deny`, `linear-revoke`,
`linear-standing-revoke`), "don't ask again", limits and refusals before a card as for GitHub
(GITHUB.md §2).

- **`teams`**: team keys (`ENG`), at least one, each confirmed against the item's teams. The
  card shows key and name.
- **`projects`** (optional): project names or IDs inside the granted teams. With projects the
  grant is narrower: writes only to issues and documents of those projects. A project spanning
  several teams is own only if **all** its teams are granted (decision 4).
- **`level`**:
  - `read`: every read of the granted teams (and projects);
  - `comment`: `read` plus creating comments and reactions on issues of the grant, and editing
    the identity's own comments;
  - `write`: `comment` plus creating and updating issues (title, description, state, priority,
    estimate, labels, assignee, cycle, project, milestone, parent, relations, link attachments),
    and project updates on granted projects.
- **Capabilities**:

| Capability | Allows | Risk |
|---|---|---|
| `account` | workspace-wide reads beyond the granted teams: users, the organisation's settings visible to members, full-text and semantic search across teams, custom views, notifications of the identity | normal |
| `files` | `fileUpload` and the upload it signs; downloads from `uploads.linear.app` | normal |
| `projects` | create and edit projects, milestones and project documents in granted teams | normal |
| `cycles` | create and edit cycles of granted teams | normal |
| `move` | move an issue between two granted teams (both must be granted anyway) | normal |
| `delete` | archive, delete and restore issues, comments, documents, projects | **high** |
| `labels` | create, edit and delete team labels and workflow states | **high** |
| `team-admin` | team settings, memberships, templates, triage, SLAs, Git automation | **high** |
| `initiatives` | read and write initiatives and their updates (workspace-wide objects) | **high** |

Never proxied, whatever the grant: API key, OAuth application and webhook management,
integrations and their settings, organisation administration (members, invites, domains, SSO,
billing, imports and exports), audit entries, authentication sessions, `fetchData` and other
calls where Linear fetches a URL the caller supplies, subscriptions, and introspection beyond
`__typename`.

## 5. Classifying GraphQL (`internal/server/linscope`)

As `ghscope/graphql.go`, deny by default:

- **The body** is decoded strictly (`query`, `variables`, `operationName`, nothing else, no
  duplicate keys, valid UTF-8), parsed and validated against a **schema snapshot embedded in the
  release** (taken by introspection and reviewed when it is refreshed); anything the snapshot
  does not know is refused, so a new Linear field is unreachable until a release classifies it.
  The document is bounded (64 KiB; depth, visits after expanding fragments, same-name fields),
  and aqmas computes Linear's complexity estimate [3] and refuses a query over a bound below
  10,000 (the shared quota is the owner's). Multi-operation documents need `operationName`;
  only the named operation is forwarded, re-serialised.
- **Entry points** decide what is "own". `team(id)` of a granted team; `issue(id)` (a UUID or an
  identifier like `ENG-123`), `comment`, `document`, `project`, `projectMilestone`, `cycle`,
  `issueLabel`, `workflowState` and the other typed lookups are **resolved** with the item's
  credential before forwarding (issue → team; comment → its issue's, project's or document's
  team; document → its project, issue or team; project → its teams) and are own only inside the
  grant. An identifier's team key is never trusted alone: an issue that moved keeps answering to
  its old identifier. Top-level lists (`issues`, `comments`, `projects`, `documents`, `cycles`)
  and `searchIssues`, `searchDocuments`, `searchProjects` are own only with a filter or argument
  that aqmas recognises and that pins them to granted teams (for example `filter: {team: {key:
  {in: [...]}}}` combined with `and`); otherwise they need `account`. `semanticSearch`,
  `issueVcsBranchSearch` and `attachmentsForURL` need `account`. `viewer`, `organization`,
  `users`, `user` are identity-only without `account`.
- **Traversal**: from an own object, edges the schema guarantees stay inside one team are own
  (`Team.issues`, `Team.cycles`, `Team.states`, `Issue.comments`, `Issue.attachments`,
  `Issue.history`, `Comment.children`). Edges that can leave the grant are **identity-only**
  (`id`, `identifier`, `title`, `url`, `name`, `key`, ...): `Issue.children` and
  `Issue.relations` (sub-issues and related issues may belong to other teams), `Issue.project`,
  `Project.issues` and `Project.teams` (projects span teams), `Comment.parent` chains into
  project updates or initiatives, `User.assignedIssues`, `Team.members` → `User.*`. A query that
  asks more than identity through such an edge is refused with the grant that would allow it.
- **Mutations**: only those in an explicit table, each with its level or capability and the
  list of its ID-bearing arguments and input fields (`id`, `teamId`, `projectId`, `issueId`,
  `parentId`, `labelIds`, `stateId`, `cycleId`, `projectMilestoneId`, `assigneeId`,
  `subscriberIds`, ...). Every one is resolved and must fall inside the grant (users and
  workspace labels are identity: free). Changing `teamId` needs both teams and `move`. URL-typed
  inputs are allowed only where they are plain links Linear shows (an attachment's URL), never
  where Linear fetches or unfurls them, and Markdown bodies are forwarded as written (a mention
  notifies its user: the card says so at `comment` and above).
- **Responses** pass through unchanged (status, `Content-Type`, the rate-limit headers);
  errors from Linear are returned as GraphQL errors. Writes are audited (`linear_call`, with the
  operation name and the resolved team), reads counted.

**Simpler alternative (decision 2).** If the owner is content to scope by team **in Linear**
(one key or app per set of teams, each its own Vault item), aqmas does not need the resolution
and traversal rules above: the grant names only a level and capabilities, and the classifier
only sorts operations into read, `comment`, `write` and the capabilities, refusing the never-
proxied ones. That is much less code and much less risk of mis-attribution, at the cost of
coarser grants and more items.

## 6. The CLI

Two shapes, not exclusive (decision 5):

- **`aqmas linear -- COMMAND`** (like `aqmas gh`): the CLI gets or reuses a grant and runs
  COMMAND with a loopback endpoint and a placeholder key. Because the common CLI honours
  `LINEAR_GRAPHQL_ENDPOINT` from the process environment, no interception CA is needed for the
  API: `LINEAR_GRAPHQL_ENDPOINT=http://127.0.0.1:<port>/graphql` and `LINEAR_API_KEY=<per-run
  bearer>`; the local endpoint accepts only that bearer, refuses browser `Origin`s and forwards
  each request over the mutual-TLS agent channel to `ANY /linear/graphql` on aqmasd with
  `X-Aqmas-Grant`. aqmasd classifies, injects the real credential and forwards to
  `https://api.linear.app/graphql` (a constant). Private file downloads go straight to
  `uploads.linear.app` and fail with the placeholder; serving them needs `HTTPS_PROXY` and a
  per-run CA name-constrained to that host, as `aqmas gh` does (phase 2). Programs that do not
  honour the variable (other CLIs, the SDK without an override) need the `HTTPS_PROXY` route for
  `api.linear.app` too. A `.linear.toml` `api_key` loses to the environment variable; a keyring
  login is never consulted while `LINEAR_API_KEY` is set.
- **`aqmas linear api` and curated commands** (like `aqmas fj`): `aqmas linear api
  --query-file Q.graphql [--var k=v]... [--operation NAME]` prints Linear's JSON; `aqmas linear
  issue list|view|create|comment|update`, `team list`, `show`, `end`, with `--item`, `--team`
  (repeatable; default from `.linear.toml`'s team when present), `--project`, `--access`,
  `--cap`, `--ttl`, `--why`, `--json`. MCP: `aqmas_linear_graphql` and, if wanted,
  `aqmas_linear_issue`.
- **Optional: issues filed with their exact text** (as FORGEJO.md §2.6): `aqmas linear issue
  create` without a grant, one card showing the team, title, description and labels, the passkey
  signing the description's SHA-256, a footer naming the host and Ref (decision 6).

## 7. Threats

- **A compromised host with a grant**: for its life, every call the grant allows on its teams,
  as the key's identity (the owner under A), only from that host and through aqmasd, which
  audits writes and stops at revocation. At `comment` and `write` it can post text that
  mentions and notifies people, and change issues others rely on.
- **The credential** (a running broker with the bucket open, or the recovery identity plus a
  backup): what the key or app can do at Linear, from anywhere, until revoked there. A key
  restricted in Linear (teams, no Admin) limits this; under B the 30-day token is the exposure,
  the client secret a longer one.
- **Mis-attribution in the classifier** is the main design risk, as for GitHub: an edge or
  lookup that reaches another team. Hence resolution of every ID, identity-only traversal on
  edges that may leave the grant, a pinned schema and refusal of anything unknown; or the simpler
  Linear-side scoping of §5.
- **The owner's quota**: under A, agents share the owner's 2,500 requests an hour; per-grant and
  per-host call limits and the complexity bound keep one grant from exhausting it.
- **Data flowing to Linear**: comments and descriptions are agent-written Markdown, images and
  files upload to Linear's storage; nothing aqmas checks stops an agent pasting a secret into a
  comment (the same as GitHub and Forgejo). Linear-side pre-write hooks in the CLI are advisory
  only [6].
- **Untrusted text flowing to agents**: issue and comment text is written by anyone in the
  workspace and reaches agents as data; it is not an instruction (as `aqmas ls` descriptions).
- **The local endpoint** answers only its bearer on loopback; the same user can use it (the host
  is one trust domain).

## 8. Decisions for the owner

1. **Whose key**: A (your personal API key, restricted in Linear; acts as you), B (an OAuth app
   with the `app` actor; acts as the app; needs a workspace admin), or both as two item kinds.
   Recommended: B where you administer the workspace, else A.
2. **Where team scoping lives**: in aqmas per grant (the full classifier of §5), or in Linear
   per item (one key or app per set of teams; aqmas grants only levels and capabilities). The
   second is far simpler and safer to build.
3. **Levels and capabilities**: are `read` / `comment` / `write` and the table in §4 the right
   cut, which capabilities are high-risk, and which calls are never proxied.
4. **Projects across teams**: may a grant name projects, and is a multi-team project inside a
   grant only when all its teams are granted (proposed) or when any is.
5. **CLI shape**: wrap the existing `linear` CLI (`aqmas linear -- linear ...`), curated
   `aqmas linear` commands with a raw `api`, or both; and whether file downloads (an
   interception proxy for `uploads.linear.app`) are needed in the first release.
6. **Exact-text issue filing** without a grant, as for Forgejo: wanted or not.
7. **"Don't ask again"** for Linear grants, and its cap (Forgejo and GitHub start at 0, off).

## Sources

1. Linear, "GraphQL API": <https://linear.app/developers/graphql>
2. Linear, "OAuth 2.0 authentication": <https://linear.app/developers/oauth-2-0-authentication>
3. Linear, "Rate limiting": <https://linear.app/developers/rate-limiting>
4. Linear, "API and Webhooks": <https://linear.app/docs/api-and-webhooks>
5. `schpet/linear-cli` README (JSR, 2.5.0): <https://jsr.io/@schpet/linear-cli/2.5.0/README.md>
6. `schpet/linear-cli` source at 4.2.0-alpha.2: <https://github.com/schpet/linear-cli>
   (`docs/authentication.md`, `docs/hooks.md`, `crates/linear-cli/src/client.rs`,
   `crates/linear-cli/src/client/config.rs`, `crates/linear-cli/src/config/options.rs`,
   `crates/linear-cli/src/config/network.rs`, `graphql/schema.graphql`)
7. Other CLIs: <https://github.com/rubyists/linear-cli>, <https://github.com/hypervideo/linear-cli>,
   <https://github.com/scmmishra/linear-cli>
8. Linear, "SDK": <https://linear.app/developers/sdk>
