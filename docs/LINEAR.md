# Linear access through aqmas

**Design · 2026-12-15.** Owner decision [`261215-140000-02`](decisions/261215-140000-02-linear-access.md)
(Forgejo issue #11). Modelled on [GITHUB.md](GITHUB.md) and [FORGEJO.md](FORGEJO.md); where this
page is silent, their rule applies with "Linear" for "GitHub". Wire contract:
[API.md](API.md#linear-proxy).

Agents use the `linear` CLI (or anything that speaks Linear's GraphQL API) unchanged, through
aqmas, with access the owner approves with a passkey:

```sh
aqmas linear --why "read ENG-123 before fixing it" -- linear issue view ENG-123
aqmas linear --access comment --why "answer the question on ENG-123" -- linear issue comment …
aqmas linear --access write --why "file the regression found in the release test" -- linear issue create …
aqmas linear show ; aqmas linear end
```

**The owner's key, scoped in Linear.** An item holds the owner's **personal API key**. Linear
lets a key be limited to some teams and to fewer permissions; the owner makes one key per set
of teams agents may reach (without Admin), and each key is one Vault item. That restriction is
the boundary: aqmas does not resolve IDs to teams. A grant names a **level** and
**capabilities**; aqmas sorts every GraphQL call into those and refuses what is never proxied.
**Everything acts as the owner**: comments, issues and edits show the owner's Linear account,
and calls count against the owner's rate limit (2,500 requests an hour, shared by all the
owner's keys). The key never leaves the bastion.

## 1. The Vault item (kind `linear`)

Vault → Add item → **Linear** (guided). The page says how to make the key: in Linear, Settings →
Account → Security & access → New API key; choose the teams agents may reach and leave out
Admin. The owner pastes it; the page encrypts it to a one-time broker key (Vault transport
encryption, purpose `linear-key`). Before the tap the broker checks it with one query:

```graphql
query AqmasCheck { viewer { id name admin } organization { id name urlKey } teams(first: 250) { nodes { id key name } pageInfo { hasNextPage } } }
```

and the page shows who the key acts as, the workspace, and the teams it reaches (key and
name). Refused: a key Linear does not accept, an OAuth token (`lin_oauth_…`), anything but one
line of printable ASCII. Warned about: a key that does not start with `lin_api_`, a key of a
workspace admin (Linear does not say whether the key itself has Admin: make sure it has not),
a key that reaches no team, more than 250 teams. One tap (`linear-create`) signs the identity,
the workspace, the teams, the key's digest and the bounds; the key is sealed in the item's own
bucket like a signer's (scheme `linear-key`, never usable by `aqmas sign`), with no reveal.

**Check again** (`POST /api/ui/linear/recheck`, no tap, read-only; the item's bucket must be
open, otherwise 423) runs the same query with the sealed key and reports whether Linear still
accepts it, whether it is still the item's user and workspace, and **whether the teams it
reaches changed** (added and removed team keys). Nothing signed changes; only `checked_at`
moves when the answer is good. At most once every ten seconds per item.

**Replace key** (`linear-key`) takes a new key of the same user and workspace, or the same key
again to record teams that changed in Linear: one tap, a new revision, which ends the item's
grants, rules and pending requests. **Bounds** change with `linear-bounds` (one tap, a new
revision).

## 2. Grants

### 2.1 What an agent asks

`aqmas linear [--item PATH] [--access read|comment|write] [--cap NAME ...] [--ttl D] --why ... --
COMMAND`. Without `--item` the broker uses the host's only Linear item (`not_found` when there
is none or several). A live grant of this host for the item that covers the ask (a level not
above, capabilities a subset) is reused without a tap and without `--why`.

### 2.2 Levels and capabilities

| Level | Allows |
|---|---|
| `read` | every read the key reaches, except what a capability below covers |
| `comment` | `read`, plus comments and replies (create, edit, resolve), and reactions. A mention notifies its user |
| `write` | `comment`, plus creating and editing issues (title, description, state, priority, estimate, labels, assignee, cycle, project, milestone, parent), their relations, link attachments, subscribers and reminders, issue–release links, and project status updates |

| Capability | Allows | Risk |
|---|---|---|
| `account` | the owner's own Linear account: inbox and notifications, favourites, saved views, view preferences, drafts, settings and profile (read and write) | normal |
| `files` | `fileUpload` (the signed upload the CLI then sends the bytes to) | normal |
| `projects` | create and edit projects, milestones, documents and project links | normal |
| `cycles` | create and edit cycles | normal |
| `move` | move an issue to another team the key reaches (`teamId` in an issue update), or a milestone to another project | normal |
| `delete` | archive, delete and restore issues, comments, documents, projects, milestones, cycles and updates | **high** |
| `labels` | create, edit and delete issue, project and initiative labels, workflow states and project statuses | **high** |
| `team-admin` | team settings, creating and deleting teams, memberships, templates, triage, intake addresses, schedules, Git automation, team home pins, and who an issue or document is shared with | **high** |
| `initiatives` | read and write initiatives, their updates, labels and links (workspace-wide objects), wherever they appear | **high** |

A grant with a high-risk capability: red card, TTL at most one hour, never "don't ask again".

**Never proxied**, whatever the grant: API keys, access keys and OAuth applications; webhooks;
integrations and their settings (including every `attachmentLink…` of an integration and
`attachmentLinkURL`, which fetches the page through them); workspace administration (members,
invites, roles, domains, SSO, billing and usage); imports and exports; audit entries; sign-in
and authentication sessions; anything that makes Linear fetch a URL the caller supplies
(`imageUploadFromUrl`, an attachment's `iconUrl`, a profile's `avatarUrl`); GraphQL
subscriptions; introspection beyond `__typename`; invite and calendar links
(`inviteHash`, `calendarHash`, `cycleCalenderUrl`) and the workspace's security settings
wherever they are selected. **Not offered in this release** (refused, a later release may
classify them): customers and customer needs, writes to releases and release pipelines,
roadmaps (deprecated by Linear), custom emoji, the Linear Agent's skills and OAuth-app agent
sessions (including delegating an issue to an agent, which starts one), workspace home pins,
support messages and analytics events.

### 2.3 Refusals before a card

As GitHub's: the item resolved for the host's admission (404 / `not_admitted`); then 403
`forbidden` with a precise message and no card for a level or capability the bounds do not
offer, a TTL over the maximum, or a high-risk grant over an hour. Audited (`linear_refused`),
counted towards the host's hourly limit; the CLI exits 3.

### 2.4 The card and the signature

Organisation › service › item; **acts as** the owner's Linear name, in the workspace; the
teams the key reaches (as recorded when the key was stored); the host, class and address; the
level in the page's words; each capability, high ones red; at `comment` and above, that a
mention notifies its user; the TTL; the Ref; the reason, marked unverified. The owner may
**narrow** (lower the level, untick capabilities, shorten the TTL) and choose "don't ask
again"; never widen. Vault canonical actions `linear-approve`, `linear-deny`, `linear-revoke`,
`linear-standing-revoke`; the signed record binds the item, its revision, the identity and
workspace, the host binding and address, the requested and approved level and capabilities,
the TTL and the standing choice. The broker rebuilds it at finish and applies only if
byte-identical.

### 2.5 "Don't ask again", bounds, limits

**"Don't ask again"** for any request without a high-risk capability: 1, 6 or 24 hours, or 3, 7
or 30 days, up to the item's `standing_cap_seconds` (0, off, for a new item) and the configured
ceiling (`[ttl] rule_max_hours`, 24 hours unless set). The owner sets the limit up to that
ceiling; one set under a higher ceiling is kept when the ceiling is lowered, but rules and the
card stop at the ceiling (decision `261217-163555-01`). A rule matches the
same enrolment and address, item revision, a level not above and capabilities a subset, and a
TTL within the approved one; it keeps the item's bucket open while it lives (BUCKETS.md §5).
It ends at its time, on its own Revoke, and when the owner revokes the grant it came with or a
grant it approved (the other grants it approved end too).
Batches and approval windows never decide Linear requests.

| Bound | Default | Range |
|---|---|---|
| `levels` offered | `read`, `comment`, `write` | `read`; `read`, `comment`; or all three |
| `caps` offered | all | any |
| `default_ttl_seconds` / `max_ttl_seconds` | 3600 / 3600 | 60–28800; high-risk grants ≤ 3600 |
| `standing_cap_seconds` | 0 | 0 to `[ttl] rule_max_hours` (24 hours unless set; at most 2592000) |

Per host: 5 pending (shared with every kind), 30 Linear requests an hour (those a "don't ask
again" rule approves are not counted); proxy 120 calls a minute, counted before any work
(refused calls too), 30 mutations a minute, counted once the call is classified, and at most 8
calls in flight. Per grant: 600
calls and 1,000,000 estimated complexity points an hour (Linear allows the owner 3,000,000).
One call: a body of at most 1 MiB, a GraphQL document of at most 64 KiB, at most 10 mutation
fields, an estimated complexity of at most 9,000 points (Linear refuses over 10,000); an answer
of at most 16 MiB.

**The per-host hourly cap** (owner, 2026-12-17). A "don't ask again" rule approves a new grant
without a tap, and each grant has its own budget, so a grant's budget alone does not bound a
host. Every call aqmasd forwards to Linear is therefore also counted against the host (by
its name: an enrolment that replaces a host keeps its count), **across all its grants and all
Linear items**, in a rolling hour counted in
one-minute steps: by default at most **1,000 calls and 1,500,000 estimated complexity points**
(40% and 50% of what Linear allows the owner's keys an hour). A call that would pass either
cap is refused before it reaches Linear, whichever grant it uses: 429 `rate_limited`, with a
message naming the cap and the minute (UTC) from which a call is accepted again, the same time
in `Retry-After` and in the error's `retry_after_seconds` and `retry_at`, and the cap in its
`limit` (§3). Refused calls (not forwarded) do not count against it; the minute limits above
bound them. The refusal is audited (`linear_call_refused`, naming the cap and the retry time),
at most once a minute per host; the next entry says how many were not (`suppressed=N`). The
count lives in aqmasd's memory, as the other rates do: a restart starts it again.

The caps are the broker's configuration, not an item's bounds:

```toml
[linear]
host_calls_per_hour  = 1000      # 1 to 100,000; 0 or left out: 1000
host_points_per_hour = 1500000   # 9,000 to 100,000,000; 0 or left out: 1,500,000
```

They are not set per item or per organisation: the count is one per host across items (a
per-item value would let a host with several items multiply it), and Linear items take their
other limits from their signed bounds, not from an organisation's policy. `[linear]` is not
part of the configuration fingerprint (like `[vetting]`): a change takes effect at the next
restart of aqmasd and needs no configuration review. A configuration proposal may change it
(the owner approves every line). The owner sees each host's count on its Linear grant cards
under Approvals ("build-1 made 312 of at most 1,000 Linear calls … in the last hour, all its
grants together", in amber at the cap of calls, or within one call's largest estimate of the
cap of points), also on a new request from a host that called Linear
this hour; the host sees it in `aqmas linear show`.

The longest "don't ask again" an item offers is the item's own bound, `standing_cap_seconds`
(off for a new item; 1, 6 or 24 hours on the item's page, "Edit what hosts may ask for"; at
most 24 hours, the ceiling of every rule), so it is configurable per item, as the owner asked
for (issue #11).

## 3. The proxy

`POST /linear/graphql` on the agent API, with `X-Aqmas-Grant: ID` (the host's live grant, from
its own enrolment and address) and a JSON body. aqmasd classifies the call (§3.1); a call the
grant does not cover is refused with 403, `X-Aqmas-Error: no_grant` and `X-Aqmas-Needs` (the
`aqmas linear` flags a grant would need), in GraphQL's error shape (`{"errors":[{"message":
"aqmas no_grant: …","extensions":{"code":"AQMAS_NO_GRANT","needs":"--cap delete"}}]}`) so the
CLI prints the message. Otherwise it forwards **the re-serialised request** (§3.1) to
`https://api.linear.app/graphql`, a constant, with `Authorization: KEY` and nothing of the
caller's headers, never follows a redirect, and passes back the status, `Content-Type`,
`Retry-After`, `X-Complexity` and the `X-RateLimit-*` headers and the body unchanged (Linear's
own errors are GraphQL errors already). Mutations are audited (`linear_call`, with the
operation's name and root fields, the level and capabilities, and Linear's status); refused
mutations too (`linear_call_refused`); reads are counted and logged. A call past a rate is
refused with 429 `rate_limited` in the same error shape, with `Retry-After` and the
extensions `retry_after_seconds` and, for the per-host hourly caps (§2.5), `retry_at` and
`limit` (`host_calls_per_hour` or `host_points_per_hour`):

```json
{"errors":[{"message":"aqmas rate_limited: this host has made 1000 Linear calls in the last hour, its cap of 1000 across all its grants and items (host_calls_per_hour in the broker's [linear] configuration); a new grant does not reset it. Calls are accepted again from 14:05 UTC (in about 7 minutes)","extensions":{"code":"AQMAS_RATE_LIMITED","limit":"host_calls_per_hour","retry_after_seconds":412,"retry_at":"2026-12-17T14:05:00Z"}}]}
```

### 3.1 Classifying GraphQL (`internal/server/linscope`)

Deny by default:

* **The body** is decoded strictly: one JSON object with only `query`, `variables` and
  `operationName`, no duplicate keys at any depth, valid UTF-8; `Content-Type:
  application/json`; no query string.
* **The document** is parsed and bounded before validation: at most 2000 selections after
  expanding fragments, depth 20, no fragment cycles, at most 12 fields sharing a response name
  in one selection. Then only the chosen operation (`operationName`, or the only one) and the
  fragments it uses are kept, formatted again, and **validated against the schema embedded in
  the release** (Linear's published schema; `linscope/schema/README.md` names its source,
  commit and licence): a field, argument or type the schema does not know is refused, so a
  new Linear field is unreachable until a release classifies it. Only the variables the
  operation declares are kept, and they must coerce to their types.
* **Root fields**: every root field of Query and Mutation in the schema is either in the rule
  table (`rules.go`: its level and capabilities) or refused with a reason; a test keeps this
  complete. A mutation's root field needs at least `comment`. A few mutation rules read their
  arguments: an issue update with `input.teamId` needs `move`; `userUpdate` is allowed only
  as `id: "me"`. Some input fields count wherever they appear in a mutation's arguments,
  however they are passed: `trashed` (trashing or restoring an archived issue, document,
  project or initiative) needs `delete`; `inheritsSharedAccess` (a sub-issue shared like its
  parent) needs `team-admin`; `initiativeId`, `initiativeUpdateId` and `relatedInitiativeId`
  (a comment, reaction, document or link on an initiative) need `initiatives`; and these are
  refused: `iconUrl`, `displayIconUrl` and `avatarUrl` (URLs Linear loads), `delegateId`
  with a value (delegating an issue to an agent starts that agent's session; clearing it is
  allowed), a team's `securitySettings`, `scimManaged` and `scimGroupName`, and the Slack
  integration's `slackChannelName`, `slackNewIssue`, `slackIssueComments`,
  `slackIssueStatuses` and `createOnSyncedSlackThread: true`. Arguments nested deeper than
  32 levels are refused. A mutation's arguments are read as GraphQL's input coercion gives
  them to Linear (decision `261224-202254-01`): one value given where the schema has a list
  (`issueBatchCreate` with one issue for `issues`, not a list of one) is the list of that
  value, written in the document or passed in a variable or a variable's default, at any
  depth, and its fields count as a list item's do. Arguments aqmas cannot read in that form
  are refused, never passed over.
* **Every selected field, at any depth**, is checked by the type it returns and by its name:
  a never-proxied type (an integration, a webhook, an invite, a paid subscription, …) is
  refused however it is reached, initiative types need `initiatives` and the account's types
  `account` wherever they appear, and the never-proxied fields above are refused.
* **Complexity** is estimated as Linear describes it: an object 1 point, a scalar 0.1, a
  connection or list multiplies its selection by its `first`/`last` (the larger when both are
  given, in any numeric form a variable may carry), or 50.
* What is forwarded is exactly what was classified: `{"query": the formatted operation and its
  fragments, "variables": the declared ones, "operationName": its name}`.

## 4. The CLI

`aqmas linear [flags] -- COMMAND` gets (or reuses) a grant, starts a **local endpoint** and runs
COMMAND as its child, exiting with its status. Its environment is the CLI's own plus:

| Variable | Value |
|---|---|
| `LINEAR_GRAPHQL_ENDPOINT` | `http://127.0.0.1:<port>/graphql` |
| `LINEAR_API_KEY` | a per-run placeholder (`aqmas_placeholder_` and 64 hex digits), worthless outside this run |
| `NO_PROXY`, `no_proxy` | the inherited value plus `127.0.0.1` |

`LINEAR_ACCESS_TOKEN`, `LINEAR_TOKEN` and `LINEAR_OAUTH_TOKEN` are removed. The `linear` CLI
(`schpet/linear-cli`) reads `LINEAR_GRAPHQL_ENDPOINT` and `LINEAR_API_KEY` from the process
environment before its own configuration and keyring, so it talks to the local endpoint with
the placeholder. The local endpoint:

* listens on 127.0.0.1 only and answers only `POST /graphql` (404 for any other path, 405 for
  any other method);
* answers only the placeholder, sent as Linear's `Authorization: KEY` or as `Bearer KEY`
  (constant-time compare; 401 otherwise);
* refuses any request with an `Origin` or `Sec-Fetch-Site` header (a browser) and any `Host`
  but its own address (DNS rebinding);
* forwards the body to aqmasd over the mutual-TLS agent channel with the grant, never the
  caller's headers, and streams the answer back (status, `Content-Type`, rate-limit headers);
* prints aqmas's refusals to stderr once each, with the flags that would allow them.

**File downloads are not in this release.** Private images and attachments are served from
`https://uploads.linear.app`, to which the CLI sends the key directly: with the placeholder
those downloads fail. Uploads work (`--cap files`): `fileUpload` returns a signed URL the CLI
sends the bytes to without the key. A per-run CA and `HTTPS_PROXY` for `uploads.linear.app`,
as `aqmas gh` has for GitHub, would serve downloads; deferred. Programs that do not honour
`LINEAR_GRAPHQL_ENDPOINT` cannot be served either.

* `aqmas linear show [--item PATH]`: the item, who it acts as, the teams, the bounds, this
  host's Linear use in the last hour against its caps (§2.5), and its live grants; no approval.
* `aqmas linear end [--item PATH]`: end this host's live grants for the item (a rule they carry
  stays; the owner ends rules).

MCP: `aqmas_with_linear` (command, why, item, access, caps, cwd, ttl_seconds) runs a command
as `aqmas linear` does and returns its exit code, output, the grant and aqmas's notes. There are
no curated `aqmas linear issue …` commands and no exact-text issue filing (owner, 2026-12-15).

## 5. Threats

* **A compromised host with a grant**: for its life, every call the grant allows, as the
  owner, in the teams the key reaches, only from that host and through aqmasd, which audits
  writes, counts the rest and stops at revocation. At `comment` and above it can post text
  that mentions and notifies people, and change issues others rely on.
* **The key** (a running broker with the bucket open, or the recovery identity plus a backup):
  what the key can do at Linear, from anywhere, until revoked there. Restrict the key in
  Linear (teams, no Admin): that is also what a grant can reach.
* **Mis-classification**: a call sorted into too low a level. The pinned schema, the complete
  root-field table, type checks at every depth and the refusal of anything unknown keep this
  small; team scoping is Linear's, so no call can reach a team the key cannot.
* **The owner's quota**: agents share the owner's hourly limits; per-grant call and point
  budgets and the per-call complexity bound keep one grant from exhausting them, and the
  per-host hourly caps (§2.5) keep one host from exhausting them with many grants (a "don't
  ask again" rule makes new grants without a tap). Several hosts running away together can
  still use up the owner's quota; lower the caps if that matters.
* **Data flowing to Linear and to agents**: as for GitHub and Forgejo, nothing aqmas checks stops
  an agent pasting a secret into a comment; issue and comment text written by anyone in the
  workspace reaches agents as data, not instructions.
* **The local endpoint** answers only its placeholder on loopback; the same user can use it
  while the command runs (the host is one trust domain).
