# aqmas's own data tree: agents read it, and propose narrowing changes

Forgejo issue #22; decision `261215-150000-02`. Stage 0 (reads) and Stage 1 (narrowing writes
through existing actions) of the roadmap in that issue. Stages 2 and 3 are not built; see "Not
built yet" at the end.

An agent can ask the owner to **read** a branch of aqmas's own data (the fleet, the hosts,
an organisation's policy and items, its own grants, the audit log), and can **propose a batch
of writes** to settings. The owner decides each on a card with a passkey. A read grant then
lets the agent read under that branch for a while; an approved batch is applied all at once,
or not at all.

The motivating case: find out why some hosts do not upgrade aqmas (`fleet/hosts`), then turn
fleet upgrades off (`fleet/autoupgrade=off`).

## The tree

| Path | What it holds | Writable (Stage 1) |
|---|---|---|
| `fleet/autoupgrade` | The owner's fleet upgrade order: `off` or `follow` | `off` only |
| `fleet/autoupgrade/version`, `revision`, `set_at` | The signed version, the order's revision, when it was set | no |
| `fleet/interval_seconds` | How often hosts check in | no |
| `fleet/hosts/HOST/...` | What each host reports: `class`, `version`, `os`, `arch`, `install`, `autoupgrade`, `seen_at`, `checkin_at`, `result`, `result_from`, `result_to`, `result_error`, `result_at`, `behind` | no (reported by the host) |
| `hosts/HOST/...` | `class`, `enrollment`, `fingerprint` (client certificate SHA-256), `created`, `not_after`, `orgs/ORG` (admitted, only the asking host's organisations) | no |
| `catalogue/ORG/title`, `revision` | The organisation | no |
| `catalogue/ORG/policy/...` | `default_seconds`, `soft_cap_seconds`, `indefinite`, `standing_default_seconds`, `standing_soft_cap_seconds`, `standing_indefinite`, `discovery`, `deny_get` | numbers lower; `indefinite`, `standing_indefinite` false; `deny_get` true |
| `catalogue/ORG/services/SERVICE/title`, `.../SET/{title,kind,revision,archived}` | Item names (only where listing is on) | no |
| `catalogue/ORG/rules/SERVICE/SET[/scopes/SCOPE]/{auto,standing,relax_proxy_duration}` | Per-item rules (only where listing is on) | false only |
| `approvals/grants/ID/...` | This host's live grants: `kind`, `target`, `login_user`, `scope`, `not_before`, `not_after` | no |
| `approvals/standing/ID/...` | This host's live standing approvals: `kind`, `target`, `login_user`, `scope`, `max_ttl_seconds`, `expires` | no |
| `approvals/tree/ID/...` | This host's live read grants: `path`, `until`, `standing_until` | no |
| `audit` | Audit entries (see "Audit") | no |

Times are RFC 3339 UTC strings ("" for never). The list is closed: `treeFields` in
`internal/server/treeread.go` is the allowlist of every path that may carry a value, and a test
walks the whole tree and fails on anything else.

## Paths

A path is 1 to 10 segments joined by `/`; a segment starts with an ASCII letter or digit and
continues with letters, digits, `.`, `_` and `-` (at most 128 bytes); the first segment is one of
`approvals`, `audit`, `catalogue`, `fleet`, `hosts` (`internal/treepath`). Nothing is repaired:
no trimming, no decoding, no case folding. So there is no `..`, no empty segment, no leading or
trailing `/`, no percent-encoding and nothing outside ASCII, and a path has exactly one
spelling. A grant on a path covers that path and the paths that start with all of its segments:
`fleet/hosts/web-0` covers `fleet/hosts/web-0/version`, never `fleet/hosts/web-01`.

## Reading

1. The agent asks: `aqmas tree request PATH --why "..." [--ttl 30m]` (`POST /v2/tree/requests`).
   The path must exist for this host now; another organisation's branch is `not_found`, as a
   path that does not exist. The length is 1 minute to 24 hours (and at most the host class's
   `[ttl] max_seconds`); the default is one hour.
2. The owner sees a card: the host, the branch, the length asked, the address, the agent's
   reason (unverified). The owner may **shorten** the grant and may add **"don't ask again"**
   for up to 24 hours (and at most the class's `max_standing_hours` and `[ttl]
   rule_max_hours`), never shorter than the
   grant. The passkey signs the request, the host, the enrolment, the address, the branch, the
   length and the rule's length.
3. While the grant lasts, `aqmas tree get PATH` (`GET /v2/tree?path=PATH`) returns the node at
   PATH and everything below it, for any PATH the grant covers. Every read is audited
   (`tree_read`, object `tree:GRANT`, with the path and the address).
4. While a "don't ask again" rule lasts, a later read request **from the same host and
   address**, for the rule's branch or a path below it, and no longer than the rule's grant, is
   approved at once without a card (`tree_auto_approve`). A rule never approves a write and is
   never created, extended or changed by an agent. As every other kind of rule
   ([BUCKETS.md](BUCKETS.md) §5), a rule is armed by the owner's tap in the running broker:
   after a restart, or Close all, it is **paused** (`rule_paused`; the Hosts page says so) and
   the next matching request is an ordinary card. Choosing "don't ask again" on that card arms
   a new rule.
5. The agent ends its grant (and its rule) with `aqmas tree end ID`; the owner ends any with
   End on the Hosts page. Both need no passkey: they only take access away. Revoking the
   host ends them too.

A read grant is bound to the host and the address that asked, like other grants. Reads are
answered from the store at the moment of the read, with the scope worked out again each time:
if the host loses an admission, that organisation's branch disappears from its reads at once,
even under a live grant.

### What a host can see

- `catalogue/ORG` only for organisations that **admit the host now**. Its policy is always
  there; its items (`services`) and per-item rules (`rules`) only when the organisation allows
  listing (`discovery`), as for `GET /v2/catalogue`.
- `hosts/HOST` and `fleet/hosts/HOST` only for the host itself and for hosts admitted to one of
  its organisations; `hosts/HOST/orgs` names only the asking host's own organisations.
- `approvals` only the host's own grants, standing approvals and read grants.
- `fleet/autoupgrade` (the order every host already learns at check-in).
- `audit`: see below.

A missing node, and one the host may not see, are the same answer (`not_found`). A read without
a covering grant is refused (`no_grant`, 403) before anything is looked up, so it reveals
nothing either.

### Audit

The owner decided that all of the audit log is readable once granted, within the organisation
boundary. The audit table has no organisation column, so `audit` is a fixed filter
(`store.TreeAudit`) of the entries that concern the host or its organisations:

- entries the host made (actor `host:NAME`) and entries about it (object `host:NAME`), since its
  enrolment;
- entries about its own requests, grants, standing approvals and tree requests (objects
  `request:`, `grant:`, `standing:`, `tree:` of its rows) and its admissions (`org_host:` of its
  enrolment);
- the fleet order (`fleet:cli`);
- entries about the organisations that admit it (`organisation:ORG`, `org_policy:ORG`), and
  about their items (`set:SET`) only where the organisation lets hosts list its items
  (`discovery`), as for the items themselves.

Everything else (other hosts' activity, other organisations, the owner's passkeys, sessions,
seal and notification settings) is not returned. Newest first, 200 by default, at most 1000 a
read and about 1 MiB of text (at least one entry); `--before ID` pages back from the last
entry returned, so nothing is skipped.

### Never in the tree

Secrets are left out at the source: the builder writes only the fields in `treeFields`, each
from a typed row, never by copying a struct or a row. Never in the tree: env and secret values,
private keys, tokens (GitHub, Forgejo, Cloudflare, workload), the ntfy topic URL, the APNs key,
vetting keys, passkey credentials, sessions, bucket and scope keys, recovery material. The test
`TestTreeNoSecretsAndBoundary` stores a secret with a sentinel value and note, walks every path
of the tree for two hosts in different organisations, and checks the allowlist, the sentinel
and the boundary.

Two kinds of value are free text the allowlist cannot vet field by field: titles, and the
`audit` branch, which is one leaf whose entries carry each audit entry's `detail` as written.
The audit log itself never records a secret value (a token's or key's ID, digest or
fingerprint at most: `cf_lookup` and `cf_token_mint` name a Cloudflare token ID and account
ID, for example), so the tree inherits that rule rather than enforcing it: a new audit entry
that wrote a value would reach every host with an `audit` grant. The sentinel test covers
only the entries its fixture makes.

## Writing (Stage 1: narrowing only)

`aqmas tree propose PATH=VALUE [PATH=VALUE ...] --why "..."` (`POST /v2/tree/writes`) proposes
a batch of up to 16 changes. A value is `true`, `false`, a whole number or a lowercase word
(`treepath.Value`); nothing else is ever written through the tree.

Before a card exists, every change is checked:

1. **Allowlist.** The path matches an entry of `treeWritables` (`internal/server/treewrite.go`).
   Anything else is refused (`403`), with the reason when it is on the never-writable list.
2. **Visible.** The path exists for this host now (`not_found` otherwise, as for reads). No read
   grant is needed to propose.
3. **Narrowing.** The change moves in the only direction Stage 1 allows: a number strictly
   lower (not below zero), a switch from `true` to `false` (`deny_get` from `false` to `true`),
   `fleet/autoupgrade` to `off`. An unchanged value is refused too.
4. **Old value.** The broker records the current value and the revision of what it belongs to
   (the organisation's policy revision, the fleet order's revision). If the agent sent `old`
   and it is no longer current, the proposal is refused (`409`).
5. **Still a policy.** An organisation's policy after the batch must still be valid (default
   at least `[ttl] min_seconds` and at most the soft cap; standing default at most the
   standing soft cap).

The owner's card lists each path with its current value, the new value, the revision and the
canonical action it maps to, and says what applying that action does. **Any policy write
replaces the organisation's policy, which ends its live grants and "don't ask again" rules,
also those that would still fit** (open question 2 of the roadmap; this is the cautious
reading). One tap approves the whole batch.

### One path, one action

Each writable path maps to exactly one canonical action aqmas already performs, and the change
goes through that action's own validation and apply code:

| Paths | Action | Applied by |
|---|---|---|
| `fleet/autoupgrade` | `fleet:off` (what the owner's "Turn off" does) | `fleetOffQ`, the code behind `POST /api/ui/fleet/off`, at the signed revision |
| `catalogue/ORG/policy/*`, `catalogue/ORG/rules/...` | `org_policy:replace` | The batch's changes to one organisation become one `api.CatalogueChange` (the current policy and rules with these fields changed, `result_revision` one higher); its canonical v2 text is built and parsed (`canon.Build`/`Parse`: its shape checks), and `catalogueApplyQ` checks it against the catalogue (`validateChange`) and writes it, as the owner's own policy card does. Its audit entry says `via=tree:ID`. |

### All or none, compare and swap

When the owner taps, in one transaction: the passkey and the owner's session are checked; the
batch is derived again from the store and must equal the signed record byte for byte; **every
change's current value and revision must still be the ones on the card** (and still narrowing
and still visible to the host); then every action is applied. If any check or any apply fails,
the transaction rolls back and nothing changes. A batch that can no longer apply as shown is
marked `stale` with the reason (`tree_write_stale`), so the agent learns to read again; it is
never retried.

### Never writable by agents

Refused before a card, whatever the value: grants and "don't ask again" rules (`approvals`:
creating, extending, raising or changing one is the owner's decision); the audit log; host
identities and admissions (`hosts`; removing an admission is not in Stage 1, open question 4);
what hosts report (`fleet/hosts`); the signed fleet version; items, titles and revisions;
`discovery`; raising any limit or turning anything on. Everything the roadmap marks "never"
(passkeys, sessions, the seal, buckets, secret values, decisions, approvers, bastion access,
updates, purges, notification devices, the Cloudflare account and locked configuration keys)
has no path in the tree at all. There is no "don't ask again" for writes.

## Threat model

Trusted: aqmasd, the owner's passkey and session, as everywhere. The tree adds no new
authority: every grant and every write is the owner's tap on a card that shows what is signed.

Untrusted: the agent and its host. Assume an agent that is wrong, or hostile, or steered by
text it read.

| Threat | What stops it |
|---|---|
| An agent reads another client's organisation through the tree | Scope worked out at each read from live admissions; hidden and missing are the same `not_found`; no `catalogue/ORG` for an organisation that does not admit the host; other hosts' admissions elsewhere are not shown; test `TestTreeNoSecretsAndBoundary` |
| A secret reaches an agent | Allowlist of fields per node, written by hand from typed rows; no table holding secrets is read by the builder; allowlist and sentinel test over every path |
| A path trick widens a grant (`..`, `%2e`, `fleet/hosts/web-0` covering `fleet/hosts/web-01`, case, Unicode look-alikes, empty segments) | One canonical spelling (`treepath.Parse` refuses, never repairs); covering compares whole segments; tests |
| A read grant used from elsewhere, or by another host | Bound to the host's enrolment and address; another host's request is `not_found` |
| An agent turns a read into a rule, or extends one | Only the owner's signed approval sets a rule; its length is signed, at most a day and the class's standing maximum; a rule only approves reads below its branch, from the same host and address, no longer than its grant; a rule-approved grant creates no rule; a rule is paused after a restart or Close all until the owner taps again |
| An agent writes something that widens access, or approves itself | Allowlist of writable paths, narrowing direction checked at proposal and again at apply; decisions, rules, grants, hosts, approvers have no writable path; the card shows each old → new |
| The card shows one thing and something else is applied | The passkey signs every path, old, new, revision and action; the record is derived again from the store at the tap and compared byte for byte; the page parses and checks the record before signing (`web/src/treeplan.ts`) |
| A value changes between the card and the tap (by the owner, another agent, or a race) | Compare and swap on value and revision inside the apply transaction; all or none; `stale` |
| A batch hides a dangerous change among harmless ones | Stage 1 has no dangerous change to hide: everything writable narrows. Stage 3 changes will never be batched (roadmap) |
| A write bypasses the action's own checks | It goes through the action's own code (`fleetOffQ`; `canon.Parse` and `catalogueApplyQ` with `validateChange`), in the same transaction |
| Text in the tree (titles, reasons, audit details, host reports) steers the agent | It is data. The guide, the CLI and the MCP tool say so; the CLI strips control characters; nothing in the tree is ever executed |
| Read volume, or many cards | Every read is audited; at most 60 reads and read requests a minute per host (`429 rate_limited`); at most five pending requests per host across kinds; a read larger than 20,000 nodes is refused; an audit read carries at most 1000 entries and about 1 MiB |
| A narrowing write used as a denial of service (a policy write ends the organisation's live grants; fleet off stops upgrades) | Each is the owner's tap with that consequence on the card; reversing is the owner's ordinary card |

Residual risks: the owner can approve a harmful narrowing; an approved read lets the agent see
what the owner's pages show for that branch, including other agents' reasons in the audit log
of a shared organisation; a host's own report fields (`fleet/hosts/HOST/result_error`) are
free text it wrote.

## Interfaces

- CLI: `aqmas tree get|request|propose|show|end` (`aqmas help tree`).
- MCP: `aqmas_tree_read`, `aqmas_tree_request`, `aqmas_tree_propose`, `aqmas_tree_end`.
- Agent API: `docs/API.md` "aqmas's own data tree".
- Web: each waiting read and write batch is a card on the Approvals page, in the one list with
  every other request and counted on the tab (issue #17): read cards (choose the grant's length
  and "don't ask again"), write cards (old → new per path, and what applying it does). Hosts →
  "Agents reading and changing aqmas" shows the same cards and the live read grants with End.
  Either place takes the same passkey review; never an approval window or a batch.
- A write batch that changes an organisation's policy keeps every field it does not write,
  `standing_indefinite` included (issue #23, decision `261217-120000-01`); a batch can turn
  that switch off, never on.
- Canonical object `tree` (v1), key `params`.
- Audit: `tree_read_request`, `tree_auto_approve`, `tree_read_approve`, `tree_read_deny`,
  `tree_read`, `tree_end`, `tree_revoke`, `tree_cancel`, `tree_write_request`,
  `tree_write_approve`, `tree_write_deny`, `tree_write_stale`; applied actions keep their own
  entries (`fleet_upgrade_off`, `org_policy_replace` with `via=tree:ID`). Refusal reasons are
  owner notes (kind `tree`).
- Notices: push kinds `tree-read`, `tree-write`.

## Not built yet

The owner's open questions, built the cautious way:

1. **Per-host auto-upgrade** (`fleet/hosts/HOST/autoupgrade` as a broker-side override): not in
   Stage 1; the reported value is read-only.
2. **Policy writes end live grants**: the card says so; narrowing writes do not keep fitting
   grants.
3. **`token_ip_condition` and `account_id`** are treated as locked: nothing in the tree reads
   or writes configuration keys.
4. **Removing a host's admission, revoking a host**: not writable.

Stage 1 items not built in this increment (each needs a read node and a writable entry mapped
to its action, inside the same all-or-none transaction): descriptions (`describe`); lowering
`standing_cap_seconds` of env sets, secrets, GitHub and Forgejo items; narrowing GitHub and
Forgejo bounds; narrowing Cloudflare item configuration; approval windows off or shorter;
`allow_reveal` off; `handout` off; revoking live grants and standing approvals; revoking
workloads, their grants and principals; vetting narrowing and lower caps;
`seal/buckets/close-all`; creating an empty service or set. Several of these are v3 vault
reviews that open buckets, which a single tree tap does not yet carry.

Stage 2 (medium risk, amber cards: `fleet/autoupgrade=follow`, removing admissions, renaming
keys, `tap` templates, `discovery` on, the small new machinery) and Stage 3 (widening, one red
card each, never batched) are follow-ups.
