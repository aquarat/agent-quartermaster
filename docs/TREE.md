# aqmas's own data tree: agents read it, and propose narrowing changes

Forgejo issue #22; decision `261215-150000-02`. Stage 0 (reads) and Stage 1 (narrowing writes
through existing actions) of the roadmap in that issue, Stage 1 in two increments (2026-12-15:
fleet off and organisation policies; 2026-12-17: the rest). A few Stage 1 items are deferred
because building them as the roadmap described would be unsafe or would not fit one
all-or-none tap; each says why under "Not built yet" at the end. Stages 2 and 3 are not built.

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
| `catalogue/ORG/vault/allow_reveal` | Whether the owner's browser may reveal the organisation's stored values (Vault) | false only |
| `catalogue/ORG/windows/{enabled,max_seconds,idle_seconds,revision}` | The organisation's approval windows ([BUCKETS.md](BUCKETS.md)) | `enabled` false; `max_seconds` lower (at least 300), `idle_seconds` lower (at least 15) |
| `catalogue/ORG/services/SERVICE/title`, `.../SET/{title,kind,revision,archived}` | Item names (only where listing is on) | a title only where there is nothing yet, and only the item's own name (`.../billing/title` = `"billing"`): it creates an empty application service or env set; any other title is refused (`400`) |
| `catalogue/ORG/services/SERVICE/SET/standing_cap_seconds` | An env set's, secret's or SSH key's longest "don't ask again" (only where listing is on) | lower, in whole minutes |
| `catalogue/ORG/services/SERVICE/SET/handout` | Whether an SSH key's private key may be handed out | false only |
| `catalogue/ORG/services/SERVICE/SET/bounds/...` | A GitHub or Forgejo item's bounds: `repositories` (a list), `levels/LEVEL` and `caps/CAP` (each offered one, `true`), `wildcards`, `issues` (Forgejo), `max_repositories`, `default_ttl_seconds`, `max_ttl_seconds`, `standing_cap_seconds` | `levels/write`, `caps/CAP`, `wildcards`, `issues` false; numbers lower; `repositories`, `levels/read` no |
| `catalogue/ORG/rules/SERVICE/SET[/scopes/SCOPE]/{auto,standing,relax_proxy_duration}` | Per-item rules (only where listing is on) | false only |
| `approvals/grants/ID/...` | This host's live grants: `kind`, `target`, `login_user`, `scope`, `not_before`, `not_after`, `revoked` (false) | `revoked` true |
| `approvals/standing/ID/...` | This host's live standing approvals: `kind`, `target`, `login_user`, `scope`, `max_ttl_seconds`, `expires`, `revoked` (false) | `revoked` true |
| `approvals/workload_principals/ID/{role,name,revoked}` | This host's active workload principals | `revoked` true |
| `approvals/workloads/ID/{launcher,organisation,project,label,created,revoked}` | The workloads this host's launchers run | `revoked` true (ends it) |
| `approvals/workload_grants/ID/{workload,audience,resource,not_after,revoked}` | The live grants of those workloads | `revoked` true |
| `approvals/tree/ID/...` | This host's live read grants: `path`, `until`, `standing_until` | no |
| `seal/buckets/close-all` | Close all: always reads `false` (how many buckets are open is not the host's to know) | true |
| `audit` | Audit entries (see "Audit") | no |

The Vault's settings (`vault`, `windows`, item limits, hand-out, bounds) and `seal` are there
only when the broker runs sealed, with the Vault. The workload branches are there once the
broker has workload tables.

Times are RFC 3339 UTC strings ("" for never). The list is closed: `treeFields` in
`internal/server/treeread.go` is the allowlist of every path that may carry a value, and a test
walks the whole tree and fails on anything else.

## Paths

A path is 1 to 10 segments joined by `/`; a segment starts with an ASCII letter or digit and
continues with letters, digits, `.`, `_` and `-` (at most 128 bytes); the first segment is one of
`approvals`, `audit`, `catalogue`, `fleet`, `hosts`, `seal` (`internal/treepath`). Nothing is repaired:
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
   for up to `[ttl] rule_max_hours` (24 hours unless set; 1, 4, 8 or 24 hours, and 3, 7 or 30
   days where it allows them) and at most the host class's `max_standing_hours` (24 hours on an
   agent, 720 on an owner device, unless set), never shorter than the grant. Raising
   `rule_max_hours` alone lengthens an agent's read rules only once `max_standing_hours` allows
   it too (decision `261217-163555-01`). The passkey signs the request, the host, the enrolment, the address, the branch, the
   length and the rule's length.
3. While the grant lasts, `aqmas tree get PATH` (`GET /v2/tree?path=PATH`) returns the node at
   PATH and everything below it, for any PATH the grant covers. Every read is audited
   (`tree_read`, object `tree:GRANT`, with the path and the address).
4. While a "don't ask again" rule lasts, a later read request **from the same host and
   address**, for the rule's branch or a path below it, and no longer than the rule's grant, is
   approved at once without a card (`tree_auto_approve`). A rule holds **one live grant per
   path**: asking again for a path the rule already approved answers with that same grant,
   renewed to the length asked when it would end sooner (`tree_auto_approve` with `renewed=1`),
   not with another one. And it holds **at most 16 live grants at once**: a request that would
   be the seventeenth is refused (`429 rate_limited`, no card) until one of them lapses or the
   host ends one (a grant on the rule's branch covers everything below it, so one is
   enough). A grant a rule approved lasts the length asked, also past the rule's own time
   when it was approved shortly before (as a workload grant may outlast its automatic
   approval); only ending the rule ends it early. A rule never approves a write and is
   never created, extended or changed by an agent. As every other kind of rule
   ([BUCKETS.md](BUCKETS.md) §5), a rule is armed by the owner's tap in the running broker:
   after a restart, or Close all, it is **paused** (`rule_paused`; the Hosts page says so) and
   the next matching request is an ordinary card. Choosing "don't ask again" on that card arms
   a new rule.
5. The agent ends its grant (and its rule) with `aqmas tree end ID`; the owner ends any with
   End on the Hosts page. Both need no passkey: they only take access away. Revoking the
   host ends them too. **Ending a rule ends every live grant it approved**, in the same
   step (`rule_grants_ended=N` in the `tree_end` or `tree_revoke` entry), and a grant whose
   rule has been ended reads nothing. **The owner's End on a grant a rule approved ends
   that rule too**, and the other grants it approved (`rule_ended=ID`): otherwise the host's
   next request would bring the grant back without a card. The grant the rule came with,
   which the owner approved on a card, stays on the list with its own End, and while it
   lasts the host reads what it covers. The host's own `aqmas tree end` of a grant a rule
   approved ends that grant only.
   The owner's list shows every live grant and rule the owner approved, however many there
   are, before the grants rules approved (the newest 500 of those, which a rule's limit of 16
   keeps far below), so nothing a host does can push a rule off the list.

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

Item names stop at listing in the details too. The entries about an organisation
(`organisation:ORG`, `org_policy:ORG`) and about the host's admissions (`org_host:`) carry the
change the owner signed: an admission lists every service and item of the organisation and its
automatic scopes, a policy change its per-item rules, a window policy the items a window
covers. They are returned in full only for an organisation that admits the host **and** lets
hosts list its items now; otherwise the entry is there with its time, actor, action and
object, and its `detail` reads `withheld (the organisation does not list its items to this
host)`. That holds for an admission to an organisation that no longer admits the host, and for
one whose organisation cannot be read from the entry. The rule goes by the entry's object, not
by what its detail contains, so a new kind of entry about an organisation is covered when it
is added (`treeScope.auditStopAtListing`; test
`TestTreeAuditOrganisationEntriesStopAtListing`, with entries written by the owner's own
admission and policy cards).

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
only the entries its fixture makes. Item names in details are a narrower matter and are
enforced, by the entry's object ("Audit" above).

## Writing (Stage 1: narrowing only)

`aqmas tree propose PATH=VALUE [PATH=VALUE ...] --why "..."` (`POST /v2/tree/writes`) proposes
a batch of up to 16 changes. A value is `true`, `false`, a whole number or a lowercase word
(`treepath.Value`); nothing else is ever written through the tree. The old value of something
a write creates is `null` (`treepath.Absent`); a new value is never `null`.

Before a card exists, every change is checked:

1. **Allowlist.** The path matches an entry of `treeWritables` (`internal/server/treewrite.go`).
   Anything else is refused (`403`), with the reason when it is on the never-writable list.
2. **Visible.** The path exists for this host now (`not_found` otherwise, as for reads). No read
   grant is needed to propose. A creation's place must be visible: an organisation that lets
   hosts list its items, and for an env set an application service (there now, or created by
   the same batch).
3. **Narrowing.** The change moves in the only direction Stage 1 allows: a number strictly
   lower (not below the path's floor, a whole minute where the action counts minutes), a
   switch from `true` to `false` (`deny_get`, `revoked` and `close-all` from `false` to
   `true`: each takes access away), `fleet/autoupgrade` to `off`, and a title where there is
   nothing yet (an empty service or env set: it holds nothing until the owner commits a value;
   an existing title is never rewritten, `403`). The title is the new item's name, the path's
   segment before `title` (`.../services/billing/invoices/title` takes `"invoices"`);
   anything else is `400`, so the card cannot show one name and create an item titled
   another. The owner retitles it in the Vault. A name the tree cannot write as a value (a
   digit first, or longer than 32 characters) cannot be created through it (`400`, saying
   so): the owner creates such an item in the Vault. An unchanged value is refused too.
4. **Old value.** The broker records the current value and the revision of what it belongs to
   (the organisation's revision for its policy, rules, reveal switch and creations; the
   windows' own revision; the item's revision for its limit, hand-out and bounds; the fleet
   order's revision; none (0) for a revocation or Close all). If the agent sent `old` and it is
   no longer current, the proposal is refused (`409`).
5. **Still valid.** What each action gets after the batch must still be valid for it: an
   organisation's policy (default at least `[ttl] min_seconds` and at most the soft cap;
   standing default at most the standing soft cap), its windows (300 to 3600 seconds, idle 15
   seconds to the window's length), an item's bounds (the bounds' own `Validate`: for example
   the default length at most the longest). Otherwise `400`, saying what to lower too.

These checks compare the proposal with the current values, so their outcome says something
about a setting to a host that holds no read grant for it: an accepted `false` means the
switch was on, "may only lower it" means the number is not above the one proposed, a refused
`old` means the value is another. That is inherent in checking before the owner is asked, and
an accepted proposal answers with each `old` value and puts a card in front of the owner. A
**refused** proposal gives no more than that answer: it names a setting's current value only
where a live read grant of this host, from this address, covers the path (otherwise "is not
X now" and "may only lower it", without the value); it is audited (`tree_write_refused`, object
`host:NAME`, with the answer's status and the paths, never text the host wrote); and
proposals count in the host's rate with reads and read requests, 60 a minute together.

The owner's card lists each path with its current value, the new value, the revision and the
canonical action it maps to, and says what applying each action does. **Any policy write
replaces the organisation's policy, which ends its live grants and "don't ask again" rules,
also those that would still fit** (open question 2 of the roadmap; this is the cautious
reading); a bounds write is a new revision of the item, which ends its grants, rules and
pending requests; a lower item limit ends the item's rules. One tap approves the whole batch.

A lower limit is checked against the current value only: the tree has no ceiling of its own.
The ceiling (`[ttl] rule_max_hours` through `validStandingCap` for env sets, secrets and keys;
for GitHub and Forgejo the bounds' `Validate`, up to what any ceiling allows, and
`itemCapWithin`, which keeps a limit unchanged but holds a changed one to `rule_max_hours`) is
the action's own check, called by both the Vault's page and the tree, before a card and again
at the tap, so a value the owner kept from before a ceiling was lowered can be lowered by an
agent only to a value the action accepts (within the ceiling), and a write that leaves it alone
keeps it. A write only lowers, so it never raises a limit above the ceiling.

### One path, one action

Each writable path maps to exactly one canonical action aqmas already performs, and the change
goes through that action's own validation and apply code, the code behind the owner's own
page:

| Paths | Action | Applied by |
|---|---|---|
| `fleet/autoupgrade` | `fleet:off` (what the owner's "Turn off" does) | `fleetOffQ`, the code behind `POST /api/ui/fleet/off`, at the signed revision |
| `catalogue/ORG/policy/*`, `catalogue/ORG/rules/...` | `org_policy:replace` | The batch's changes to one organisation become one `api.CatalogueChange` (the current policy and rules with these fields changed, `result_revision` one higher); its canonical v2 text is built and parsed (`canon.Build`/`Parse`: its shape checks), and `catalogueApplyQ` checks it against the catalogue (`validateChange`) and writes it, as the owner's own policy card does. |
| `catalogue/ORG/vault/allow_reveal` | `vault:policy` | The Vault's own review of action `policy` (`vaultReview`: the owner, the organisation, the value), then `applyVaultPolicy`, the apply code of the Vault's finish |
| `catalogue/ORG/services/SERVICE/SET/standing_cap_seconds` | `vault:standing-cap` | `vaultReview` (`standing-cap`: the item's kind, `validStandingCap`), then `applyStandingCap`, which also ends the item's rules made under the old limit |
| `catalogue/ORG/services/SERVICE/SET/handout` | `vault:ssh-key-handout` | `vaultReview` (`ssh-key-handout`), then `applySSHHandout` |
| `catalogue/ORG/services/SERVICE/SET/bounds/...` | `vault:github-bounds` or `vault:forgejo-bounds` (by the item's kind) | The batch's changes to one item become its whole new bounds (the stored bounds with these fields changed, everything else kept); `vaultReview` (`github-bounds`, `forgejo-bounds`: the bounds' own validation), then `applyGitHub` or `applyForgejo`, as the Vault's bounds card |
| `catalogue/ORG/windows/*` | `window-policy:replace` | The batch's changes to one organisation become its new window settings: the settings as the owner's page shows them (its profile, with the items a window covers: those saved, or before any save every eligible item of the personal catalogue), with only the written fields changed; `windowPolicyQ`, the code behind the page's window policy (`validSettings` against the organisation's profile, saved at its revision) |
| `approvals/grants/ID/revoked`, `approvals/standing/ID/revoked` | `grant:revoke`, `standing:revoke` | The canonical revoke action is built from the store (`buildActionQ`), its text built and parsed, and applied by `applyQ`, as the page's decide does; a revoked Cloudflare token grant's child token is deleted upstream once the transaction has committed (`afterGrantRevoke`) |
| `approvals/workload_grants/ID/revoked`, `approvals/workloads/ID/revoked`, `approvals/workload_principals/ID/revoked` | `workload_grant:revoke`, `workload:end`, `workload_principal:revoke` | `wlRevokeQ`, the code behind the Workloads page's revoke (`POST /api/ui/workloads/revoke`) |
| `seal/buckets/close-all` | `seal-control:close-all` | Audited (`seal_close_all`) in the transaction; `closeAll`, as the seal control's Close all, once it has committed (it is in memory only) |
| `catalogue/ORG/services/SERVICE/title`, `catalogue/ORG/services/SERVICE/SET/title` | `service:create`, `credential_set:create` | The catalogue change the page signs (an application service; an empty env set, revision 0), built from the catalogue as it is now: slug from the path, title the value, which must equal the slug (`canon.TreeCreateTitle`, checked at the proposal, in the signed record of an approval and again at the tap), ID derived from the batch and the path; canonical v2 text built and parsed; `catalogueApplyQ` (`validateChange`) writes it |

Every applied action keeps its own audit entry (`vault_policy`, `vault_standing_cap`,
`window_policy`, `grant_revoke`, `workload_revoke`, `service_create`, ...), with
`via=tree:ID`. Each inner canonical text's nonce is derived from the batch signature's.

### All or none, compare and swap

When the owner taps, in one transaction: the passkey and the owner's session are checked; the
batch is derived again from the store and must equal the signed record byte for byte; **every
change's current value and revision must still be the ones on the card** (and still narrowing
and still visible to the host); then every action is applied, revocations first (each before
what would end it: a rule before a grant, a grant before its workload, a workload before its
launcher; a policy or bounds change later in the batch would otherwise end them first), then
the settings, then the creations (services before their env sets). If any check or any apply
fails, the transaction rolls back and nothing changes. A batch that can no longer apply as
shown, or that an action's own checks refuse, is marked `stale` with the reason
(`tree_write_stale`), so the agent learns to read again; it is never retried. Only two things
happen after the commit, and only if it committed: Close all, and deleting a revoked Cloudflare
token upstream.

One residue, as on the Vault's own page: a lower item limit releases in-memory bucket holds as
it applies; if a later action of the batch then fails, the database rolls back but those holds
stay released. That only closes buckets: a rule whose hold went waits for the owner's tap
again, as after Close all.

### Never writable by agents

Refused before a card, whatever the value: creating, extending, raising or changing a grant or
a "don't ask again" rule (the owner's decision; an agent may only propose revoking one of its
own host's); read grants (`approvals/tree`: the agent ends its own with `aqmas tree end`); the
audit log; host identities and admissions (`hosts`; removing an admission is not in Stage 1,
open question 4); what hosts report (`fleet/hosts`); the signed fleet version; item kinds,
revisions and archiving; renaming anything; `discovery`; a GitHub or Forgejo item's repository
patterns and its read level; raising any limit or turning anything on. Pending workload
principals and grant requests are decisions, so they are not in the tree. Everything the
roadmap marks "never" (passkeys, sessions, the seal except Close all, buckets, secret values,
decisions, approvers, bastion access, updates, purges, notification devices, the Cloudflare
account and locked configuration keys) has no path in the tree at all. There is no "don't ask
again" for writes.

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
| An agent turns a read into a rule, or extends one | Only the owner's signed approval sets a rule; its length is signed, at most `[ttl] rule_max_hours` (a day unless set) and the class's standing maximum; a rule only approves reads below its branch, from the same host and address, no longer than its grant; a rule-approved grant creates no rule; a rule is paused after a restart or Close all until the owner taps again |
| A rule's grants outlive the owner's End, or a host with a rule fills the owner's list until the rule and other hosts' grants are off it | Ending a rule ends the grants it approved in the same transaction, and a grant reads only while its rule has not been ended; one live grant per rule and path (a repeat renews it), at most 16 per rule; the owner's End on one of a rule's grants ends the rule, so the next request is a card; the owner's list is never cut for what the owner approved; tests `TestTreeRuleGrants`, `TestTreeRevokedGrantEndsItsRule`, `TestTreeLiveListKeepsRules` |
| An agent writes something that widens access, or approves itself | Allowlist of writable paths, narrowing direction checked at proposal and again at apply; decisions, hosts and approvers have no writable path, and grants and rules only `revoked` (true); pending workload principals and grant requests (decisions) are not in the tree; the card shows each old → new |
| An agent revokes or ends what another host holds, or closes another client's access | It sees, and so can name, only its own host's grants, rules, workloads and principals (`not_found` otherwise). Close all is global, as fleet off is: it only closes, the card says so in capitals, and it reveals nothing (it always reads `false`) |
| An agent creates items to clutter an organisation, or to learn which names exist | Only where the organisation lets hosts list its items, so it learns nothing it could not list; each creation is on the card, empty (no value, no rule, nothing to ask for until the owner commits a value), and refused where anything exists |
| The card shows one thing and something else is applied | The passkey signs every path, old, new, revision and action; the record is derived again from the store at the tap and compared byte for byte; the page parses and checks the record before signing (`web/src/treeplan.ts`) |
| A value changes between the card and the tap (by the owner, another agent, or a race) | Compare and swap on value and revision inside the apply transaction; all or none; `stale` |
| A batch hides a dangerous change among harmless ones | Stage 1 has no dangerous change to hide: everything writable narrows, or (a creation) gives nothing. Changes that narrow one thing but widen another, such as vetting narrowing (less oversight), are not built (below). Stage 3 changes will never be batched (roadmap) |
| A write bypasses the action's own checks | It goes through the action's own code (the table above: `fleetOffQ`; `catalogueApplyQ` with `validateChange`; the Vault's `vaultReview` and apply; `windowPolicyQ`; `applyQ`; `wlRevokeQ`), in the same transaction |
| Text in the tree (titles, reasons, audit details, host reports) steers the agent | It is data. The guide, the CLI and the MCP tool say so; the CLI replaces control, format and invisible characters (`docs/API.md` "Plain text"); nothing in the tree is ever executed |
| Read volume, or many cards | Every read is audited; at most 60 reads, read requests and write proposals a minute per host (`429 rate_limited`); at most five pending requests per host across kinds; a read larger than 20,000 nodes is refused; an audit read carries at most 1000 entries and about 1 MiB |
| An agent with no read grant learns settings from the refusals of write proposals | A refusal names a current value only under a live read grant that covers the path; every refused proposal is audited (`tree_write_refused`) and counts in the rate. What remains is one yes-or-no answer per audited call (is the proposal a narrowing of the current value), which checking before a card cannot avoid; test `TestTreeRefusedProposals` |
| A narrowing write used as a denial of service (a policy or bounds write ends live grants; fleet off stops upgrades; Close all makes everything wait for a tap) | Each is the owner's tap with that consequence on the card; reversing is the owner's ordinary card |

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
  Either place takes the same passkey review; never an approval window or a batch. The
  panel's routes (`/api/ui/tree…`) are the owner's: a session of a person who only approves
  for an organisation gets an empty panel and may neither prepare a decision nor end a grant.
- A write batch that changes an organisation's policy keeps every field it does not write,
  `standing_indefinite` included (issue #23, decision `261217-120000-01`); a batch can turn
  that switch off, never on.
- Canonical object `tree` (v1), key `params`.
- Audit: `tree_read_request`, `tree_auto_approve`, `tree_read_approve`, `tree_read_deny`,
  `tree_read`, `tree_end`, `tree_revoke`, `tree_cancel`, `tree_write_request`,
  `tree_write_refused`, `tree_write_approve`, `tree_write_deny`, `tree_write_stale`; applied actions keep their own
  entries with `via=tree:ID` (`fleet_upgrade_off`, `org_policy_replace`, `vault_policy`,
  `vault_standing_cap`, `vault_ssh_key_handout`, `vault_github_bounds`, `vault_forgejo_bounds`,
  `window_policy`, `grant_revoke`, `standing_revoke`, `workload_revoke`, `seal_close_all`,
  `service_create`, `credential_set_create`). Refusal reasons are owner notes (kind `tree`).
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

Stage 1 items deferred, because building them as the roadmap described turned out unsafe or
not to fit one all-or-none tap (owner's instruction of 2026-12-17: explain, and do not build):

5. **Descriptions** (`describe`). A description is free text with a link and facts; the tree
   writes only plain values, so that a card shows exactly one short value per path and nothing
   an agent wrote is signed as free text. Descriptions already have their own agent route,
   built for text: `aqmas describe PATH --why ...` (`POST /v2/describe/proposals`), read with
   `GET /v2/describe` where listing is on, accepted (possibly edited) or discarded by the owner
   with a tap, also in a batch. A second, weaker route through the tree would add nothing.
6. **Cloudflare item narrowing** (adding a protection or a scope narrowing, removing a zone,
   tunnel or binding). An item's configuration is a chain of rows signed by the SSH CA: applying
   one needs the CA's bucket opened by the owner's tap (the tree's tap opens no bucket), is
   serialised with configuration re-pins, and moves the chain's anchor file outside the
   database, so it cannot be part of the tree's one transaction, all or none. It stays on the
   item's Cloudflare page; the Stage 2 "batch of settings" canonical, which can carry bucket
   openings, is where it can join.
7. **Vetting narrowing and lower caps.** Narrowing vetting sends less to the vetters, but it
   also takes away the second opinion the owner sees on the agent's own later requests, and a
   lower cap stops vetting sooner. Proposed by the agent being vetted, that is the "silence the
   alarm" case the roadmap puts on the never list for notifications, and in a batch it would
   hide among harmless narrowings, which the threat model rules out. At most Stage 2: an amber
   card of its own, never batched.
8. **Removing a repository pattern from GitHub or Forgejo bounds.** A pattern (`owner/name`,
   `owner/*`) is neither a path segment nor a value the tree writes; `bounds/repositories` is
   read-only. Every other bounds narrowing is built; patterns are changed in the Vault.
9. **Removing one set from an organisation's approval windows.** Windows off and shorter are
   built (what the roadmap's Stage 1 lists); the set list is not in the tree.
10. **Other hosts' grants and rules, and those of the other kinds.** The tree revokes what it
   shows: the asking host's own SSH, exec and Cloudflare grants and rules and its workloads.
   Another host's are not visible to it (the cautious reading of the organisation boundary).
   The grants and rules of the Vault's own kinds (env sets, signing and SSH keys, GitHub,
   Forgejo, Linear) are not in the `approvals` branch: a host ends its own signing, GitHub,
   Forgejo and Linear grants with their `end` routes, which need no tap, and the owner ends the
   rest on their pages. Adding them is a read and a revocation per kind, each through its own
   Vault action.

Stage 2 (medium risk, amber cards: `fleet/autoupgrade=follow`, removing admissions, renaming
keys, `tap` templates, `discovery` on, the small new machinery) and Stage 3 (widening, one red
card each, never batched) are follow-ups.
