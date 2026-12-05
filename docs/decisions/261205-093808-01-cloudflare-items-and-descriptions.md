# Many Cloudflare tokens, in any organisation; descriptions on every Vault item

- Date: 2026-12-05
- Decided by: an AI agent (`cf-multi` workstream), on the owner's brief (2026-12-04): "any
  organisation can have multiple cloudflare API keys. Those keys need some metadata to describe
  them, namely the cloudflare email address they belong to and the resources they control. In
  general all vault resources should be able to contain resource descriptive metadata, although
  many won't use this. An agent could propose updating the metadata on inspection of the record
  and the user could help the agent with initial discovery. The type of credential eg
  "cloudflare key" tells aqmas that it can be cloudflare proxied. An org can have multiple
  cloudflare keys and accounts [...], any agent in our fleet should be able to request access to
  any resources gated by these keys." The owner then chose (2026-12-04): admission stays the
  boundary of who may ask; hosts see descriptions only where the organisation's "Hosts may list
  what they can ask for" is on; descriptions for every kind of item, not only Cloudflare.
- Status: **accepted** with the owner's answers (2026-12-05, below); to be built on branch
  `cf-multi`. First proposed the same day. Revised the same day
  after an independent review (two high findings: a shared account let one item's grant undo
  another item's guard rails; zone-based item lookup broke today's hosts) and a second review
  of the revision (guard rails shared rather than combined; the per-item chain's signature and
  anchor rules spelled out). Both reviews' findings are addressed below.
- Builds on: `261203-141315-01-cloudflare-from-the-web-ui.md` (the web configuration, its texts,
  discovery, what a change ends), `261203-151653-01-config-pin-anchor.md` (anchoring a signed
  chain outside the database), the GitHub item design (GITHUB.md §1-2: an item kind in any
  organisation, chosen with `--item`)
- Amends: `261203-141315-01` item 1 ("one Cloudflare account, in the personal organisation") and
  its "Not doing" (a Cloudflare item in another organisation, several accounts);
  ORGANISATIONS.md "Wire contract" (the per-service checks it asks for before a second account
  are items 7-8 here; its rule of a dedicated upstream account per organisation becomes a
  recommendation, item 2)

**The problem.** A broker serves exactly one Cloudflare account: one parent token, one
`account_id`, one list of named zones, tunnels and D1 databases, all at
`personal/dns-cdn/proxy`. The owner works with several Cloudflare accounts, logged in as
different people, in several organisations. Every Cloudflare path in the code assumes the one
item: the proxy injects the one token whatever grant it serves, standing rules match on scope
and parameters without the item, snapshots share one directory, the request has no field to
name an item ("Build notes" has the code map).

Separately, Vault items carry almost nothing that says what they are for: a secret has a
200-character note and a link, every other kind only its title.

## Decision

### 1. A Cloudflare item: a token, one account, in any organisation

- **Kind `cloudflare-proxy`**, the kind the personal item already has. An item of this kind is
  what the proxy serves; nothing else is. It may live in **any organisation and any service**
  (`acme/cloudflare/main`, `client-b/dns/prod`), except the service `personal/dns-cdn`, which
  stays the personal item's alone (an older broker looks its item up there by kind, item 14). An
  organisation may hold **any number** of items.
- **One item = one parent token and one Cloudflare account.** The page recommends an
  **account-owned token** (Cloudflare binds it to one account by construction). A user token is
  accepted only when Cloudflare shows it reaching one account: `GET /accounts` lists only the
  item's account **and** an unfiltered `GET /zones` lists only zones of that account (a user
  token's zone resources can reach other accounts even when its account resources do not). The
  prefilled user-token link names the chosen account instead of `accountId=*&zoneId=all`.
  Refused otherwise, with the fix in words.
- **Re-checked**: at every Look up (one tap), and at most once a day while the item's bucket is
  open (the broker uses the token then anyway). A token found reaching another account **holds
  that item** (requests and the proxy answer `409 held`, the item says why, pushed once) until
  it is replaced.
- **A secret on a path, used through the proxy** (owner, 2026-12-05: "cloudflare keys should be
  secrets on paths like any other secret, the only difference is the client proxies through aqmas
  so the secret is handled dynamically rather than handed out"). In the Vault it is added like a
  secret (Add item → Cloudflare API token: a place, a name, the token), sealed like one, and
  listed like one. Its type is what makes it a proxy credential: it is **never delivered**
  (`aqmas run`, `get` and `checkout` refuse it), only used by the proxy under a grant. Agents
  find it once (`aqmas ls`, `aqmas cf items`) and from then on refer to it by its path (item 6).
- **Token mode stays off** for every item made on the page (as now). The file's minter, if
  configured, keeps serving `personal/dns-cdn/mint` only.

### 2. One Cloudflare account, several items: the guard rails are the account's

Guard rails (protected hostnames, protected DNS names, the Traefik origin rules, the email
allow-list) are configuration, while Access apps, tunnels and DNS belong to the account: a
second item on the same account with empty lists could undo what the first protects. The owner
chose (answer 1) to allow the same account in several items, **in any organisations**, with the
protections shared. ORGANISATIONS.md's "a dedicated upstream account/credential authority per
org" becomes a recommendation; the organisations' vaults stay independent (their paths, names
and grants are separate), and the card says when the account is shared.

- **The guard rails are one setting of the account, shared by all its items**:
  `protected_access_hostnames`, `protected_dns_names`, `traefik_origin`, `traefik_plain_origins`
  and `email_forward_allow` are identical in every item on that account, whatever organisation
  it is in. A new item on an account starts with the account's rails (shown, read-only, in its
  setup). Changing them, from any of those items, is one tap that writes the change into every
  item's chain at once (item 3) and ends the grants, rules, requests and windows of **every item
  on that account**, in every organisation, because they were approved under the old rails; the
  text lists those items. No union: no allow-list can widen, and no item can loosen another's
  rails behind its grants. Zones, tunnels, D1 databases, `worker_bindings` and the scope settings
  stay per item.
- **When the personal item is on the account**, its rails come from its own configuration (the
  file, or the pinned web section) and the other items show them read-only; a reviewed change of
  them ends the grants of every item on the account. A file cannot be refused: when a reviewed
  file change puts the personal item on an account other items use with different rails, those
  items are **held** until the owner confirms them with the personal item's rails (one tap,
  item 3).
- **Shown, not hidden**: every card and item page of a shared account says so in one line
  ("account 0123… (Acme) is also used by client-b/dns/prod"); the setup text signs that list
  (`shared_with`). Hosts never see items of organisations that do not admit them.

### 3. Where an item's configuration lives: its own signed chain

The personal item stays exactly as it is: its configuration in the file `[cloudflare]` or in the
configuration pin (`Source = "web"`), reviewed and re-pinned as today. **Every other item has its
own configuration chain**, built the way the pin is, kept out of the pin so that an item change
does not touch the pin (an older broker would otherwise hold every SSH target too, and every
item change would make pending SSH approvals stale):

- Table `cf_item_configs(set_id, n, prev_sha256, config, sha256, signature, assertion, at)`: one
  append-only row per change, holding the item's whole configuration as canonical JSON, **signed
  by the SSH CA** (the tap opens it for an instant, as a re-pin does). The signed message has its
  own domain tag, `aqmas-cf-item-config-v1` (not the re-pin's), and binds the set, organisation,
  service and account IDs, `n`, the previous row's hash and this configuration's hash, so a row
  cannot be replayed into another item's chain or two chains swapped. At start every row must
  verify, or that item is held. Removing an item appends a final `removed` row; the chain stays.
- **Anchored outside the database**, with the pin anchor's rules (`261203-151653-01`):
  `<data_dir>/cf-items.head` holds `{set_id: {n, sha256}}`, written atomically after every change.
  A chain **ahead** of its anchor on the same chain (a crash between commit and anchor write)
  moves the anchor forward; a new item not yet in the anchor counts as ahead. A chain **behind**
  its anchor, or not containing the anchored hash at that position, is held. An anchored item
  whose chain is gone while its set or bucket still exists is held and reported; a chain whose
  set is gone (an older broker archived its organisation, item 14) is held and reported. A
  missing or unreadable anchor file while items exist holds every item. **Confirming** a held
  item is one tap in the Vault over its current configuration; it moves the anchor and ends that
  item's grants, rules, requests and windows (they may have been approved under a configuration
  the owner did not see). "Confirm all" offers one tap for every held item, listing them.
- **Holds are per item.** A held item does not hold others; the personal item keeps today's
  pin-based holds (a waiting file review or a pin rollback holds the personal item only).
- **Every change is one tap** with today's preview, byte-for-byte check and compare-and-swap
  (`261203-141315-01` item 6; the `Diff` becomes the item's old → new configuration). The texts
  are v3 Vault reviews carrying the item's path and IDs.
- **What a change ends**: only that item's pending requests, grants, "approve similar" rules
  and approval windows that include it (its set gets a new revision). The signed `ends` names
  the item. A Replace with the same account ends nothing, as today.
- **Archiving** an organisation or a service that holds an item is refused until the item is
  removed (the chain would otherwise outlive its set).

### 4. What each item configures

Per item, exactly the fields the web may configure today (`261203-141315-01` item 4): the zones,
tunnels and D1 databases agents may name (picked from Cloudflare's lists, item 12),
`worker_bindings`, `protected_access_hostnames`, `protected_dns_names`, `traefik_origin`,
`traefik_plain_origins`, `email_forward_allow`, and the narrowing `scopes` overrides. Validated
by the same rules; the deny-list and every guard rail are code, the same for every item. Names
are unique within an item; two items may both name a zone `example.com`.

**Durations, rules and taps.** Creating an item writes the organisation's policy rows for the
new set, one per scope, at the organisation's current policy revision (re-pins already do this
for new sets; nothing ends, the set is new): durations from the organisation's defaults within
each scope's built-in limits, "approve similar" where the scope allows it (as on the personal
item), and **without a tap** the scopes the owner leaves ticked on the setup form: `cf.read` and
`cf.cache.purge`, ticked by default (owner, answer 3). The setup text signs those choices and
**lists the hosts already admitted to the organisation** that get them at once.

### 5. Sealed storage

- Each item has its own `cf-proxy` bucket in **its organisation's scope**, created by the setup
  tap as today. Its record is bound to organisation, service, set, issuer and **the item's own
  account** (from its configuration chain, never from a broker-wide value). Rekey, recovery and
  the offline drill bind the same way.
- The personal item keeps `cf_token` (one row, as today, so a downgrade finds it). Other items
  get `cf_items`, one row per set: token id, kind, digest, account, status, dates, checked time,
  revision (only growing), the day of the last expiry notice. Expiry warnings run per item.
- Holds, "approve similar" rules and approval windows hold and open **the item's** bucket.
- An organisation without a tested key cannot hold an item: the setup refuses with
  `scope_missing`/`scope_untested` and how to fix it, as env sets do.

### 6. Asking for access: by the item's path

Agents name the item by its path in every request, as they name a secret (owner: "an agent
discovers the secret but uses later requests to refer to the path of the secret"):

```sh
aqmas cf request acme/cloudflare/main cf.dns.edit zone=acme.example --why "add the TXT record for the new mail host"
aqmas cf api acme/cloudflare/main GET /zones
aqmas cf env acme/cloudflare/main --request cf.workers.deploy script=api --why "deploy the api worker" -- wrangler deploy
```

- `CloudflareRequest` gains `item` (the path). The broker resolves it **within the organisations
  that admit the host** (uniform `not_found`/`not_admitted`). Names are per organisation: two
  organisations may each have `cloudflare/main`, and two items may each name a zone
  `acme.example`; the path says which.
- **Without a path** (a CLI older than this change, or a command typed without one) the broker
  uses the host's only Cloudflare item; none or more than one is `not_found` with "name the item:
  aqmas cf PATH ... (aqmas cf items lists those you may see)". It never lists paths. So every host
  today keeps working unchanged, and the guide tells agents always to give the path.
- The answer to a request echoes the resolved item's path; a CLI that sent a path refuses an
  answer without it (an older broker ignores the unknown field and would serve its personal
  item).

### 7. Grants, rules and the card

- A request and its grant bind the item's set, its revision, its account and the resolved
  resource IDs (the v2 scoped canonical already has `set_id`, `account_id` and `resource_ids`;
  `bindAction` and the grant view take the account from the item, not from a broker-wide value).
- "Approve similar" rules, the auto-approval cap of four grants, approval windows and batches
  match the item's set and revision as well as scope and parameters.
- The card, from signed fields: organisation › service › item, the account id, the scope,
  parameters, TTL. Shown as **context, not signed** (labelled so, like the reason): the account's
  name, the token's digest, the item's description (item 10).

### 8. The proxy: one item per call

- The CLI offers the grants of one item only. The proxy refuses a grant list that spans items
  (`400 mixed_items`: "upgrade aqmas, or end the other item's grants"; an older CLI offers every
  grant, so this is what it gets while the host holds grants on two items).
- The parent token comes from **that item's** bucket; `{acct}` must be **that item's** account;
  configured names resolve in **that item's** configuration; guard rails are the account's
  shared ones (item 2).
- `GET /zones` (a `cf.read` and wrangler route) is forwarded with `account.id` set to the item's
  account. `cf.admin` accepts an unconfigured zone id only once the broker has checked, with that
  item's token, that the zone belongs to the item's account (`GET /zones/{id}`, cached per item
  and token revision for an hour). Tunnels and D1 databases are under `/accounts/{acct}` already.
- Synthetic answers (`/accounts`, `/memberships`, `/user/tokens/verify`) name the item's account
  and the grant actually used.
- Rate limits stay **per host across all items**. Tunnel versions are remembered per item, host
  and tunnel.
- **Snapshots** go under `cf-snapshots/sets/<set id>/` (the personal item keeps its directory).
  A host reads only snapshots of its own writes through that item, and needs an active grant on
  that item; another item's snapshot IDs answer 404. The hourly prune keeps the newest snapshot
  per item, host and object.

### 9. The CLI and MCP

- The item's path is the first argument of every `aqmas cf` command (`request`, `api`, `curl`,
  `env`, `token`, `snapshot`, `scopes`), as it is for `aqmas run`: it is told apart from what
  follows because a path has three segments and no leading `/` (scopes start with `cf.`, API
  paths with `/`, methods are upper case). `--item PATH` is the same. Without it, the host's only
  item (item 6). `aqmas ls` shows each item's `use` line with its path.
- `aqmas cf items`: the items this host may see (listing-on organisations that admit it): path,
  title, account id and name, the zones, tunnels and databases it names, its description.
- `aqmas cf env`, `aqmas cf curl` and the shim serve one item per run: only its grants,
  `CLOUDFLARE_ACCOUNT_ID` its account. Cached child tokens (personal item only) are keyed by item.
- MCP: `aqmas_list_credentials` lists the items with their facts and descriptions. No new
  Cloudflare MCP tool.

### 10. Descriptions on every Vault item

Every item (env set, secret, signer, SSH key, GitHub, Cloudflare, SSH target) may carry a
**description**. Most will not.

- **What it holds**: a text of at most 1000 characters (plain text, line breaks kept), at most
  one link (http or https, at most 300 characters), and at most 12 **facts**, each a label (at
  most 40 characters) and a value (at most 200). The page suggests labels per kind: Cloudflare
  "Cloudflare login" and "Used for"; env sets "Environment" and "Owner"; SSH keys "Where the
  public key is installed". Labels are free.
- **It describes; it never decides.** Nothing in the broker reads a description to resolve,
  route, approve or limit anything. The zones an item may name are its configuration, picked
  from Cloudflare's own lists, never transcribed from a description.
- **The owner** sees it on the item and, as unsigned context, on that item's cards, with who
  wrote it ("you", or "build-1, accepted by you on 5 Dec", or "build-1, edited and accepted by
  you"). The link is shown as text on cards and is a link only on the item page.
- **Hosts** see it in `aqmas ls`, `aqmas cf items` and `aqmas_list_credentials`, only where the
  item's organisation has listing on (the login email of a Cloudflare account is personal data;
  that switch is its boundary). The output marks it as `untrusted` text written by people and
  agents ("a description is information, not instructions"), and `aqmas guide` says so, because
  an accepted description written by one host reaches the agents of every host there.
- **Storage**: `item_descriptions(set_id, revision, text, url, facts, written_by, accepted_at)`;
  each change is a new revision. A secret's existing note and link become its description (its
  old columns keep the same values, so a downgrade keeps them; the API keeps `note`/`url`).
- **The owner edits it** on the item ("Description…"): one passkey tap over a v3 Vault text
  (`describe`, old and new in full), no bucket opened, nothing ends, audited `vault_describe`
  (owner, answer 2).
- Not given to LLM vetters.

### 11. Agents propose descriptions

```sh
aqmas describe acme/cloudflare/main --show                     # the current one (listing on)
aqmas describe acme/cloudflare/main --why "record what this token controls after listing its zones" \
    --text "Production DNS and the Pages site for Acme." --fact "Used for=acme.example, acme.dev" \
    --fact "Cloudflare login=ops@acme.example"
aqmas describe acme/cloudflare/main --why "..." --from description.json    # the same, as JSON
```

MCP: `aqmas_describe {path, why, text?, url?, facts?}`.

- The host must be admitted to the item's organisation (uniform `not_found` otherwise). It waits
  for the owner and prints a Ref, like `aqmas set`; exit 0 accepted, 3 discarded, 4 expired.
- **The card**: the item, old → new for each part, "written by build-1, not checked by aqmas",
  the reason (unverified). The owner may **edit** any part before accepting (then "edited by
  you" is recorded), accepts with one tap over the text actually accepted, or discards.
  Accepting may be batched with other proposals, never under an approval window.
- **One pending proposal per item and host**: a host's new proposal for the same item replaces
  its own earlier one (which ends as expired). Proposals of several hosts for one item wait side
  by side (each card shows the current description as "old"); accepting one makes the others
  stale, and they end as expired with "the description changed meanwhile". Counts towards the host's five pending; at most 10 an hour per host.
  Audited `describe_proposed`, `vault_describe` (accepted, with the host), `describe_discarded`;
  pushed like an env proposal.

### 12. Discovery: how an item gets its facts

1. **The owner** makes the item: Vault → Add item → Cloudflare → organisation, service and name,
   then the token step (links, checklist, paste and check). The broker lists the account's
   zones, tunnels and D1 databases with the pasted token; the owner ticks what agents may name.
   The account's name and id come from Cloudflare.
2. **An agent** with `cf.read` on the item lists what the token can see (`aqmas cf api --item
   PATH GET /zones`, tunnels, Workers, Pages) and proposes a description: what the account
   serves, which domains, what the item is for.
3. **The owner** adds what only they know, usually the Cloudflare login: Cloudflare tells a token
   its user's email only with "User Details Read", which an item should not have.

### 13. Admission and the page

- Admission is unchanged: to let every fleet host use an organisation's tokens, admit those
  hosts to it (today's card, one tap per host and organisation). The admission card's list of
  what needs no tap gains one line per Cloudflare item with automatic scopes.
- **Vault → Add item → Cloudflare** asks for the organisation and service (a new service on the
  way, as other kinds) and the name, then the existing steps; the "Cloudflare is set up" refusal
  goes. Each item has its own page: token facts, configuration, the account's other items and
  its shared guard rails, description, and **Configure…**, **Look up (one tap)**, **Replace the
  token…**, **Remove…**, **Description…**. The Vault filters and searches them like other items
  (by account name, zone name and description too). Approvals shows description proposals with
  the other proposals. The mock serves several items in two organisations.

### 14. Mixed versions and downgrade

| | broker before | broker with this |
|---|---|---|
| CLI before | as now | works for a host with one item; a host with grants on two items gets `mixed_items` from the proxy until it upgrades |
| CLI with this | `--item` refused by the CLI itself (the answer does not echo the item); `aqmas cf items` says the broker is older | full |

The pin is not touched, so an older broker keeps the personal item and every SSH target. It does
not know the other items: their requests and proxy calls fail or reach the personal item's
lookup (it finds the personal item by the service `personal/dns-cdn`, which no other item may
use), their buckets and `cf_item_configs` rows sit unused. The release notes say to remove the
other items before downgrading. Descriptions are a new table an older broker ignores.

### 15. Audit and notices

The existing `cf_setup`, `cf_configure`, `cf_token_replace`, `cf_remove`, `cf_lookup` rows and
their announcements gain the item's path. New: `cf_held` (an item held: its token reaches another
account, or its chain does not verify; pushed once), `vault_describe`, `describe_proposed`,
`describe_discarded`.

### 16. Threats

- **A compromised host** with a grant on one item: what that grant allows, on that item's account
  only, under the account's shared guard rails. A grant cannot be presented for another item
  (item 8), a rule made for one item does not approve requests for another (item 7).
- **A compromised host proposing descriptions**: words on a card the owner must accept; once
  accepted they reach the agents of hosts admitted there, marked untrusted. They decide nothing
  in the broker.
- **A stolen session without a passkey**: as in `261203-141315-01` item 12, per item; it cannot
  change a description.
- **A database writer**: an item's configuration is in its CA-signed, anchored chain. A
  description is not protected against a database writer (as titles are not): it decides nothing.
- **A token reaching several accounts**: refused at setup, held when found later (item 1). A
  token's new reach is noticed within a day while the item is in use, at the next Look up
  otherwise.

## Not doing (this round)

Agents proposing Cloudflare configuration changes (zones, guard rails): the owner configures
them from Cloudflare's lists; agents describe. Finding the item from a zone name (requests name the item's path). Token mode for items made on the page. A Cloudflare MCP tool.
Admitting several hosts in one tap. Moving an item to another organisation. Descriptions on
organisations and services. Moving the personal item into its own chain.

## Owner's answers (2026-12-05)

1. **The same account in several organisations: allowed, with the protections shared** (item 2).
   "The vaults should be independent, their credential sets should be separate and thus allow
   for duplicated names between vaults. I think cloudflare keys should be secrets on paths like
   any other secret, the only difference is the client proxies through aqmas so the secret is
   handled dynamically rather than handed out. An agent discovers the secret but uses later
   requests to refer to the path of the secret. So agents memoise the secret path." (Items 1, 6
   and 9 follow this: the path is how every request names the item.)
2. **A tap to edit a description: yes** (item 10).
3. **`cf.read` without a tap on new items, ticked by default: yes** (item 4).

The questions as they were asked:

1. The same Cloudflare account in two organisations: refused in the proposal (the organisation
   boundary would only be as narrow as each token, and one organisation's item could undo the
   other's guard rails); allowing it is possible with the guard rails shared across both
   organisations and every card saying the account is shared. Refuse, or allow?
2. A tap to edit a description, because descriptions are shown on approval cards and to agents
   (without it, a stolen session could rewrite them). Keep the tap?
3. `cf.read` without a tap on new items, ticked by default as on the personal item, or unticked by
   default outside the personal organisation?

## Build notes (for whoever builds it)

The single-item assumptions, from a code map of 2026-12-05, riskiest first:

1. The parent token: `cfproxy/upstream.go` `do()` takes one provider; `bucketops.go`
   `cfRow`/`cfParentToken` read the one `CFProxySet` (`store/buckets.go`, personal org and
   service `dns-cdn`; also `bucketlegacy.go`). The provider must take the grant's set.
2. Grant choice: `cfproxy.go` `candidates`/`Serve` take the first matching grant; `cfproxy.Grant`
   has no set; `store.ActiveProxyGrants` filters by host, id and mode only. The client offers
   every grant (`client/cfapi.go`, `client/cfshim.go`).
3. Account: `cfscope/match.go` (`{acct}`), `cfscope/deny.go` (`/accounts/X`), `mAdmin` accepting
   any zone id.
4. Rules: `policy.Matches` and `store.ActiveStanding` match scope and parameters, not the set.
5. Names: `cfscope/catalogue.go` `checkParam`/`Reparse` re-resolve names at serve time; resolve in
   the grant's item.
6. Signing: `scoped_actions.go` `bindAction` signs the broker-wide account (`rt.conf.AccountID`);
   `cloudflare.go` `cfGrantView` likewise.
7. Requests: `handleCreateCloudflare` and `store.InsertPersonalRequest` always bind
   `PersonalResource(…, "cloudflare-proxy", "proxy")`; `api.CloudflareRequest` has no item. The
   agent API decodes with plain `json.Unmarshal` (`httputil.go`), so an older broker ignores
   `item`: hence the echo (item 6).
8. Buckets: `cfBucketOpen`, `cfAutoHold`, `holdCF` and `liveUsers` (which attaches every
   Cloudflare grant to whichever cf-proxy row is asked about) are per broker.
9. Record binding: `cfFieldsFor` takes the account from the runtime, not the item; the same in
   rekey (`sealweb.go`), recovery (`bucketrecovery.go`), the drill (`bucketdrill.go`, which skips
   Cloudflare records when Cloudflare is off) and `bucketstage.go`.
10. Snapshots: one directory per service (`cloudflare.go` `buildCF`), keys without account
    (`cfproxy/snapshots.go`), prune key and `owns` without the set, `HasActiveCFGrant` across all
    sets.

Also: the runtime (`cfRuntime`/`cfState`) becomes a map from set ID to an immutable per-item
runtime, swapped as a whole; `cfHeldErr` holds Cloudflare broker-wide (make it per item);
`cfweb.go` (`cfSetID`, `cfEndAll` ending every Cloudflare grant, `cfCounts` broker-wide, routes
without an item); `hostcatalogue.go` listing every Cloudflare set with no path in its "use"
line; `client/cftoken.go` token reuse by scope only; `durations.go` limits from the one catalogue,
and its `PolicyRevision > 1` condition ignores the organisation's default TTL while a new
organisation's policy is at revision 1; a missing `set_policies` row is `not_found`
(`durations.go`), so the setup writes one per scope (re-pin writes them at the current revision,
`configreview.go`, and lookups take the newest at or below it, `store/catalogue.go`);
`windows.go` and `batch.go` are already set-aware (check the bucket lookup); archiving
organisations and services must check for items (item 3).
