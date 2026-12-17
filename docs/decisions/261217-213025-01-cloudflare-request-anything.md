# Cloudflare: no built-in deny-list; agents may ask for any call

- Date: 2026-12-17
- Decided by: the owner (Forgejo #25: "an agent should be able to request anything"; the
  deny-list empty by default, holding only what the owner puts there; the issue's first two
  points to settle accepted as the coordinator relayed them: calls that create or return a
  credential get a red card for the exact call and never a wide grant, and upgrades lose no
  protection silently); a contributor (AI agent) for the choices below
- Status: built after 0.24.0, unreleased. The owner answered the questions (comment 441; the last
  section of this record holds where it differs from the readings before it).
- Supersedes in part: `261203-141315-01-cloudflare-from-the-web-ui.md` ("the deny-list ... are
  code and stay as they are") and `261215-140000-01-cloudflare-everything-by-default.md`
  ("the deny-list unchanged"); the deny-list half of `docs/CLOUDFLARE.md` §3 as it stood
- Changes: `docs/CLOUDFLARE.md` (§1, §2, new §2.2, §3, §4.1, §6, §8.1), `docs/AGENTS.md`
  (Cloudflare, messages; `aqmas guide` prints it), `docs/API.md` (5.1, catalogue, proxy
  refusals, the web view and configuration), `docs/UPDATES.md` (Unreleased)

## What

1. **The deny-list is the owner's.** What an item's configuration lists is refused under every
   grant, `cf.admin` included, with 403 `denied` and a message naming the entry: `deny`
   (`"METHOD /path/template"`, the form `extra_deny` already had, for every grant of the item)
   and each scope's `extra_deny` (for that scope). Empty by default. A call for another account
   than the item's stays refused: that is the item's boundary, not a list entry.
2. **The former built-in list is a preset** (`deny_preset = "on"`), with its entries and
   meaning unchanged (`cfscope.presetList`), so an owner who wants it turns it on.
3. **Anything else can be requested.** A call no named scope covers is asked for as `cf.admin`
   (as before) or as itself: `cf.call` with `method` and `path`. Taking a call off the list makes
   it requestable, not allowed: it still needs a grant.
4. **Refusals say which kind they are**: `no_grant` "no grant covers it: ask with …" (with
   `X-Aqmas-Needs-Scope`, and for a `cf.admin` hint also the `cf.call` for that call alone),
   `denied` "the owner's deny-list has this: entry …" (or "preset entry … (reason)"). The CLI
   prints the request to make for the first and "stop and tell the owner" for the second.
5. **Exact-call only.** Some calls only a `cf.call` grant for that exact call may make, never
   `cf.admin`, a named scope, an automatic or a standing approval:
   - calls that create or return a credential usable outside aqmas (the owner's first point:
     API tokens and their changes, account members, the user's own settings, tunnel run and
     management tokens, a tunnel's secret, Access service tokens at account and zone level,
     Turnstile secrets, temporary R2 credentials, D1 export links, origin certificates, Worker
     live-log (tail) URLs). The card says what the credential allows and that ending the grant
     does not revoke it, also when the configuration leaves the built-in list out or lists the
     call itself;
   - writes the guard rails do not check in that shape (the preset's "other shapes" group:
     DNS batch/import/bulk, zone-level Access, partial Access app writes, legacy tunnels and
     WARP connectors, zone pause/plan, per-hostname TLS, page rules, Snippets, legacy Worker
     filters, load balancers, Spectrum, custom hostnames, deleting a whole ruleset, the legacy
     Workers APIs, Worker custom domains by id), and GraphQL queries, which name the accounts
     they read in the body, where the item's account boundary cannot check them.
   The classification is configuration too, with this cautious default: `exact_call_only` adds
   entries, `no_builtin_exact_call_only = true` leaves the built-in list out. An entry of
   `deny` or `exact_call_only` that no call could match (with `/client/v4`, a query,
   percent-encoding) is a configuration error, so that the owner never relies on an entry
   that refuses nothing.

## Why these choices

- **`cf.call` beside the catalogue, not in it.** Every scope's text is in each installation's
  pinned fingerprint (`TestCatalogueFingerprintStable`): a new entry in `builtins` would make
  every installation's configuration differ from its pin at the upgrade. `cf.call` lives in
  `cfscope.callBuiltin`, is found by `Lookup`/`Resolve` like any scope, and is answered as
  `CFCatalogue.call` (a separate field, outside the fingerprinted list). It has no rule in an
  organisation's policy, so `limits` gives it a zero rule (never automatic, never "don't ask
  again", never relaxed) instead of reading one that does not exist.
- **`cf.call`'s limits**: risk `admin` (a red card), 15 minutes by default and 1 hour at most,
  proxy only, never "until revoked", never in a Batch (the page batches `cf.read` and
  `cf.cache.purge` only). The grant matches exactly its method and path, byte for byte, with any
  query string (a list call's paging), never a path below it or another spelling. Guard rails
  and snapshots are those of the route the call would have under a named scope (as for
  `cf.admin`), and none can be overridden: the owner approved one call, not a way around a
  rail. Scope limits (D1 read-only, bindings, the ruleset phase list) are not applied: the
  owner saw the exact call. A `cf.call` grant honours `cf.admin`'s `extra_deny` as well as its
  own: an owner who kept a call from `cf.admin` before `cf.call` existed meant no break-glass
  grant to make it, and the upgrade must not widen that.
- **The guard-rail shapes are exact-call only, not merely off the list.** Without the preset,
  `cf.admin` could make a DNS batch write or a custom hostname for a protected name, which the
  never-overridable guards (`protected-hostname`, `access-protected`, …) exist to stop. The
  issue keeps guard rails out of scope, so their reach must not shrink; making those shapes
  requestable only as themselves keeps "request anything" without widening `cf.admin` past a
  never-overridable guard. The owner is asked whether to keep this (question 2).
- **The named scopes keep the reach their descriptions give them.** `Match` never lets a named
  scope make a call of the preset, on or off (no route overlaps one today; the check keeps it
  so). An automatically approved `cf.read` therefore never gains, say, a Worker's source.
- **The upgrade mechanism (the owner's second point).** Options weighed: a configuration key
  whose absence means "on" (fresh installations would then get the list too, contrary to the
  issue); writing `deny_preset` into every existing configuration at the upgrade (the file
  cannot be written by the broker, and a re-pin ends every Cloudflare grant); a broker-wide
  marker outside the signed configuration. Chosen: the marker. The first `store.Open` of this
  release creates `cf_deny_legacy` and records, once, whether the database was in use (any
  audit row: every request, decision and sign-in writes one). A configuration that does not set
  `deny_preset` gets the preset on an upgraded broker and not on a new one; `"on"` and `"off"`
  win either way. The marker is outside the pinned configuration, so no fingerprint changes and
  nothing is re-pinned at the upgrade. It fails closed (unreadable: preset on).
- **"Show the owner the old list once."** While an upgraded broker's item does not set
  `deny_preset`, its Cloudflare page shows the list with Keep it as the preset (`"on"`) and Turn
  it off (`"off"`), each the ordinary Configure tap (which, as every configuration change, ends
  the item's grants). A configuration in the file says to set the key there. The editor shows
  the setting, the preset's entries and the built-in exact-call-only list.
- **Web form compatibility.** The four new keys are `omitempty` in both the configuration
  (`config.Cloudflare`) and the page's form (`api.CFWebConfig`): an item's stored chain rows,
  checked for their canonical form at every start, and every pinned fingerprint keep their
  bytes. The page's `normalConfig` leaves them out when empty, as `normalCFWeb` does.

## The other kinds of item (the issue's survey)

None has a list the owner could take over as simply; each built-in refusal below stays, listed
for the owner (question 3):

- **GitHub**: no deny-list ("nothing is refused for ever"). Fixed: high-risk capabilities last
  at most an hour; GraphQL introspection; website routes and API routes or mutations aqmas
  cannot attribute to a grant (attribution, not policy).
- **Forgejo**: site administration (`/admin`), ActivityPub, repository flags (admin-only), server
  git hooks (code on the Forgejo host), creating an organisation (no capability), access tokens
  (need the bot's password, which aqmas never holds), the runner protocol, sync-fork, the
  registry catalogue; high-risk capabilities at most an hour. `/admin` and flags cannot work
  anyway (the bot is refused when it is a site administrator).
- **Linear**: a compiled "never proxied" table of about 170 operations by reason (API keys and
  OAuth applications, webhooks, integrations, organisation administration, imports, audit,
  sessions, URL fetches, introspection, invite and calendar links), from owner decision
  `261215-140000-02` item 3. This is the closest to the Cloudflare list. Making groups of it
  requestable means new capabilities in `linaccess` bounds, the card and the CLI, and
  revisiting that decision: not straightforward, so not done here.
- **SSH and exec**: the command analysis refuses what it cannot read (`codes.json` severity
  `refuse`); environment names that change how programs run (also checked by the target's
  helper); no login certificate for the bastion's root target.
- **Env sets and secrets**: blocked names reach the card (drop or rename), but the owner cannot
  approve one under its own name, and a release whose every name is blocked is refused before
  a card; the CLI checks the same list again.
- **Signers and the data tree**: key separation, narrowing-only tree writes, the read
  allow-list: security boundaries.

## Questions for the owner (Forgejo #25, comment 437), and how each is read meanwhile

1. Guard rails (`ruleset-protected-hostname`, the other never-overridable ones, and the
   ruleset creation checks that refuse a kind other than `zone` or a second ruleset in a phase):
   should they become requestable too? Meanwhile unchanged.
2. The guard-rail shapes as exact-call only (above): keep, or let `cf.admin` make them once the
   preset is off? Meanwhile exact-call only.
3. The other kinds' built-in refusals (above), Linear's table first: make them requestable
   behind high-risk capabilities off by default? Meanwhile unchanged.

## The owner's answers (Forgejo #25, comment 441), built in round 2

The answers replace the cautious readings above; where this section and the ones above differ,
this one holds.

1. **Guard rails are requestable**, the never-overridable ones included (the owner: "for
   development, these need to be request-able and this should be uncommon and ultimately up to
   the operator's discretion"). Built as an override for one exact call on a card of its own:
   `cf.call` with `override=GUARD[+GUARD...]`, writes only. The card is red, names each guard
   and what it protects (`cfscope.Guards`; the page's own `CF_GUARDS`, checked against it by a
   test), and the grant lasts at most 15 minutes (`cfscope.OverrideMaxTTL`: the request's
   duration is cut to it, and the owner can approve no more than was asked). Like every
   `cf.call`, never automatic, never "don't ask again", never in a Batch. The two
   ruleset-creation checks became guard rails of their own (`ruleset-create-kind`,
   `ruleset-create-first`, answering `guard_rail` instead of `denied`) so that they can be
   passed the same way; `redacted-write` is passed for buffered and streamed bodies alike. A
   guard rail's refusal carries the card to ask for (`X-Aqmas-Needs-Scope`, with the guards a
   `cf.call` grant already passes), and the CLI prints it as rare: change the call first. The
   operator's switch: `guards_not_requestable` (guard names, or `"*"` for all); a listed guard
   gets no hint and such a request is refused. Default: every guard requestable.
   *Why an override on `cf.call` rather than a new scope*: the exact-call card already is red,
   short, never automatic or standing and outside the pinned catalogue; a parameter keeps the
   catalogue fingerprint and every existing flow (approval, Batch exclusion, limits) as it is.
2. **`cf.admin` forgoes the guard rails** (the owner: "cf.admin is a broad and risky scope ...
   it's okay to have elevated risk for cf.admin"). Under a `cf.admin` grant no guard rail runs
   (and no guard lookup is made); snapshots, the audit row and the push stay, and they say
   `OVERRIDE all-guard-rails`. The shapes the guard rails do not check came off the built-in
   exact-call-only list, so `cf.admin` makes them. Both are configurable, defaulting to the
   owner's answer: `admin_guard_rails = true` keeps the guard rails for `cf.admin` (the header
   overrides as before), `exact_call_only_shapes = true` keeps the shapes for a card of their
   own. The two are separate keys because an operator may want one without the other (a
   development account where `cf.admin` should still keep DNS batch writes on a card).
   Credential calls stay exact-call only, also under `cf.admin`. `/graphql` stays exact-call
   only as well: its reason is the item's account boundary (a query names the accounts it
   reads in its body), which is not a guard rail. Named scopes keep their guard rails; a card
   can pass one for one call. `cf.admin`'s pinned description still says "Guard rails still
   apply unless the call names an override": it is in every installation's fingerprint, so it
   is not reworded; docs/CLOUDFLARE.md 2.1 says what holds.
3. **Other item kinds**: not now (a separate issue later); unchanged.

On the review findings:

- **Credential calls never on any list are exact-call only now** (`cfscope.builtinCredentials`,
  with card text saying what each allows and that ending the grant does not revoke it): Stream
  signing keys, live inputs and their stream keys, the Stream webhook secret, Stream direct and
  resumable upload URLs, Stream signed playback tokens; Images signing keys and direct upload
  URLs; Calls apps and TURN keys; WARP admin override codes; IPsec pre-shared keys; secondary
  DNS TSIG secrets; API Shield client certificates; container registry credentials; Pub/Sub
  broker credentials. A test checks that no named scope's route is among them (a named scope
  would lose the route). Left out on purpose: the short-lived upload JWTs `cf.pages` and
  `cf.workers.deploy` need for a deploy (one project or script, minutes), which those scopes
  fetch themselves.
- **Logpush under `cf.admin`**: the operator's decision; unchanged.
- **`extra_deny` making agents stop**: unchanged.
