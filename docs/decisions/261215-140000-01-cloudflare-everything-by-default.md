# Cloudflare items offer everything their token reaches, by default

- Date: 2026-12-15
- Decided by: the owner (Forgejo #21: "I want cloudflare tokens to include all zones, scopes
  and accounts by default - so an agent can request anything exposed by the underlying
  cloudflare token. Cloudflare has restrictions on these tokens too, so aqmas should assume
  this is the 'canonical' list of potential grants upstream. We should still retain the
  ability for the user to deselect some of those domains/zones/scopes/grants, but this is an
  unlikely scenario."); a contributor (AI agent) for the form. The questions below were put to
  the owner on #21. This change builds the recommended option of each.
- Status: built on branch `issue-21-cf-item-defaults`
- Changes: `docs/CLOUDFLARE.md` §1, §8.1, §8.2; `docs/API.md` §5.8 (`CFDiscovery`)

## What changes

Until now, setting up a Cloudflare item (or the personal item from the page) meant picking
each zone, tunnel and D1 database from a drop-down, one at a time, and naming it. Now:

1. **Discovery lists everything** the token reaches in the account: every page of zones,
   tunnels and D1 databases, up to the 200 an item may name per list. A list Cloudflare did
   not answer in full (refused, no answer, an entry aqmas cannot use, more than 200, or a full
   page with no count) is reported in `partial`.
2. **The broker proposes the names.** `CFDiscovery.new` holds every listed object the
   configuration does not name, under a name the configuration accepts and that is unique
   beside the names already configured (`cfObjName`: lower case, other characters `-`; if a
   name is taken, the start of the ID is appended, then the whole ID; if nothing is left of the
   name, `zone-`, `tunnel-` or `db-` and the start of the ID). At a setup that is everything
   listed.
3. **Everything is ticked by default** in the editor (setup of an item and of the personal
   item): every zone, tunnel and D1 database. The owner can untick any of them, or untick all
   of them and tick a few. Unticked ones are not in the configuration.
4. **What is signed does not change.** The configuration is still an explicit list of names
   and IDs, and the passkey signs the whole of it (`new`, `old`, `config_sha256`), so the
   discovered list it relies on is fixed at the tap. No "every zone of the account" flag was
   added. With one, a zone the token gains later would be reachable with no tap.
5. **Re-sync takes a tap.** Look up (one tap, as before) now compares with the configuration.
   `new` lists what Cloudflare lists and the item does not name; `gone` lists what it names
   and Cloudflare no longer lists (only for lists answered in full). The page shows both. In
   Configure, new objects appear **unticked**, marked "new", so a change made for another
   reason does not add them unseen. **Add them…** opens Configure with them ticked. Adding them
   is a configuration change like any other: one tap, and it ends the item's grants, rules,
   requests and windows. That end is needed because the auto-approved `cf.read` grant covers
   every named zone, so adding a zone widens it. The configuration never changes by itself: a
   Look up only reports.
6. **Scopes and risk stay as they were.** Every scope in the catalogue was already offered
   unless the configuration turned it off, and that remains so. Only `cf.read` and
   `cf.cache.purge` can be approved without a tap (both ticked by default, as before). Every
   other scope needs a tap per grant (or an "approve similar" rule where the scope allows one).
   `cf.admin` stays 1 h, never auto-approved, never "approve similar". The deny-list, guard
   rails, redaction and protected hostnames are unchanged. Scopes whose read probe fails are
   not turned off. Cloudflare refuses those calls anyway, and they start working once the token
   gains the permission.
7. **The file configuration is unchanged.** `[[cloudflare.zones]]`, `tunnels` and
   `d1_databases` still name what agents may use. A file-configured broker's Look up reports
   new and gone objects the same way. The file is changed and reviewed as before.

## Why

The token is what Cloudflare enforces; aqmas narrowing it zone by zone by default added work
without adding much protection, since every write still needs a tap (or a standing rule the
owner approved) and the guard rails apply to all of them. What aqmas must keep is that the
owner sees and signs what agents may reach. An explicit list signed at the tap keeps that,
and a token that silently gains a zone does not change it.

## Questions put to the owner (Forgejo #21), and what is built meanwhile

1. Accounts: an item stays one Cloudflare account (decision `261205-093808-01`); a token
   reaching several is still refused for an item. **Built:** unchanged. The alternative is one
   setup making one item per account.
2. Zones in the configuration: an explicit list re-synced with a tap. **Built.** The
   alternative is a live "every zone of the account" mode.
3. Tunnels and D1 databases ticked by default too: this lets the auto-approved `cf.read` read
   every tunnel's ingress rules (no secrets) and lets agents ask for `cf.tunnel.config` on any
   tunnel, a tap each. **Built:** ticked. Untick a tunnel agents must never touch.
4. Scopes: all stay offered, high-risk ones still need a tap; scopes whose probe fails are not
   turned off. **Built.**
5. Worker and Pages data bindings stay empty by default: defaulting to "any data the token
   reaches" would let a `cf.workers.deploy` grant bind, and so read, any D1, R2 or KV store.
   **Built:** unchanged.

## Compatibility

No schema or configuration change. `CFDiscovery` gains `new`, `gone` and `partial`; existing
items and configurations are read and served exactly as before, and nothing is added to
them until the owner signs a change. Rollback: an older binary ignores the new fields.
