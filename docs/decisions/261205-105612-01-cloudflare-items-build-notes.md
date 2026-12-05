# Cloudflare items: decisions made while building them

- Date: 2026-12-05
- Decided by: an AI agent (`cf-multi` workstream), building `261205-093808-01` items 1-9 and
  13-16 (not the descriptions of items 10-12, built separately)
- Status: built on branch `cf-multi`
- Builds on: `261205-093808-01-cloudflare-items-and-descriptions.md`,
  `261203-151653-01-config-pin-anchor.md`, `261203-144727-01-cloudflare-web-build-notes.md`

Where the design was silent, these are the choices made, closest to existing patterns (GitHub
items, secrets, the pin anchor).

1. **An item is an application set.** `credential_sets` cannot hold kind `cloudflare-proxy`
   under an `application` service (a CHECK of schema 6), and items must live in any service. So
   an item is an `env-set` row of an `application` service (revision from 1), marked by a
   `cf_items` row, as a secret is by `secret_sets` and a GitHub item by `github_items`. The
   Vault, the catalogue and `aqmas ls` show it as kind `cloudflare-proxy`. Every env path
   (binding, group, marking as a secret) excludes `cf_items` sets, so nothing is ever delivered
   from one; the bin refuses it (removal is on its page, so the chain gets its `removed` row).
   A new service made on the way is `application` too, its ID derived from the new set's ID
   (`sha256("aqmas-cf-item-service:" + set)[:32]`) so preview, challenge and finish agree.
2. **Visibility without touching the personal views.** New views `cf_item_resources` and
   `cf_item_requests` (created at every scoped open, and with the env tables) mirror
   `personal_resources`/`personal_requests` for items, including the revision checks that make
   a set bump end what was bound to it. `personalOnly` reads the union. An older binary keeps
   its `personal_requests`, never sees an item's request or grant, and so never serves one with
   the personal token (the downgrade risk the design names).
3. **One proxy instance per item.** Rather than teaching one `cfproxy.Proxy` about many items,
   each item gets its own instance (its own configuration, catalogue, token provider, snapshot
   directory, tunnel versions and zone checks), and its grant source returns only grants bound
   to its set. The server picks the instance from the offered grants before anything else.
   Rate limits are one shared `cfproxy.Limiter` across all instances (per host, as before).
4. **The proxy's item header.** `X-Aqmas-Item` (request: optional, the item named; response:
   the item served) besides the design's echo on requests: a CLI that names an item can refuse
   an answer from an older broker that ignores the item. Grants of several items, or of another
   item than the one named, answer 400 `mixed_items`; a held item 409 `held`, both with
   `X-Aqmas-Error`.
5. **Agent routes need an admission somewhere.** `POST /v1/requests`, status, cancel, the grant
   list, the catalogue and snapshots no longer need the personal organisation's admission (an
   item may be in another); SSH and exec requests still check it, and the lists show only what
   the host may see. A host admitted elsewhere now gets 200 with its own (empty) grant list
   where it got 404 (`TestEnrolledButNotAdmitted` updated).
6. **Holds.** Sticky holds (anchor, chain) are found at start and kept in memory until a
   Confirm; a token hold is the `cf_items.held` column (cleared by Replace); rails holds are
   derived at every rebuild (the personal item's rails differ, or the account's items disagree).
   A chain that does not verify cannot be confirmed (remove the item). Confirm of an anchor hold
   needs no CA (it appends nothing); of a rails hold it appends a row with the personal item's
   rails.
7. **A change of the personal item's rails or account** ends the grants of every item on the
   old and new account (`cf_item_end` audit) and the rebuild holds those whose rails now differ,
   rather than rewriting their chains inside the personal re-pin (the pin and the items' chains
   stay separate, as the design wants). "Confirm all" fixes them in one tap.
8. **Replace keeps the account.** A Replace with a token of another account is refused ("for
   another account make another item"): one item is one account, and the record, the chain and
   every grant are bound to it.
9. **Policy rows at setup** use each scope's built-in default and cap; the effective default
   for an item is its organisation's default from the start (`durations.go` now applies
   `p.Default` for every item, not only above policy revision 1), within the scope's limits.
10. **The personal item's web view and texts are unchanged**; what its changes end is now its
    own grants only (`cfEndAll` and the counts leave the items' alone).
11. **cf.admin zone check and `GET /zones`** apply to the personal item too (design item 8 makes
    no exception): its cf.admin calls on zones of another account are refused, and its zone list
    is its account's. The existing tests and `make interop-cf` pass unchanged.
12. **Token mode stays the personal item's** (as the design says); `aqmas cf token` with another
    item's path is `not_found`.
13. **The daily check** runs from the broker's periodic sweep, at most once a day per item
    and only while the item's bucket is open, using the same one-account rule as the setup.
    Expiry notices per item are remembered in `cf_items.notice_day` and, within one process, in
    memory.
14. **Archiving.** No action archives an organisation or service today (the catalogue has none;
    re-pins archive only the personal organisation's fleet and `dns-cdn` services, which never
    hold items). `store.HoldsCFItems` is there for the first such action; the bin refuses items.
15. **Not built here**: the item pages and the mock (the next step builds them on
    `/api/ui/cloudflare/items` and `web/src/cfitems.ts`, which already checks every item text);
    an interop run with a second item (the interop owner drives the pages, which do not exist
    yet; the Go tests use a multi-account fake Cloudflare instead); seal import of items (a seal
    import moves the file's personal token only; items exist only on sealed brokers).

## After an independent review (2026-12-05)

16. **Record binding without loaded items.** Recovery and the offline drill run without the
    item map (the first version bound an item's record to the personal item's account there, so
    `seal-recover` and `aqmas seal-drill` failed once an item existed). Every record check
    (rekey, recovery, both drills) now reads the item's account from its chain in the store
    (`cfRecordCandidates`); BUCKETS.md §3.2 says what happens to a forged chain in each.
17. **The personal item's file change ends at once.** Approving a reviewed file change of the
    personal item's account or rails (Settings → Configuration) calls the same ending as a web
    change; and the first rebuild that holds an item for its rails ends its grants, rules,
    requests and windows, so a rails hold that later lifts (the rails agree again) never brings
    anything back.
18. **The one-account rule counts everything.** Every entry of `GET /accounts` counts (also one
    whose name or ID aqmas cannot use), every page of an unfiltered `GET /zones` is read (at
    most 100 pages of 50); when Cloudflare does not answer in full the setup is refused and the
    daily check does not pass (it tries again within the hour).
19. **Hosts learn only that an item is held** ("held until the owner confirms or replaces it in
    the Vault"); the reason (which may name another account) is the owner's, on the page.
20. The cf.admin zone check matches the `zones` segment in any case.

