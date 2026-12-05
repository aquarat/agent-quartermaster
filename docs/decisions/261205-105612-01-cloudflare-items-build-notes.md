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
19. **Hosts learn only that an item is held** ("held until the owner acts on it in the Vault",
    after the final review); the reason (which may name another account) is the owner's, on the page.
20. The cf.admin zone check matches the `zones` segment in any case.

## The pages (branch `cf-web`)

21. **A new service is made by the setup tap.** Add item → Cloudflare API token offers the same
    organisation and service pickers as the other kinds ("New service…" included), but a new
    service is not a separate catalogue approval: the API's `service`/`service_title` make it
    in the item's own tap (`new_service` in the text), so a new item is one tap. A missing
    organisation and its key are still created first, as for every kind.
22. **Routes.** `#/vault/new-cloudflare` is Add item with Cloudflare chosen (the "Cloudflare is
    set up" refusal is gone). The personal item's own guided setup moved to
    `#/vault/new-cloudflare-personal`, offered from Add item only while it is not set up.
    An item (a Vault set of kind `cloudflare-proxy`) opens its own page; the personal item
    (catalogue set or bucket) keeps its page, also reachable by its set ID.
23. **Cloudflare's links naming the account.** The account is optional on the token step: one
    aqmas knows (an item's or the personal item's) or a typed ID. The account-owned link is
    `dash.cloudflare.com/?to=/<account>/api-tokens&…`; the user-token link carries
    `accountId=<account>` and no `zoneId`, and the step says to limit zones to "All zones from an
    account". Without an account the links are the old ones.
24. **The page builds the expected text from the owner's choices**, not from the preview
    (security review M2): for a setup the set ID, organisation, path (from the chosen slugs),
    service (its ID from the catalogue, or derived as the broker does for a new one), title,
    the automatic scopes and the configuration with its SHA-256; for a change the item as the
    page shows it (path, IDs, chain head, old configuration, token revision); for a confirm the
    set IDs chosen, each at the chain head shown; a configure's `shared` items must be other
    items on the same account as shown. Only what the owner cannot know (the hosts admitted,
    the other items on the account, the appended rows' hashes) comes from the server, and is
    shown on the card. Any difference is refused before the challenge.
25. **Cards name the item by its signed path** (security review M3): titles are not unique
    across organisations, so Cloudflare cards, active access and auto-approval rows show the
    path built from the signed slugs in `scoped_facts` and the signed `account_id`; a request
    without a binding (a personal v1 request) shows the broker's `item`/`account_id` labelled
    "not signed". The account name and token digest are labelled "context, not signed". The
    confirmation of a v2 Cloudflare action leads with the slugs and the account. The web state
    fills `item` on Cloudflare grants and rules (`StandingApproval` gained it).
26. **The Vault loads the items' view only when the vault lists an item**, and the personal
    item's view only when a `cf-proxy` bucket exists, so a broker without Cloudflare costs no
    extra request per poll. The search adds account names and IDs and zone, tunnel and D1 names.
27. **An item's page has no "More"** (reveal policy, "don't ask again", conversion to a secret
    do not apply to a token that is never delivered); its Description card is drawn below the
    page with the other items' extras (items 10-11, merged from branch `describe`).

## After the final review (2026-12-05)

28. **The owner's words follow the hold's kind** (`cfHeldAction`): confirm it (anchor, rails),
    replace its token (token), remove it and make it again (a chain that does not verify: no
    confirmation vouches for a history the CA did not sign). Rekey, recovery and drill errors
    say the same.
29. **Descriptions of items.** An item's description kind is `cloudflare-proxy`; `--show`
    follows the item map (served, not held), never the personal item's state; removing an
    item deletes its descriptions and ends its pending proposals in the same transaction.
30. **A rails hold on the personal item's account ends only by Confirm.** The broker refuses a
    Configure that changes the rails of an account the personal item uses (they are the
    personal item's, from the file or its pin), so the page shows them read-only there, hides
    Configure for a rails-held item on that account and offers Confirm, which takes the
    personal item's rails; the page computes the confirmed configuration's hash itself.
31. **Confirm is offered only where the broker accepts it**: an anchor hold, or a rails hold on
    the personal item's account, and only with a configuration; a chain that does not verify
    says "remove the item and make it again", and "Confirm all" leaves such items out. The
    page builds a confirm's item list, a configure's shared list and every `shared_with` from
    the items view it loaded, and refuses a preview that differs; only `hosts` (who is
    admitted) comes from the broker, and the card shows exactly the signed list.
