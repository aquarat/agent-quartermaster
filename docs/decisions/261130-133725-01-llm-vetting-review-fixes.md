# LLM vetting Phase 1: design choices made fixing the independent review

- Date: 2026-11-30
- Decided by: the implementer (an AI agent), on the lead's list of review findings; the review
  found no path by which a vote affects a decision
- Status: built (Phase 1, shadow votes only; not yet released)
- Replaces: nothing; refines `docs/LLM-VETTING.md` as built

1. **Cloudflare write bodies by allow-list, not redaction.** A `cf-write` input carries the body's
   SHA-256 and size, and only the fields `cfproxy.vetAllow` names for the matched route, scalar
   values only. Routes not on the list (D1, email routing, Workers and Pages uploads and settings,
   secrets, keys, R2, anything added later) contribute no field; header-rule values are never
   copied; string literals of a rule expression that tests a header or cookie are replaced.
   Why: redaction by key names missed shapes (secret bindings, SQL parameters); an allow-list
   fails closed for every new route.
2. **History is filtered per vetter by the vetting service.** The broker tags each history item
   with its scope and that scope's allowed vetters; the service sends an item only to a vetter
   the item's scope allows (when built and at call time) and strips the tags. Why: one input is
   sent to several vetters; building one input per vetter would multiply the broker's work.
3. **Replays obey current settings by skipping, not re-withholding.** An input built under wider
   settings than the scope has now (a group withheld now that the stored input did not withhold),
   or for a vetter no longer allowed, is skipped and counted. Why: only the broker knows how to
   withhold, and re-deriving a withheld input from stored bytes is not possible for pseudonymised
   paths.
4. **Undecided requests' votes are hidden on the Shadow page** until the request has a label or is
   48 hours old, so the page cannot sway the pending decision that is the votes' measuring stick.
5. **Retries only when the provider certainly did not get the request** (connection not made,
   429, 503 with `Retry-After`), once; every attempt is its own logged call and counts toward
   spend. Why: a retried timeout can be a second billed and processed request.
6. **Replays never delay live calls** (their own queue).
7. **Catch-up after delivery failures**: a failed delivery, a failed settings push, or an input
   refused as disabled while the broker says the scope is on, triggers a catch-up after the next
   successful push. Cloudflare writes are not rebuilt.
8. **Labeling reads through an index on `audit(object, action)`**, created idempotently with the
   vetting tables (additive; no schema-ladder step), and each pass is bounded (200 objects, 2 s).
   "Revoked" labels cover owner revocations of SSH/Cloudflare grants, env releases and signing
   grants, and nothing ended by a policy or admission change.
9. **Archived organisations stay in the pushed settings** (retention, allowed vetters, purge).
10. **Socket peer check**: besides the file mode, the service accepts connections only from the
    broker's user and its own (`SO_PEERCRED`). Cloud vetters refuse `http://` base URLs unless a
    test-only key allows it; the stored configuration snapshot never holds proxy credentials.
11. **The feeder survives panics** (each step under `recover()`), and the proxy's write hook is
    installed only when vetting is configured.
