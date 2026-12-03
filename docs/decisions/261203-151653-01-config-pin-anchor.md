# The configuration pin's head is anchored outside the database; review fixes to Cloudflare from the web

- Date: 2026-12-03
- Decided by: an AI agent (`cf-gui` workstream), on an independent review of the branch
- Status: built on branch `cf-gui`
- Builds on: `261203-141315-01-cloudflare-from-the-web-ui.md`, `261203-144727-01-cloudflare-web-build-notes.md`
- Corrects: item 8 of `261203-144727-01` ("sentinel scan"): see 7 below

## 1. Rollback of the pin (the review's medium finding)

Every re-pin row is signed by the SSH CA and the chain is checked at start, but nothing said how
long the chain should be. A writer of the database alone (SQL access, or putting an older copy
of the database file back) could drop the append-only triggers, delete the newest
`config_repins` rows and move `personal_cutover.config_sha256` back: the chain still verifies.
For a `[cloudflare]` in the file that is harmless (the file then differs from the pin and is held
for review). A configuration made on the page **is** the pin, so it would have come back older
after the next restart, and possibly wider (a scope enabled again, a protected hostname gone).

**Decision.** The broker keeps the head of the pin, `{"repins": N, "sha256": fingerprint}`, in a
file of its own beside the database, `<data_dir>/config-pin.head` (0600, written atomically:
temporary file, fsync, rename, directory fsync) after every re-pin it applies (Settings →
Configuration and every web change). At start, before anything is served:

- the pin at the anchor: nothing happens;
- the pin ahead of the anchor on the same chain (a crash between a re-pin's commit and the
  anchor's write): the anchor moves forward. A database writer cannot add a signed row, so being
  ahead is not an attack;
- the pin behind the anchor, or a chain that does not contain the anchor's fingerprint at its
  position, or an anchor file that cannot be read: **Cloudflare is held** (requests, approvals,
  the catalogue and the proxy answer 409 `config_review` with "its configuration in the broker's
  database is older than the one the broker applied last"), the hold is audited
  (`config_rollback`) and announced on ntfy and Web Push when the broker starts serving, and the
  anchor is left as it is (a restart keeps holding);
- no anchor yet (the first start with this version, or the file was deleted): the pin is taken as
  it is and anchored (trust on first use).

The owner then **confirms** the configuration as the database holds it (Vault → Cloudflare →
"Confirm this configuration…", a v3 text of action `confirm` naming the pin as it is now, both
re-pin counts, the anchor's fingerprint, the reason, the configuration and what ends), which moves
the anchor to it and ends every Cloudflare grant, rule, pending request and open window that
includes Cloudflare (the database may have brought ended ones back); then changes it with
Configure if it is not what it should be.

*Corrected after a re-review (the first version of this record said that a re-pin from Settings →
Configuration, or a web change, also cleared the hold; the first would have cleared it without
ending anything or mentioning Cloudflare):* **only the confirmation clears the hold.** While it
holds, every other web change is refused (a Look up is allowed); a re-pin approved in Settings →
Configuration (a file change the rollback crossed) is applied but leaves the hold and the anchor
as they are, so a restart in between still holds. The confirmation never waits for a review or a
restart: it is always the way out. When a review that changes Cloudflare itself still waits, the
confirmation ends what it ends and leaves serving to the review, which says when a restart
applies it.

**What it covers.** A database-only writer, and a database restored from a backup without the
data directory's anchor. The latter is also the owner's own restore: after restoring an older
database the page asks for the confirmation, once.

**What it does not cover.** A writer who can also rewrite or delete files in the data directory
(the same Unix user as aqmasd, or root): such a writer can rewrite the anchor too, or delete it
(then the next start trusts the pin). Stronger anchors were weighed and not built: a file aqmasd
cannot write (in `/etc/aqmas`) would need the root runner on every re-pin; a record sealed to a
bucket can be replaced by anyone (sealing needs only the public key); a MAC needs a key from an
open bucket, which nothing has at start. A full rollback of the database and the data directory
together (an old backup of both) is not detected, as BUCKETS.md §1 already says for format 2.

## 2. Other findings

2. **The runtime is loaded once per function.** Every handler, the sweeper and the helpers take
   `rt := s.cfr()` once and use it throughout (a Remove swapped in a runtime without catalogue or
   proxy between a nil check and its use; the sweeper has no recover). The snapshot access check
   takes the handler's runtime.
3. **No request between the commit and the swap.** A web change builds its new runtime before it
   writes anything (it cannot fail afterwards; the service ID is the cut-over's, derived from the
   owner handle), takes `swapMu` for the commit and the swap, and creating a Cloudflare request
   holds `swapMu` shared: no request is checked against one catalogue and bound to the other's
   revision. The old "takes effect at the next restart" fallback is gone: a runtime that cannot be
   built refuses the change.
4. **A Look up holds no lock** across its upstream calls (its token-revision check is its
   compare-and-swap); a check, a discovery and a Look up each have an overall 90-second deadline
   besides the per-call 30 seconds.
5. **The pasted token's attempt is spent** after a successful setup or Replace (as GitHub's): the
   session cannot use it for discovery any more.
6. **No expiry reminder while Cloudflare is off.** And the token revision only grows: a removal
   forgets the token's facts but keeps the `cf_token` row and its revision, so a Look up that
   started before a removal and a new setup cannot record its answer over the new token's.
7. **Coverage, corrected.** The sentinel scan reads the raw database, WAL and journal bytes before
   any checkpoint, the logs, every response and every ntfy notice; Web Push payloads are not
   captured by the tests (they carry the same text as the ntfy notice). New tests: a real broker
   started with both a file `[cloudflare]` and a web pin (the file wins, the switch to the file
   and back to the web, the bucket reused), the drill's use of the pinned web section, the pin
   rollback and its confirmation, the expiry reminder, and a Remove concurrent with proxied calls,
   catalogue and snapshot reads and the sweeper (under `-race`).
   The offline drill also checks the Cloudflare record whenever a section is enabled (it skipped it
   whenever no file section was passed).

## 3. After a further review

8. **The confirmation never dead-ends.** When the confirmed configuration cannot be built at that
   moment, the confirmation is committed anyway (the anchor moves, the hold clears, everything of
   Cloudflare ends) and the page asks for a restart (Settings → Setup → Restart aqmasd), which
   builds it; refusing would have left a hold that survives every restart.
9. **The confirmation shows and serves the pin's own section**, read from the store when the text
   is made (and shown by the item while held), not the configuration this process loaded at
   start: after a Settings re-pin in the same process, or with a file that differs from the
   rolled-back pin, those differ.
10. **GitHub proxy audit (pre-existing, fixed here).** A write is counted and audited as soon as
    GitHub has answered, before the answer is passed on (it was after the whole answer had
    streamed, so a failure during the copy left an accepted write unaudited); nothing in the
    audit needs the body. A write that cannot be audited is also announced to the owner. A
    refusal's audit runs entirely on a detached context (the transaction was detached, the
    statement was not).

