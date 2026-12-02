# Checkout files: what a file can hold is recorded when a value is sealed, and checked before the card

- Date: 2026-12-01
- Decided by: a contributor (AI agent), from Forgejo issue #6 and the owner's brief for it
- Status: built on branch `env-deliverability`, not released (documented as 0.15.0)
- Builds on: `261201-234500-01-checkout-file-quote.md`

**The problem.** Whether `aqmas checkout --file` can write a set was only known to the CLI
after it collected the values, which is after the owner's tap.

**Decision.**

1. **Recorded where the broker sees the plaintext.** Every path that seals a value goes
   through `sealEntries` (a proposal on arrival, an owner-device ticket upload, the Vault
   form, a secret, a reseal after a rename) or `stageEnv` (seal staging): each record gets
   `f` = `envset.FileClass(value)` (`bare`, `quote`, `process`) beside its name `n` in the
   revision's record list. It is outside the sealed text and never part of a signed record.
   Kept and renamed records keep it (`mergeRecords`, `relabel`); a rekey changes only the
   ciphertext. The class says a little about a value (that it holds, say, a `$`): accepted,
   as the issue asked; it is a property of the characters, never the characters.
2. **Exposed beside the Binding, not in it.** The Binding is echoed back by the CLI
   (`POST /v2/env/requests` compares it with `reflect.DeepEqual`) and signed in releases,
   drafts, proposals and standing rules; a new Binding field would change every signed record
   and every stored one. So `FileDelivery {quote, process, unknown}` (names, sorted, every list
   present) is a sibling field: `file_delivery` in `GET /v2/env/set` and in each
   `GET /v2/catalogue` env set or secret (`aqmas ls --json`), and a map by card ID in the
   owner's `GET /api/ui/seal/env/state` (`proposalReadable` in the page checks a proposal's keys
   exactly, so the proposal objects are left alone). Withheld (blocked) names are left out of
   a revision's lists; a proposal's or draft's list is the names as sent.
3. **Refused before the card.** `POST /v2/env/requests` with mode `file` answers
   `409 needs_process_delivery` when the revision has `process` names, else `409 needs_quote`
   when it has `quote` names and the request lacks `"file_quote": true` (the CLI's
   `--quote`). Nothing is created, announced or audited. An older CLI never sends
   `file_quote`, so it is refused up front for anything it could not write either: it gets
   the error before the tap instead of after. The new CLI checks the same lists itself before
   it asks, and its file-name check (`--file` is a name in the current directory) runs before
   the request too.
4. **Old revisions are `unknown`.** Records sealed before this change have no `f`. Their names
   are listed as `unknown`; a file checkout is not refused for them, and the CLI keeps today's
   check after collection (with the reason). The release card says, for a file checkout,
   which names were not checked before the approval. Storing the value again records its
   class. No migration opens buckets to classify old values: a migration would need every
   bucket open, which only the owner's taps do.
5. **The cards.** A proposal and a staged draft say which values `aqmas checkout --file`
   cannot deliver ("aqmas run can") and which it writes only with `--quote`; a file release
   says which values are written single-quoted and which were not checked. `aqmas set check`,
   `set import` and the MCP `aqmas_store_env` notes say the same about the file being stored,
   with a few words of reason per name (a line break, a `$`, ...), never the value.
6. `checkout-shell` was checked for the same problem and has none: it quotes every value for
   Bash and delivers multi-line ones unchanged. `aqmas get` prints the value and one newline;
   `$(...)` drops trailing newlines, which the docs now say. There is no MCP file checkout.

**Mixed versions.** A broker before this change sends no `file_delivery`: the new CLI then
asks as before and checks after collection. A new broker with an old CLI: refused up front
as in item 3. Rolling the broker back leaves the `f` fields in records it ignores; records it
rewrites lose them (back to `unknown`).
