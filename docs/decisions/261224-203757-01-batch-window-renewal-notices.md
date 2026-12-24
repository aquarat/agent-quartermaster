# Batches, window clicks and renewals are announced with what was applied

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0; one
  notice per batch member awaits the owner's confirmation
- Status: accepted
- Changes: `docs/NOTIFICATIONS.md` "After a decision: what was applied", `docs/SEALED.md`
  "Confirming a click"

The notice of an applied decision is the check against an approval page that has something
signed, or clicked, other than what it shows. Three kinds of decision were announced without
what they applied:

- a batch (up to ten decisions under one tap): `Applied 3 reviewed decisions [ref …]`;
- a click under an approval window, which page code can make with no click of the owner's
  (`SEALED.md` "What the owner gives up"): `Approve under window opened by passkey … [window
  …]`, with no request, host, target or duration;
- the renewal of an automatic approval, which turns approval with no tap back on for up to a
  day: no notice at all (only the lapse was announced).

**Decided.**

1. **One notice for each member of a batch**, built by the same code as a tap's notice
   (`261224-202650-01-applied-notice-text.md`) from the member's signed text, ending `in batch
   REF (2 of 5)`. A member that is an env release or an accepted description names its item,
   the action, the host, the duration and the Ref, read from its signed text. The summary
   notice with only a count is gone: every member carries the batch's Ref and the count.
   A batch replaces up to ten taps that would each have sent a notice, so the number of
   notices is the same as without batches. Alternative: one notice with a line per member; with
   names at their greatest length ten members do not fit one notice whole, and the fields the
   owner compares would be cut again.
2. **A window click** sends the same text as a tap, then `under window opened by passkey … at
   … [window …]`. The title stays `aqmas: window decision`, the batch's `aqmas: batch`, a
   tap's `aqmas: decision`, so the three are told apart as `SEALED.md` asks.
3. **A renewal** is announced: `aqmas: automatic approval renewed until <time, UTC> [ref …]:
   <the setting>`.

**Not changed.** The notice of a single env decision (`Applied approve [ref …]`) and of
turning an automatic approval off; a batch's audit rows.

**Tests.** `TestBatchAndWindowNoticesSayWhatWasApplied`, `TestBatchMemberNoticeOfOtherKinds`,
`TestAutoApprovalLapsesAndRenews` (the renewal's notice).
