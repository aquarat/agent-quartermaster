# The applied notice: fixed fields first and whole, the requester's text last

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from findings of a security review of 0.27.0; the
  wording and the length limit await the owner's confirmation
- Status: accepted
- Changes: `docs/NOTIFICATIONS.md` "After a decision: what was applied", `docs/API.md`
  (the two examples of the notice)

After every decision aqmasd publishes what it applied; `DESIGN.md` names that notice as the
check against an approval page that shows one action and has another signed. Three things made
it unreliable.

**A rule signed in seconds was reported as no rule.** The text printed `standing_hours` only.
An SSH or Cloudflare approval signed with `standing_seconds` (what the page sends for "Policy
default"), or with a rule until revoked, read `standing 0h`. One function now names the rule
for every kind in the unit it was signed in: `standing 4h`, `standing 3600s`, `standing
INDEFINITE`; `standing 0h` stays the words for "this approval made no rule" (the documented
form, and what existing readers of the topic know). A grant until revoked reads `ttl
INDEFINITE` instead of `ttl 0s`. The trailing `INDEFINITE until revoked` is kept.

**The text was cut at 300 bytes, and the requester's text came first.** A Cloudflare decision
put the scope parameters (a `cf.call` path or a DNS name may be 253 characters) before the
mode, the host, the TTL, the rule, the Ref and `INDEFINITE`, so a long parameter removed all of
them. Now the text is built in two parts:

1. a fixed part, in one order for every kind: the item path, the action, what it is for (kind,
   scope, mode, or `user@target`), the requesting host, the TTL, the rule, the Ref, `INDEFINITE
   until revoked`, `(beyond soft cap)`. Every field in it is bounded where it is accepted (host
   names, targets and slugs 63 characters, login users 32, scope names from the catalogue), and
   it is never cut;
2. after `: `, the text whose length the requester chooses (Cloudflare scope parameters, the
   words of a command), shortened to the room that is left and marked `…`.

The published text is cut between characters, not bytes.

**The limit is 1000 bytes instead of 300.** With every name at its greatest length the fixed
part is about 520 bytes, so 300 could not hold it. ntfy takes 4096 bytes for a message, which
also carries the click URL; 1000 leaves room for the fixed part and for parameters at their
present limits. Only ntfy carries these texts: a Web Push names the host, the kind and the Ref
and has its own limit, and an Apple alert is a fixed line. The limit applies to every ntfy
notice, so other notices that were cut at 300 bytes are now cut at 1000.

Alternatives not taken: keeping 300 bytes and shortening names in the fixed part (the fields
the owner compares would be cut again); one notice per field (more notices, harder to read).

**Not changed.** The notice of a new request (`aqmas: hosta wants cf.dns.edit ...`) keeps its
order; it is not the record of what was applied, the card is. The JSON of a Web Push and the
Apple alert are unchanged.

**Tests.** `TestAppliedNoticeSaysTheRule`, `TestDecisionNoticeNamesARuleSignedInSeconds`,
`TestAppliedNoticeKeepsItsFixedPart` (every name at its greatest length, parameters past any
limit), `TestFit`, `TestPublishedTextIsCutBetweenCharacters`. The two notices
`TestCFApproveStandingAndRevoke` expects changed with the order.
