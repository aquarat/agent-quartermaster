# A key rule is in force only while its own hold is on the key's bucket

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0; awaits the owner's
  confirmation (the alternative is below)
- Status: built on branch `fix/vault-rules`, not released
- Changes: `docs/SSH-KEYS.md` and `docs/SIGNING.md` "Don't ask again"

**What was wrong.** A "don't ask again" rule for a key (SSH logins, signing) is paused by a
restart and by Close all, and `docs/SSH-KEYS.md` says the tap that brings it back says so. The
broker read "paused" as "the key's bucket is closed". Approving a hand-out of the same key
opens that bucket for the delivery (up to ten minutes), and deliberately lists no rule among
what the tap keeps open, because a hand-out never has to do with a rule. While the bucket was
open for the hand-out, a paused rule of any host approved again, and each grant it approved
kept the bucket open in turn: a tap that did not name the rule had re-armed it.

**What.** A key rule approves only while the bucket holds that rule's own hold
(`sshstanding:<rule>`), which only three things put there: the approval that made the rule,
a later approval of a login or signing request for the key (its open descriptor lists "re-arms
key don't-ask-again rule ..."), and the owner's reopening of the bucket (control action
`reopen`, whose tap lists the bucket's paused users). `sshStandingFor` checks it with the new
`bucketPool.holding`. A hand-out's tap still names no rule and now re-arms none.

**The alternative, not taken.** List the re-arm holds on a hand-out's tap as well, so that the
tap says what it does. That makes the words true by widening what a hand-out approval does: a
break-glass delivery to one host would switch back on the unattended rules of every other
host for that key. The fix here makes the code match the documents instead.

**What stays.** The bucket view already reports a live rule without its hold as paused
(`paused` in `GET /api/ui/seal/status`), also on an open bucket. Env,
GitHub, Forgejo, Linear and tree-read rules are not changed here: they were not examined for
openers that do not list them.

**Compatibility.** No schema, configuration, signed text or API change. Between the commit of
an approval that makes a rule and the moment its holds are placed (the same request), a
matching request is a card rather than an automatic approval.

**Tests.** `TestKeyHandoutLeavesPausedRulesPaused`; `TestSSHKeyDontAskAgain` and
`TestSigningDontAskAgain` cover re-arming by a login or signing tap as before.
