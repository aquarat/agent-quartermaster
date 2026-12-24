# Batch and window reviews: the requester's reason in its fence, one block per decision

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0
- Status: built, not released

**What was wrong.** The review before "Decide N with passkey" (Batch) and before "Confirm under
window" drew everything as one block of text: for each decision the Ref and headline, the
signed fields, the warnings, then `Requester explanation (unverified): …` and the signed text,
with a blank line between decisions. The reason of an SSH, command or Cloudflare request is up
to 500 bytes that may hold line breaks and tabs. Inside that block a reason could draw lines
that read as the page's own: a blank line and another "Ref … · Deny …" entry, field lines, a
warning, a copy of a signed text. Every real line was still there, so it misled; it hid
nothing. On a card the same reason sits in the hatched "Agent says, unverified" box.

**What is built.** A review is drawn as one block per decision, in three parts: this page's
words for the signed text (Ref, headline, fields, warnings), the reason in the same fenced box
a card uses (`reasonBox`), and the signed text. The three are separate elements, so nothing in
the reason can continue the page's words or the signed text. Env releases and description
proposals in a Batch are drawn the same way, though the broker keeps their reasons to one
line: the page does not rely on it.

`checkEnvItem` and `checkDescribeItem` (and the internal builder for access requests) now
return the three parts (`head`, `reason`, `text`) and no longer one string; `batchReview`
returns `items`, and a window's `prepare` returns `item`. Nothing outside the page reads them.

**Not chosen.** Replacing line breaks in the reason with a visible mark and leaving it in the
block: it would still sit among the page's words, and it would show the reason differently
from the card the owner may have read first.

**Tests.** `web/test/exec.dom.test.ts` (a window review of a command whose reason imitates
another entry and a signed text), `envfiles.dom.test.ts` and `describe.dom.test.ts` (the three
parts of a Batch item).
