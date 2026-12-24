# Requester text in a box that scrolls: the box says when there is more; stdin in full on the confirmation

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. Showing
  a command's whole stdin on the confirmation makes that sheet as long as the text: the owner
  may prefer the box there too, with a button that waits for it to be scrolled.
- Status: built, not released

**What was wrong.** Three kinds of requester content are signed by digest and shown in a box of
fixed height that scrolls: a command's stdin (up to 64 KiB, about 10 lines visible), the body
of a Forgejo issue (about 18 lines) and the bytes of an artifact to sign (hex, about 10 rows,
inside "The bytes that get signed"). Nothing said that there was more than the box showed. On
phones and Macs a scroll box draws no scrollbar until it is scrolled, so a text that opens
with a screen of harmless or blank lines and carries its payload below looked complete. The
digest check proves the bytes shown are the bytes signed, not that they were looked at.

**What is built.**

- Under each of the three boxes, when the text is longer than the box shows for certain, a
  line in the warning style: "N lines: more than this box shows at once. Scroll inside it to
  the end before you approve." The page has no layout to measure in its tests, so "longer" is
  counted from the text: its lines, a long line counting as the rows it wraps to at 40
  characters (a phone's width), against 8 rows for stdin, 14 for an issue body and 9 for the
  hex rows. It errs towards showing the line on a wide screen where the text would fit.
- On the confirmation of a command (the sheet's "check, then confirm"; a command with stdin
  is never approved from its card, in a Batch or under a window) stdin is not in a box: all of
  it is on the page, and the sheet scrolls as a whole. "Confirm with passkey" comes after the
  last line, so it is reached by scrolling past the text. A line gives the count ("N lines,
  shown in full.").

**Not chosen.** Keeping the box on the confirmation and holding the button until the box has
been scrolled to its end: it needs scroll positions, which the tests cannot exercise and no
browser was at hand to try; full height needs only a style rule. "N more lines below" that
counts down while scrolling, for the same reason.

**Limits.** Not exercised in a real browser. The Forgejo issue and the signed bytes are
approved from their cards, where the box stays: there the line under it is the whole of the
change.

**Tests.** `web/test/exec.dom.test.ts` (stdin on the card and on the confirmation, the style
rule), `web/test/forgejo.dom.test.ts` (a long and a short issue body).
