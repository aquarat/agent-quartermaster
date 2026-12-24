# A click on a ready card counts only for the card it was aimed at; moved focus never lands on a button that signs

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. The
  owner asked for one-click approvals (`261210-140000-01`) and for focus that works down the
  queue (`261130-235146-01`); how far both give way here awaits the owner's confirmation.
- Status: built, not released
- Supersedes in part: `261210-140000-01-ready-to-sign.md` (a click on a ready button always
  started the passkey prompt), `261130-235146-01-notice-review-fixes.md` (focus went to the
  same button on the card that took the place of a card that left, whatever the button)

**What was wrong.** "Approve with passkey" on a ready card starts the passkey prompt inside the
click. The waiting list is oldest first, and a card that leaves (expired, decided on another
device, withdrawn by the host that asked) is removed at the next poll, so every card below it
moves up by its height. The list held still only while a finger was on the screen and for 1.5 s
after. A mouse pointer at rest over a button, or a finger lifted for longer than that, was not
covered: a click aimed at one card's button could land on the button of the card that had just
moved under it, and the passkey then signed a request the owner had not read. A host with
several requests waiting chooses when one of them leaves. With the keyboard no timing was
needed: when the card that held focus left, focus was put on the same button of the card that
took its place, so the next Enter started the passkey prompt for that card.

**What is built.**

1. *A card that has just appeared or changed place takes no click by pointer for 1.5 s*
   (`PLACE_SETTLE_MS`, the time the lists already hold still after a touch). The Approvals
   lists know what they change: from the first card that left, came or was drawn again, every
   card after it, and every card further down the page, has changed place. A ready button
   starts counted from when it is built, so a card drawn anywhere (the Vault's lists too) is
   covered while it is new. The click is ignored and the card says so under its button
   ("Nothing was signed: this card appeared or moved just before the click. Check that it is
   the request you meant, then press the button again."). The button is not disabled: a click
   that did nothing and said nothing would be worse.
2. *A mouse pointer at rest stays aimed at the card it was on.* The page keeps which card the
   mouse pointer was last seen on. When the list moves that card away from under the pointer,
   or removes it, a click on a ready button of any other card is ignored, however long the
   pointer has rested, until the pointer has been on a different card (the owner aimed it
   again), the owner has scrolled with the wheel, the pointer has left the page, or one click
   has been ignored with the reason shown ("… the list moved, and this is not the card the
   pointer was on …"); the next click then counts after the 1.5 s of rule 1. Cards are told
   apart by their request ID (the Ref's source), so a card drawn again for the same request is
   the same card. A finger has no place between two touches, so rule 2 applies to mouse
   pointers only and a touch screen has rule 1.
3. *Focus never moves onto a button that signs in one press on another card.* When the card
   that held focus is gone, focus still goes to the card that took its place, and to the same
   button there when that button opens a confirmation first ("Deny…", "Approve…", "Revoke…":
   the keyboard user still works down the queue). When the same button would be a ready
   card's approval or an open confirmation's passkey button, focus goes to the card itself
   (its label names the request); Tab goes on into its buttons.

A press of a key on a focused button is not held back by rules 1 and 2: focus belongs to the
button's own element and moves with its card, so the press goes to the card the owner moved
focus to. A click counts as "by pointer" when the browser reports a click count (`detail`
above 0) or the page saw the pointer go down on the button in the last 2 s.

**After the owner's own decision** the list is expected to move up. A card whose approval went
through from its ready button, or whose decision the sheet applied, is marked, and a change in
which every card that left is so marked does not set rule 2 (the owner would otherwise have to
move the pointer away after every approval). Rule 1 still applies, so a second click meant for
the card just approved does not approve the next one.

**Considered and not done.**

- *Holding the list still while the pointer is over a ready button or focus is on one* (as for
  a finger). A mouse can rest on a button for minutes: the list would go stale, a card that
  left would stay offered, and a new request could fail to show. Rules 1 and 2 let the list
  stay current and make the click answer for it.
- *A confirmation step for a card that moved.* It would bring back the second click the owner
  removed; an ignored click with its reason costs one more click only when the list moved.
- *Focus always to the card, for every button.* "Deny…" and "Approve…" open a sheet that shows
  the request before anything is signed; keeping them keeps the owner's earlier decision where
  it is safe.

**Limits.** No browser was available: the behaviour rests on tests in happy-dom with
synthetic pointer events, and was not exercised in a real browser. Rule 2 is applied on the
Approvals page's two lists; a ready card on another page has rule 1 only. Changes of layout
that are not a change of those lists (a banner appearing above them, a card growing by a
line) are not tracked; they move a card by less than the distance between two cards' buttons.
A touch more than 1.5 s after the list moved is taken as aimed at what is on the screen.

**Tests.** `web/test/ready.dom.test.ts` (a new or moved card, a key press, a pointer at rest,
a pointer aimed again, the owner's own decision) and `web/test/app.dom.test.ts` (the same
through the Approvals page against the mock, and focus after a card leaves by itself). The
test "after a decision, focus moves to the same button on the next card" is unchanged: its
button is "Deny…".
