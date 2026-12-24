Superseded in part by `261224-202421-01-click-bound-to-its-card.md` (focus that moves to another card never lands on a button that signs in one press; it goes to the card)

# Result notices: fixes from the review of the no-modal change

- Date: 2026-11-30
- Decided by: the coordinator's review of `37d7c25`, design by an AI agent
- Status: built
- Supersedes in part: `261130-233338-01-no-confirm-modal.md` (one notice region whose next
  result replaced a warning; focus kept after every redraw; the notice at the bottom of the
  screen on phones)

**Placement.** Below 60rem the notices sit `84px` (plus the safe area) above the bottom of the
screen, the space `.app` already keeps free for the fixed tab bar, so they never cover the tabs.
The container takes no clicks; only the notices themselves do. From 60rem (tabs in the top
bar) they sit 16px from the bottom.

**Two regions, each announcing once.**
- `#notice`: ordinary results. `role="status"`, polite, atomic, one at a time (the next result
  replaces it). Goes by itself after 8 s, not while the pointer is on it or focus is in it (the
  timer starts again when both leave). Every result carries a sequence number, so a timer of an
  older result never clears a newer one.
- `#notice-warn`: warnings (the server reports another status than the one signed, buckets left
  open or an alert not delivered on a root session, a host that joined but is not admitted, and
  a failure that may have gone through after the sheet was closed under it). `aria-live=
  "assertive"`, not atomic (a new warning is read alone). Each stays until its own Dismiss; an
  ordinary result never replaces one, and a sign-out and sign-in keep them (only the ordinary
  result is dropped at sign-in). Dismiss moves focus to `main`, not `<body>`.
- What goes into a region loses its own `role="alert"`/`role="status"`/`aria-live`, so nothing
  is announced twice.
- The warning style is `.notice-warning` (surface and ink as an ordinary result, an orange
  border), not the global `.warn`, which would recolour the whole notice.

**Focus.** Every focus move after a redraw or a closed sheet uses `preventScroll`, so a poll
never jumps the page. A list redraw restores focus only when the focus in it was keyboard focus
(`:focus-visible`) or the redraw follows the owner's own decision (within three poll intervals).
When the focused card is gone (decided), focus goes to the same button on the card that took
its place, so a keyboard user works down the queue; the section heading only when the list is
empty.

**The sheet closes before the notice is shown.** When a page change closes the sheet while the
passkey is still out, the result is still reported in the notice (and a failure too: "Nothing
was changed" as an ordinary result, otherwise as a warning). The enrolment-then-admission chain
is captured when the passkey is tapped, so a closed sheet reports the enrolment as joined but
not admitted.
