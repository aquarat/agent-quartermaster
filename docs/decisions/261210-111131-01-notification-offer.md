# Offer notifications once on each browser

- Date: 2026-12-10
- Decided by: the owner (ask once by default on each browser); a contributor (AI agent) for the
  form
- Status: built, not released

The owner asked that aqmas request notification access once, by default, on each browser,
instead of only when they find Settings → Notifications.

What it does: after sign-in, the Approvals page shows a card above the queue, "Get a
notification for each new request?", with **Turn on notifications** and **Not now**. Turn on is
the click the browser's permission prompt needs; it then subscribes and registers this browser
exactly as Settings → Enable does. Either answer, the prompt's own answer (Allow, Block or
dismissed), or Enable under Settings marks the offer made in this browser's storage
(`aqmas.push.offered` in localStorage), and it is never shown there again. Ignoring the card
(going to another page) does not count: it comes back on the next visit to Approvals until it
is answered.

It is not made where it cannot work or is not needed: no Web Push in the browser or the
broker's mode, an iPhone or iPad tab outside the Home Screen (the Home Screen app is a browser
of its own and gets the offer), notifications blocked for the site, the list of browsers full,
or this browser already on (that also marks it made). Storage that cannot be read (some private
windows) means no offer, rather than one on every visit.

Why a card and not the browser's prompt on load: Safari and Firefox ignore a permission request
that does not come from a click, and Chrome moves sites that prompt on load to its quiet prompt
(a small icon in the address bar) and may keep them there. A prompt on load would therefore
work at best in Chrome and harm later attempts there. The card costs one click and works in
each of them.

Details from the review: the card's buttons arm 0.8 s after it appears, because it arrives
after the first paint and pushes the queue down, and a tap aimed at a request must not answer
it. A browser turned on from this page before is counted as on even if its push endpoint has
since rotated (Settings registers the new one); offering it again would add a second row. The
wait for the service worker is capped at 10 s (it never fails by itself), so a page whose
worker did not start says so instead of staying busy. Settings → Enable gets the same cap.

"Each browser" is one browser profile on one site address. Clearing the site's data brings the
offer back once. Nothing is sent to the broker about the offer: it is not a setting, and
nothing about it is audited (turning notifications on is, as before).

Unchanged: Settings → Notifications, and `261130-105500-02` (no passkey tap to add a browser).
The permission prompt still comes only from a click; the click can now be on this card too.
