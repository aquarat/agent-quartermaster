# Cloudflare: the card texts of two guard rails say what they now hold

- Date: 2026-12-24
- Decided by: a contributor (AI agent), following `261224-202430-01` and `261224-202955-01`
- Status: accepted, not yet released
- Changes: `cfscope.Guards` and the page's `CF_GUARDS` (the same words, held equal by
  `web/test/cloudflare.test.ts`)

A card that passes a guard rail for one call (`cf.call override=GUARD`) says what the guard
protects. Two guards now hold more than their text said, so a card passing one for a call the
new part refuses (deleting the Access app of a protected hostname, say) would have described
only the old part.

- `access-protected-hostname`: "the protected hostnames (the identity provider's, at least)
  never get an Access app, which would break every login, and an Access app that is on one is
  not changed, deleted or given other policies".
- `ruleset-protected-hostname`: "zone rules never newly match, redirect or route requests for
  a protected hostname, and a rule that matches one is not changed or reordered".

Both texts keep their beginning, so they only grow. They are not in the personal catalogue's
pinned fingerprint (that covers the scopes; the guards and `cf.call` stand beside it), and
they are in no signed text: the page writes a card from its own table. A page older than the
broker shows the old words until it is reloaded.

The texts of `cf.access.apps` and `cf.access.policies` in the catalogue are in the fingerprint
and stay as they are; the page's own texts for those scopes carry the addition
(`261224-202430-01`).

**Tests.** `web/test/cloudflare.test.ts` (the page's table equals the Go table, word for
word); `web/test/cloudflare.dom.test.ts` expects the new text of `access-protected-hostname`.
