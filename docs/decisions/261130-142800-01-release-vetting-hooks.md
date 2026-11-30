# Release 0.12.0: shadow vetting next to Web Push, config review and unbound targets

- Date: 2026-11-30
- Decided by: a contributor (AI agent), integrating `ws/llm-vetting-study` on `release/0.12.0`
  after `ws/web-push`, `ws/config-review` and `ws/target-source-address`
- Status: built on branch `release/0.12.0`

- **Post-commit hooks.** `ws/web-push` moved the pending-item notices into each route's
  post-commit hook (`signCall.after`, `s.announce`); `ws/llm-vetting-study` enqueues through
  `vetAfter`, which wraps whatever hook is set. Where both touched the same route (an env
  release waiting for the owner) the notice hook is set first and `vetAfter` is called last, so
  both run after the commit and neither replaces the other. The other routes merged in that
  order already.
- **Start-up.** `Run` announces a waiting configuration change (config review) and starts the
  vetting feeder; the web API serves both route sets.
- **Unbound SSH targets in the vetting input.** The SSH input said the certificate is valid
  "from" the requester's address. For a target with `source_address = false` that is false, so
  for such a target the input now says so: `target.not_address_bound = true`,
  `cert_profile = "no-source-address;permit-pty;permit-port-forwarding"` and a grant sentence
  stating the certificate is not bound to the address. A bound target's input is unchanged
  byte for byte (no replay drift). `high_risk` was already true for it through `highRisk`.
  Test: `TestVettingSSHUnboundInput`. `docs/API.md` lists the field.
- **Schema.** Vetting's tables (like Web Push's `push_subscriptions`) are created idempotently
  beside the numbered ladder; neither branch moves `PRAGMA user_version`.
- **Settings.** Sections are Notifications, Configuration, Setup, Bastion, Organisations, then
  Shadow votes (the vetting branch's place, last).

Why: keeps every branch's behaviour; the input change only stops a shadow vetter from being
told something untrue.
