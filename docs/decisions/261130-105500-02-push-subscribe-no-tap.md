# Adding or removing a browser for notifications needs a session, not a passkey tap

- Date: 2026-11-30
- Decided by: a contributor (AI agent)
- Status: built on branch `ws/web-push`, not released

Subscribing a browser, removing one and sending a test are owner actions on the web API with
the session, the CSRF guards and (when configured) Cloudflare Access, like dismissing a queued
maintenance request. They take no passkey tap.

Why: a push carries host names, kinds and Refs, which anyone with the session already sees on
the page, and nothing it carries grants anything: every card still needs its own tap. A tap
would make the one-click "Enable notifications" a two-step ceremony for no protection. The
permission prompt itself is the browser's and comes only from that click.

What limits abuse of a stolen session: every change is audited (`push_subscribe`,
`push_remove`, `push_test`), a newly added or removed browser is announced on ntfy (a
tripwire, like "passkey added"), the list shows every browser with its push service, and there
are at most 10. Removing browsers can silence Web Push but not ntfy, which is configured on the
bastion, not from the page.

Revisit if a push ever carries anything beyond host, kind and Ref.
