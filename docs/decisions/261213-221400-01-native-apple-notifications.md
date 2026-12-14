# Apple alerts point to requests; decisions stay on the owner API

- Date: 2026-12-13
- Decided by: a contributor (AI agent), following the owner's request for reliable iOS alerts
- Status: released in 0.23.0 (alerts off until `[apns]` is configured)
- Replaces: nothing. Independent of Web Push and ntfy.

Use the pending snapshot as the source for the native inbox and the delivery
loop. The usual UI state alone omits sealed signing requests. Reconcile after
restart and on a timer as well as on the post-commit signal. Record Apple
acceptance per installation and request until expiry. The state is small and
bounded by current requests; the tradeoff is at-least-once submission after
a crash, mitigated by one stable collapse ID per request. Acceptance is not
receipt. A device must fetch current state on foreground and before review.

Apply the existing session-only registration policy from
`261130-105500-02-push-subscribe-no-tap.md` to Apple devices. The owner config
fixes the provider key, topic and environment. Only the Apple service receives
the token and opaque request ID; do not put request details or decision actions
on the lock screen. Time-sensitive presentation for signatures can disclose
urgency. It is a request to iOS, not a critical alert or a Focus override.
Tests and other alerts use ordinary presentation. No notification replaces
the existing passkey challenge, signed metadata checks or expiration.
