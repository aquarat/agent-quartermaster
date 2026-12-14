# Apple alerts for the approval inbox

This optional provider runs in aqmasd's normal serving mode. It is independent
of ntfy and browser push. The owner's authenticated mobile inbox works without
an Apple account. Sending notifications needs an app with the Push Notifications
capability and an Apple Push Notification service (APNs) provider key.

## Operator setup

Use a topic-specific P-256 APNs signing key for the app and environment. Put
the downloaded `.p8` on the broker as a regular file owned by aqmasd's user
(`aqmas`), mode 0600 or 0400, not through a symbolic link: like the Cloudflare
token files, anything else stops the start (the error names the file, never its
contents). The key is read once at start and never logged. This is **not**
an App Store Connect upload credential. The host needs outbound HTTPS with
HTTP/2 to `api.push.apple.com` (development: `api.sandbox.push.apple.com`).
Add this table to the owner's config, replacing the examples:

```toml
[apns]
team_id = "ABCDE12345"
key_id = "FGHIJ67890"
key_file = "/etc/aqmas/apns.p8"
topic = "com.example.approvals"
environment = "production"
```

TestFlight and App Store builds use production. Xcode development profiles use
`sandbox`. Choose one per broker. This config cannot be changed by an agent
proposal. Check the path and permissions before restarting: an invalid configured
key prevents startup. Remove the table and restart to disable the provider.
Do this before rolling back to a version that doesn't recognise `[apns]`.
Revoke a compromised key with Apple and replace it before restarting.

Serve Apple's `webcredentials` association at the relying party's exact
`/.well-known/apple-app-site-association` path. It must be public JSON, with no
redirects. On an Access-gated installation serve just this static document at
the edge. Keep the upstream Access JWT checks on the web origin and all API
routes. The app's entitlement, bundle ID, relying party and web origin must agree.

## Protocol

Same UI session, Access subject, anti-CSRF guards and maintenance/seal-setup
fences as the web UI. No agent certificate, API token, signing secret or
alternate decision route. Request and response details: [docs/API.md](docs/API.md)
"Notifications"; behaviour: [docs/NOTIFICATIONS.md](docs/NOTIFICATIONS.md)
"Apple alerts".

* `GET /api/ui/mobile/inbox` returns `pending` (id, host, kind, expires in Unix
  milliseconds), including sealed-vault requests, and `channel` (empty if
  disabled; otherwise `environment:topic`).
* `POST /api/ui/mobile/register` with `channel`, `installation` (16 random
  bytes in lower-case hex) and `token` (APNs token, lower-case hex). Repeating
  the same pair is a no-op. A new token for a known installation replaces the
  previous one (audited, not announced). A new installation, and a removal,
  share the web registration rate limit and generate an audit entry and an
  out-of-band settings notice with the client address.
* `POST /api/ui/mobile/remove` or `/api/ui/mobile/test` with `channel` and
  `installation`. Success for a test means Apple accepted the notification.
  It doesn't prove delivery to a phone.

## The device list

Settings → Notifications on the web page lists every registered device, so
the owner can remove one without holding it (for example a device someone
registered with a stolen session). `GET /api/ui/notifications` returns them
under `apple.devices`: an opaque list id, the reference the notices use
(`apple:` and the installation id's last six hex digits), the environment
and topic, whether it is on the broker's current channel, when it was
registered and when its token last changed, and the client address (and
Cloudflare's country) it was registered from. The token and installation id
are never in the list. `installation_sha256` lets the app mark its own row;
the web page has nothing to compare it with, so it marks none.

`POST /api/ui/notifications/apple/{id}/remove` deletes the registration and
its delivery records. It takes the same session, CSRF guards and rate limit
as removing a browser (no passkey tap) and is audited `apple_remove` with
`via=settings` and announced like a removal from the device. The device gets
no further alerts. The app is not told: its next test answers 409, and its
next registration is a new device, announced and rate-limited again. Other
devices and the browsers are untouched.

Devices and per-request acceptance records are stored in SQLite, scoped to
the channel. Protect the database and backups like browser subscriptions.
The delivery loop starts once the broker serves (after it holds the data
directory) and wakes on new requests and every 15 seconds. It retries
undelivered requests while pending, stops a round at a failure every send
would meet (Apple not reached, 403, 429, 5xx), logs the status and Apple's
reason, removes unregistered and bad tokens (audited and announced), and
expires delivery records with the request. The payload contains
only a generic alert and an opaque request ID. Signing alerts request the
time-sensitive interruption level; iOS and the owner's Focus settings decide
whether to interrupt. Other requests and test alerts use normal presentation.
A crash between Apple's 200
and the database write can cause a repeat; the same collapse ID is reused.
A tap is a hint to fetch the live inbox. Decisions still require the
existing passkey challenge and single-use finish.

## Verify

`go test -race ./internal/server/...` includes a simulated Apple transport and
an in-process vault. For a real device, enable notifications after sign-in, send
a test, lock the phone, switch to cellular, and request a signature on a test
artifact. Compare the reference and digest before approving. Repeat with a
denial, an expired request, and a request handled on the web before tapping.
Check that ntfy and browser push still work when APNs is unavailable. Then
find the device in Settings → Notifications by the reference in its
registration notice, remove it there, and check that the removal is announced
and that the next request alerts no longer reach it.
