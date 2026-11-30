# Notifications: knowing that a request is waiting

A request blocks until the owner decides, and it expires after ten minutes. The owner has to
notice it even when the approval page is minimised, in another tab or closed. aqmas has two
channels (owner decision `decisions/261130-103833-02-notifications.md`); use either or both:

| | Web Push | ntfy |
|---|---|---|
| Where | the browsers you enabled (desktop, Android, iPhone/iPad from the Home Screen) | the ntfy app (or anything that reads the topic) |
| Set up | one click in **Settings → Notifications** on each browser | a topic URL on the bastion |
| What it says | "aqmas: 1 request waiting", the host, what it wants, the Ref | the same plus the target or path, and, after each decision, what was applied |
| Click | opens the card (`/#r=<id>`) | opens the approval page |

Both are best-effort: a notice that cannot be delivered never holds up a request. (The one
exception predates this: the alert for ROOT on the bastion must be accepted by ntfy before the
certificate is handed out; Web Push does not count for it. See BASTION-ACCESS.md.)

Every new pending item of every kind on the Approvals page is announced: SSH and Cloudflare
requests, env releases, env proposals (values a host wants to store), signature requests, SSH
logins with a key and SSH key hand-outs, bastion inspect and root requests, maintenance tasks
and hosts asking to enrol. Staged edits you make yourself from the Vault are not.

## Web Push

### Turning it on

1. Open the approval page, **Settings → Notifications**.
2. Click **Enable notifications on this browser**. The browser asks for permission (only on
   that click); allow it.
3. Click **Send a test notification**. It should appear within seconds.

Repeat on every browser that should alert you (at most 10). The list under "Browsers that get
notifications" shows each one with its push service, when a push last arrived and the last
failure; **Remove** turns one off, **Test** checks it. "Turn off on this browser" removes the
current one.

Notes per platform:

- **Desktop browsers** show notifications while the browser runs, with the aqmas tab
  minimised, in the background or closed. A browser that is not running receives what is
  waiting when it starts (a push is kept for the request's ten minutes, then dropped).
- **Android** (Chrome, Firefox, Edge, Samsung Internet): works with the browser in the
  background; battery savers can delay it.
- **iPhone and iPad** (iOS/iPadOS 16.4 or later): Web Push works **only for a page added to the
  Home Screen**. In Safari: Share → Add to Home Screen, open aqmas from the new icon, sign in,
  then Settings → Notifications → Enable. In a normal Safari tab the page says this instead of
  offering the button. Cloudflare Access may ask you to sign in once inside the Home Screen
  app (it has its own cookies).
- A browser without Push API support (or with notifications blocked for the site) is told so;
  use another browser or ntfy.

If a browser stops receiving notifications (a profile reset, the browser rotated its
subscription while you were signed out), open Settings on it: the page registers again by
itself, or offers the Enable button.

### What a notification says and does

A notice carries the title, one line and, per item, the card's id, its Ref, the host and the
kind ("hostb wants SSH access · Ref 3F9A1C"). It never carries the agent's reason, a path, a
target, a user name or a value. Several requests in a burst become one push ("aqmas: 3
requests waiting"), and the browser merges later ones into the notification already shown, so
the count stays right. A click focuses an open aqmas tab (or opens one) at the card, or at the
Approvals page for several. Opening the Approvals page clears these notifications.

### How it works

- **Protocol:** RFC 8030 delivery, RFC 8291 message encryption (`aes128gcm`, RFC 8188) and
  RFC 8292 VAPID, implemented with the Go standard library (`internal/server/webpush`; the RFC
  8291 Appendix A example is a test). The payload is encrypted end to end to the browser's key:
  the browser vendor's push service sees only ciphertext, the push service's host and timing.
- **The VAPID key** (P-256) is created at the first start that serves and kept in the database
  (`meta` row `webpush_vapid_p256`), so it is in every backup and survives restarts. It is not
  sealed for the same reason as the ntfy topic (BUCKETS.md §9): notices go out while every
  bucket is closed. It is not a credential agents can ask for. Losing it (a restore without
  it) only means every browser has to be enabled again.
- **Subscriptions** (`push_subscriptions`: endpoint, the browser's public key and auth secret,
  label, delivery results) are in the same database, not sealed. The endpoint URL is treated as
  a capability: it is never shown, logged or audited; the page recognises its own browser by
  the endpoint's SHA-256.
- **Endpoints are checked (SSRF):** https on port 443, a public host; at every delivery the
  resolved address is checked again before connecting (no loopback, private, link-local,
  shared or documentation address), no proxy, no redirects, 5 s timeout.
- **Delivery:** after the request's transaction has committed, the item is queued; the first
  waits 500 ms for others, then at most one push per 10 s carries everything queued. Headers:
  `TTL` = the pending expiry, `Urgency: high`, `Topic: aqmas-pending` (an undelivered older push
  is replaced). A 404 or 410 from the push service removes the subscription (audited
  `push_expired`); other failures are shown in the list.
- **The service worker** (`/sw.js`) only shows pushes and handles clicks: no fetch handler, no
  cache, plain text only, and a click opens only `/`, `/#r=<id>` or `/#/settings` on its own
  origin. CSP allows it as `worker-src 'self'`.
- **No passkey tap** to add or remove a browser: a push reveals nothing the signed-in page
  does not, and every card still needs its own tap. Adding and removing are audited and
  announced on ntfy as a tripwire (decision `decisions/261130-105500-02-push-subscribe-no-tap.md`).
- **The bastion** needs outbound HTTPS to the push services (for example `fcm.googleapis.com`,
  `updates.push.services.mozilla.com`, `*.push.apple.com`, `*.notify.windows.com`).

API: [API.md](API.md) "Notifications".

## ntfy

[ntfy](https://ntfy.sh) is a publish/subscribe notification service with apps for Android and
iOS. The broker POSTs each notice to one topic URL; the app subscribed to that topic shows it.
The topic name is the secret: whoever knows it can read the notices (host names, targets,
paths, Refs) and send fake ones. Settings → Notifications shows whether ntfy is set up and the
topic's **host** only, and has **Send a test to ntfy**.

### 1. Choose a topic

- On the public server: `https://ntfy.sh/<long random name>`, for example
  `https://ntfy.sh/aqmas-$(openssl rand -hex 16)`. Anyone who guesses the name can subscribe,
  so make it long and random, and never reuse it.
- On your own ntfy server with access control: create a user or token that may **publish** to
  the topic and put it in the URL with ntfy's `auth` query parameter (see ntfy's documentation,
  "Query param" authentication); the broker sends no other credentials. Subscribe in the app
  with a read-only user.

### 2. Give it to the broker

**Unsealed broker** (no `[seal]` with a pinned manifest): in `/etc/aqmas/config.toml`

```toml
[ntfy]
topic_url = "https://ntfy.sh/aqmas-<random>"
```

then `sudo systemctl restart aqmasd`.

**Sealed broker** (per-credential buckets): the configuration must not carry the topic (the
broker refuses to start with it); the topic lives in the database's unsealed
`notice_channel`. Sealing copied an existing `topic_url` there. To set or change it later, run
on the bastion

```sh
sudo -u aqmas aqmasd notice-topic
```

and paste the URL on the prompt line (it is read from stdin, never from the command line,
which other users of the machine can see), then Enter. An empty line turns ntfy notices off.
The running broker picks the change up within 15 seconds; no restart (a restart would close
every bucket). The change is audited with the host only.

### 3. Subscribe on the phone

1. Install the ntfy app (Android: Google Play or F-Droid; iOS: App Store).
2. Tap **+** (Subscribe to topic), enter the topic name (the part after the last `/`). For
   your own server tick "Use another server" and enter its base URL; add the read-only user
   under Settings → Users if the topic is protected.
3. In Settings → Notifications on the approval page, click **Send a test to ntfy**: the phone
   should show "aqmas: test notification".

On iOS, a self-hosted ntfy server delivers instantly only when it forwards to ntfy.sh for
Apple's push service (`upstream-base-url` in the server's configuration; see ntfy's docs).
On Android, allow the app to run in the background for timely alerts.

### The restart alert is separate

`aqmas-lock-alert.service` (SEAL-OPERATIONS.md, "Restart alert") tells you when a restart has
closed every bucket. It has its own topic URL and publish-only token in `/etc/aqmas-alert/`,
outside the broker's reach; this page does not show or change it.
