# Notifications: knowing that a request is waiting

A request blocks until the owner decides, and it expires after ten minutes. The owner has to
notice it even when the approval page is minimised, in another tab or closed. aqmas has two
channels (owner decision `decisions/261130-103833-02-notifications.md`); use either or both.
A third, Apple alerts for the owner's native app, is optional and off unless configured
([below](#apple-alerts-for-the-native-app-optional)).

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
requests, single commands (`aqmas exec`), GitHub grant requests, env releases, env proposals
(values a host wants to store), signature requests, SSH logins with a key and SSH key
hand-outs, bastion inspect and root requests, maintenance tasks and hosts asking to enrol.
Staged edits you make yourself from the Vault are not. ntfy also carries GitHub reminders that
are not requests: a GitHub token that expires within ten days or expired up to three days ago,
from 09:00 broker time, at most once a
day per token (GITHUB.md §1.3), and the same reminder for the Cloudflare proxy parent when
Cloudflare reports an expiry for it (CLOUDFLARE.md §8.1). Changes made to Cloudflare on the
approval page (setup, configuration, Replace, removal) are announced on ntfy and to every
browser, with the client address.

The kinds a push names (`kind` in the payload, `web/src/pushPayload.ts`): `ssh` ("SSH access"),
`ssh-unbound` ("SSH access NOT bound to its address": a target with `source_address = false`;
the ntfy text says so too), `exec` ("to run a command"), `cloudflare`, `github` ("GitHub
access"), `bastion-inspect`, `bastion-root`, `setup`, `enrollment`, `env-release` (a multi-set
env request too), `env-proposal`, `describe-proposal` ("to describe an item", 0.18.0), `sign`,
`ssh-key`, `ssh-handout`, `forgejo`, `forgejo-issue`, `org-request`, `target-proposal`,
`item-delete`, `workload-principal` and `workload-grant`. The count matches what the Approvals
page lists: Cloudflare requests are left out while Cloudflare is held for a configuration
review (the page cannot show or decide them then; they expire, and revoking the host ends
them), maintenance tasks only count while the bastion feature serves, and workload proposals
and grant requests only while workloads are served (not in maintenance).

## Web Push

### Turning it on

The first time you sign in on a browser, the Approvals page offers it once: a card above the
queue asks "Get a notification for each new request?". **Turn on notifications** makes the
browser ask for permission; allow it and this browser is on. **Not now** (or blocking at the
browser's prompt) ends the offer for that browser; it is not shown there again. The offer is
skipped where it cannot work (no Web Push, an iPhone tab outside the Home Screen, notifications
blocked for the site, 10 browsers on already) and where the browser is on already. It is
remembered in the browser's storage for the site, so clearing the site's data brings it back
once.

At any time, or on a browser where you said Not now:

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

Every push is a snapshot of everything waiting: the count, and per item for the newest four
the card's id, its Ref, the host and the kind ("hostb: SSH access · Ref 3F9A1C"). It never
carries the agent's reason, a path, a target, a user name or a value. The newest snapshot
replaces the notification shown, so the count is right even after the browser was offline or
you swiped a notification away. A burst of requests becomes one push. A click focuses an open
aqmas tab (or opens one) at the card when one thing waits, or at the Approvals page for
several. Looking at the Approvals page (visible and focused) clears these notifications.

Changes to the channels themselves are announced too, on ntfy and as a separate notification
on every other enabled browser: a browser added ("notifications enabled on a new browser"),
one removed, and one whose push service forgot it. Each says where the change came from (the
address and country Cloudflare saw) and when. If you did not add that browser, remove it and
sign out everywhere (below). A browser re-registering itself (its push service rotated its subscription) is not
announced: it proves it is the same browser with its previous endpoint, which the page never
shows. At most 5 browsers can be added or removed per 10 minutes, and one test push is sent
per 5 seconds.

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
  broker resolves the name itself and connects only to public addresses (no loopback,
  private, link-local, shared, documentation, IPv4-compatible, Teredo or site-local address),
  no proxy, no redirects, 5 s timeout.
- **Delivery:** after the request's transaction has committed, a push is scheduled: 500 ms
  later (to gather a burst), then at most one per 10 s, each carrying the snapshot at that
  moment (none when nothing waits any more). Headers: `TTL` = the pending expiry,
  `Urgency: high`, `Topic: aqmas-pending` (an undelivered older snapshot is replaced). A 404 or
  410 from the push service removes the subscription (audited `push_expired`, announced);
  other failures are shown in the list.
- **Modes:** Web Push runs while the broker serves; not during seal staging, a format-1 store
  waiting for migration, the personal cutover or recovery.
- **The service worker** (`/sw.js`) only shows pushes and handles clicks: no fetch handler, no
  cache, plain text only, and a click opens only `/`, `/#r=<id>` or `/#/settings` on its own
  origin. CSP allows it as `worker-src 'self'`.
- **No passkey tap** to add or remove a browser: a push reveals nothing the signed-in page
  does not, and every card still needs its own tap. Adding and removing are audited and
  announced as a tripwire (decisions `decisions/261130-105500-02-push-subscribe-no-tap.md`,
  `decisions/261130-120000-01-notification-review-fixes.md`).
- **The bastion** needs outbound HTTPS to the push services (for example `fcm.googleapis.com`,
  `updates.push.services.mozilla.com`, `*.push.apple.com`, `*.notify.windows.com`).

API: [API.md](API.md) "Notifications".

## ntfy

[ntfy](https://ntfy.sh) is a publish/subscribe notification service with apps for Android and
iOS. The broker POSTs each notice to one topic URL; the app subscribed to that topic shows it.
The topic name is the secret: whoever knows it can read the notices (host names, targets,
paths, Refs) and send fake ones. Settings → Notifications shows whether ntfy is set up and the
topic's **host** only, and has **Send a test to ntfy**. Without ntfy it says what ntfy is,
links the apps, and says how to choose a topic and where it is configured; with ntfy it has a
"Subscribe on your phone" section, and the topic itself is shown only after a passkey tap
(section 3). When the broker publishes to an address phones cannot reach (its own ntfy server
over the LAN), set the address phones subscribe at ("Phones subscribe at", below).

### After a decision: what was applied

After every decision the broker publishes what it applied (title `aqmas: decision`), built
from the signed action and from nothing the page sent. It is the check against a page that
showed one thing and had another signed (DESIGN.md "Approval channel"): compare it with the
card you approved. The text has two parts (decision
`decisions/261224-202650-01-applied-notice-text.md`):

- First, always whole and in this order: the item (`organisation/service/item:`, on a broker
  with organisations), the action, what it is for, the requesting host, how long (`ttl 600s`,
  or `ttl INDEFINITE`), the "don't ask again" rule (`standing 4h` or `standing 3600s`, in the
  unit that was signed; `standing INDEFINITE`; `standing 0h` when the approval made no rule),
  the Ref (`[ref ABC123]`), then `INDEFINITE until revoked` and `(beyond soft cap)` when so.
- Then, after `: `, the text whose length the requester chose: a Cloudflare request's scope
  parameters, or the words of a command. Only this part is shortened (it then ends in `…`), so
  a long path or name cannot push the duration, the rule or the Ref out of the notice.

```
personal/fleet/db-1: aqmas: approve ssh alice@db-1 for hosta, ttl 600s, standing 3600s [ref ABC123]
client-a/dns/example-com: aqmas: approve cloudflare cf.dns.edit (proxy) for hosta, ttl 3600s, standing 0h [ref ABC123]: name=*.example.com;zone=example.com
personal/fleet/db-1: aqmas: approve exec on db-1 as alice for hosta, standing 0h [ref ABC123]: uname -a
```

A decision that was not a tap of its own is announced the same way, with how it was made
after the Ref (decision `decisions/261224-203757-01-batch-window-renewal-notices.md`):

- A **batch** sends one notice for each member (title `aqmas: batch`), ending `in batch
  9F2C11 (2 of 5)`. An env release or an accepted description in a batch names its item, the
  action, the host, the duration and the Ref.
- A click under an **approval window** sends the notice with the title `aqmas: window
  decision`, ending `under window opened by passkey … at … [window …]`.
- **Renewing an automatic approval** is announced with the time it now ends: `aqmas: automatic
  approval renewed until 2026-12-25 20:40 UTC [ref ABC123]: exec template uptime`.

The text of an ntfy notice is at most 1000 bytes (ntfy takes 4096 for a message).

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

then `sudo systemctl restart aqmasd`. While the file holds the topic, the broker hands the file
to nobody: not to a host (`aqmas config show`) and not to the approval page, so configuration
proposals are not available (API.md "Configuration proposals"; decision
`decisions/261224-202043-02-config-file-owner-route.md`).

**Sealed broker** (per-credential buckets): the configuration must not carry the topic (the
broker refuses to start with it); the topic lives in the database's unsealed
`notice_channel`. Sealing copied an existing `topic_url` there. To set or change it later, run
on the bastion

```sh
sudo -u aqmas aqmasd notice-topic           # prompts for the URL (https only, not echoed)
sudo -u aqmas aqmasd notice-topic --clear   # turns ntfy notices off
```

The URL is read from stdin, never from the command line (which other users of the machine
can see), and not echoed on a terminal; empty input changes nothing. Before switching, the
**old** topic is told that notices move (to which host) or stop, and when, so that a change
you did not make shows up where you were listening; if the old topic cannot be reached the
command warns and changes anyway. The running broker picks the change up within 15 seconds;
no restart (a restart would close every bucket). The change is audited with the host only.

### 3. Subscribe on the phone

1. Install the ntfy app: Android on
   [Google Play](https://play.google.com/store/apps/details?id=io.heckel.ntfy) or
   [F-Droid](https://f-droid.org/en/packages/io.heckel.ntfy/), iPhone and iPad on the
   [App Store](https://apps.apple.com/us/app/ntfy/id1625396347) (ntfy's own guide:
   <https://docs.ntfy.sh/subscribe/phone/>).
2. Tap **+** (Subscribe to topic), enter the topic name (the part after the last `/`). For
   your own server tick "Use another server" and enter its base URL; add the read-only user
   under Settings → Users if the topic is protected.
3. In Settings → Notifications on the approval page, click **Send a test to ntfy**: the phone
   should show "aqmas: test notification".

**Getting the topic from the page.** If you no longer have the topic URL at hand, Settings →
Notifications → ntfy → "Subscribe on your phone" → **Show the subscription…** shows it after
a passkey tap of its own (decision `decisions/261201-234500-03-ntfy-subscribe-reveal.md`):

- the **topic name** to type into the app, the **server** for "Use another server" (none for
  ntfy.sh, the app's default) and the whole **topic URL**;
- **Open in the ntfy app**, an `ntfy://HOST/TOPIC` link the Android app understands
  (`?secure=false` for a plain-http server; none when the server sits under a path, which such
  a link cannot carry). On iPhone, type the topic name in the app;
- **Open in the browser**, `https://HOST/TOPIC`, ntfy's web app on that topic.

Anyone with the topic name or either link can read every notice and send fake ones: the page
says so, and **Hide** forgets them (so does any reload of the settings, so a topic changed
meanwhile is never shown from the page's memory). The tap is like a Vault reveal: a
fresh tap, never part of an approval window or batch, signing a text that names the topic's
host; which topic it is for stays in the broker's challenge record, so a topic changed
between the challenge and the tap, on the same host too, is not shown. It opens no bucket. Each reveal is audited (`ntfy_reveal`, with the host only) and
announced on ntfy and to every enabled browser, with the address it came from: a reveal you
did not make shows up where you are listening. The URL is never logged.

### Phones subscribe at

The broker publishes to its topic URL, and by default the page tells phones to subscribe at
that same server. When the broker publishes to your own ntfy server over the LAN (say
`http://192.0.2.7:8080/aqmas-…`), a phone away from home cannot reach that address; it needs
the public name of the same server (`https://ntfy.example.com`). Settings → Notifications →
ntfy → **Phones subscribe at** holds that address (decision
`decisions/261202-142518-01-ntfy-subscribe-address.md`):

- **Set the address phones subscribe at…** (or **Change…**) takes the server's base URL: an
  http or https origin and, if the server sits under a path, that path; no topic, no user name
  or password, no query such as `auth=`, no fragment. The page writes it in its normal form
  (lower case, no default port, no trailing slash) and says at once what the broker would
  refuse; plain http is accepted with a warning (a phone off your network normally needs
  https, and over http the topic name crosses the network unencrypted). **Clear** goes back to
  the publish server; it is also on the card when ntfy is not set up but an address is still
  stored.
- It changes only with a **passkey tap** of its own, like showing the topic: an address you
  did not set could have you type the topic name into someone else's server. The signed text
  names the old address, the new one and the revision the change makes; a page that loaded an
  older revision is refused. Each change is audited (`ntfy_subscribe_at`, old and new) and
  announced on ntfy and to every enabled browser, with the address it came from.
- When it is set, the card says so, and says plainly when it is not the server the broker
  publishes to. **Show the subscription…** then uses it for the **server**, **Open in the
  ntfy app** (the same rules: none under a path, `?secure=false` for http) and **Open in the
  browser**; the topic name is the same, and the topic URL the broker publishes to is still
  listed, as "Broker publishes to".
- The broker keeps publishing where it did: this changes what the page tells phones, nothing
  else. Both addresses must lead to the same ntfy server; send a test to check. The address is
  not secret (it is a server, not the topic) and is stored in the broker's database (unsealed,
  like the topic of a sealed broker); an older broker ignores it.

**A topic URL with credentials.** When the URL carries the broker's publishing credentials
(ntfy's `auth` query parameter, or `user:password@`), the page shows the URL as it is but
leaves them out of the topic name and of both links, and says so: subscribe in the app with a
user that may read the topic (app Settings → Users), ideally a read-only one, not with the
broker's credentials.

On iOS, a self-hosted ntfy server delivers instantly only when it forwards to ntfy.sh for
Apple's push service (`upstream-base-url` in the server's configuration; see ntfy's docs).
On Android, allow the app to run in the background for timely alerts.

### The restart alert is separate

`aqmas-lock-alert.service` (SEAL-OPERATIONS.md, "Restart alert") tells you when a restart has
closed every bucket. It has its own topic URL and publish-only token in `/etc/aqmas-alert/`,
outside the broker's reach; this page does not show or change it.

## Apple alerts for the native app (optional)

A third channel, off unless the operator configures `[apns]` (setup, protocol and checks:
[MOBILE.md](../MOBILE.md); decision `decisions/261213-205557-01-apple-alerts.md`). The owner's
iPhone or iPad app signs in with the same Cloudflare Access identity and passkey as the web
page and registers its Apple device token with the broker; the broker sends one alert per
waiting request to each registered device. It does not replace Web Push or ntfy: each channel
works, and fails, on its own.

- **What it says:** a fixed line ("An approval is waiting.") and the request's id, nothing
  else: no host, kind, reason, path or value. Apple sees the id and the timing, as the ntfy
  server sees the card link. A tap opens the app, which fetches the live inbox; a request
  decided on the web meanwhile shows as no longer pending, and the app clears its alert.
- **Delivery:** the pending items are the queue. A loop started once the broker serves wakes
  on every new request, and every 15 s, and sends each pending request once to each device
  (`apple_sent`, kept until the request's expiry; `apns-expiration` is the same expiry, and the
  request id is the `apns-collapse-id`). Failures are retried while the request waits; a
  failure every send would meet (Apple not reached, the provider key refused, a rate limit, an
  outage) ends that round. The log names the HTTP status and Apple's reason, once per 10
  minutes. A token Apple refuses for good (410, `BadDeviceToken`, `DeviceTokenNotForTopic`) is
  removed, audited `apple_expired` and announced.
- **Devices:** registering a new device, and removing one, are audited (`apple_register`,
  `apple_remove`) and announced on ntfy and to every browser with where the change came from,
  as a tripwire like a new browser. A new token for a device already registered is audited
  (`apple_reregister`) only: the app proves it by its installation id, which the broker never
  shows. At most 16 devices; additions and removals share the browsers' 5 per 10 minutes.
  Signing out of the app does not unregister it: use **Stop alerts** in the app first.
- **The device list:** Settings → Notifications lists every registered iPhone and iPad below
  the browsers (only when `[apns]` is configured): its reference (`apple:ABC123`, the last six
  hex digits of its installation id, as the notices name it), its environment (production or
  sandbox; a device on a channel the broker no longer sends to is marked as getting no
  alerts), when it was registered and when its token last changed, and the address (and
  Cloudflare's country) it was registered from. Rows an earlier build stored show "not
  recorded" for these. The page cannot tell which device, if any, is the one in your hand,
  so no row is marked "this device". **Remove** works like a browser's Remove: the session
  and the usual POST guards, no passkey tap, the same 5 changes per 10 minutes; it deletes
  the registration and its delivery records, is audited `apple_remove` (detail
  `via=settings`) and announced on ntfy and to every browser with where it came from. The
  device gets no more alerts, not even for requests already waiting. Other devices and the
  browsers are untouched. If the app on it registers again, that is a new device: announced,
  counted and listed under a new id. So a device registered with a stolen session can be
  removed without having it; sign out everywhere as well (below), or it can come back.
- **The provider key** is a file outside the database (`[apns] key_file`), owned by aqmasd's
  user, mode 0600 or 0400; anything else stops the start. Device tokens, and where each
  device was registered from, are in the database, not sealed (BUCKETS.md §9).

## Sign out everywhere

Several notices end with "If this was not you, ... sign out everywhere (Settings)": a browser
or an Apple device added or removed, the ntfy topic shown, the address phones subscribe at
changed, Cloudflare set up, changed or removed. Each of these can be done, or begun, with a
web session, so a change you did not make means someone else holds one of your sessions (a
stolen cookie, a browser left signed in).

**Settings → Sessions → Sign out everywhere…** ends every session at once: every browser and
the app, the one you are using included, and every approval window. It asks once ("Yes, sign
out everywhere") and needs no passkey, because it only takes access away; if you are signed
out, sign in first (that is the passkey tap). Afterwards every device signs in again with a
passkey, which the holder of a stolen cookie does not have. It is audited (`logout_all`) and
announced on ntfy and to every enabled browser with where it came from, so a sign-out you did
not make shows up too (decision `decisions/261224-202043-01-sign-out-everywhere.md`).

It does not undo what the notice was about: remove the browser or device the notice names,
choose a new topic, or remove the Cloudflare item, as the notice says. Do that first, then
sign out everywhere, so the other session cannot put it back. A session lasts 8 hours at
most; the header's **Sign out** ends only the session of the browser you click it in.
