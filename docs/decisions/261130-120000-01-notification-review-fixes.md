# Notifications after review: tripwires, re-registration, snapshots, limits

- Date: 2026-11-30
- Decided by: a contributor (AI agent), on an independent review of `ws/web-push`
- Status: built on branch `ws/web-push`, not released. Amends
  `261130-105500-01-web-push-broker.md` (§3, §6, §7), `-02-push-subscribe-no-tap.md` and
  `-03-ntfy-visibility-notice-topic.md` (§3).

1. **Tripwire on every channel.** A browser added or removed is announced on ntfy **and** by
   Web Push to every other enabled browser (tag `aqmas-notice`, opens Settings), with what the
   attacker cannot choose: the client address and country as the broker sees them
   (Cloudflare's `Cf-Connecting-Ip` / `Cf-Ipcountry` behind the tunnel, else the TCP peer) and
   the time in UTC. A browser whose push service answered 404/410 is announced the same way
   ("stopped receiving notifications").
2. **A re-registration is not a new browser and is not announced.** It is either the same
   endpoint again (keys and label refreshed) or a new endpoint whose request names the old one
   in `replaces` (the browser rotated its subscription: `pushsubscriptionchange`, or the page
   noticing the change). The entry keeps its id and label. Only the endpoint URL proves it,
   and the page never receives another browser's endpoint (only its SHA-256), so a stolen
   session cannot pass a new browser off as a known one. A `replaces` that names no known
   endpoint is a new browser, announced.
3. **Every push is a snapshot** of everything waiting: `total` and the newest four items. The
   service worker shows it as it is (no merging), so a notification never under-counts after
   the browser was offline or a notification was swiped away. `Topic: aqmas-pending` stays:
   an undelivered older snapshot is rightly replaced by a newer one. A snapshot that finds
   nothing waiting any more is not sent.
4. **Limits.** At most 5 browser additions or removals per 10 minutes (each causes an ntfy
   notice, and ntfy's rate limit is shared with the synchronous root-on-the-bastion alert);
   re-registrations do not count. One test push per 5 s for all browsers together, so adding
   and removing browsers cannot get around it; one ntfy test per 5 s.
5. **`aqmasd notice-topic`** prompts, reads the URL without echo on a terminal, accepts https
   only, refuses empty input (turning ntfy off is the explicit `--clear`), and first tells the
   **old** topic that notices move or stop (with the new host and the time); if the old topic
   cannot be reached the change still happens and the command warns.
6. **No Web Push in migration-required mode**, like seal staging, cutover and recovery.
7. The VAPID `aud` is the RFC 6454 origin of the endpoint (default port dropped). The address
   filter also refuses `::/96`, `fec0::/10`, `100::/64` and Teredo `2001::/32`; the push
   client resolves names itself and dials only public addresses, and never follows a redirect
   whatever client it is given.
8. The page closes request notifications only when the Approvals page is visible **and**
   focused.
