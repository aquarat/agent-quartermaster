# ntfy: subscribe guidance on the page, and the topic URL shown after a passkey tap

- Date: 2026-12-01
- Decided by: a contributor (AI agent), from the owner's brief ("subscription links and
  guidance in the web UI")
- Status: built on branch `env-deliverability`, not released (documented as 0.15.0)
- Replaces: item 1 of `261130-105500-03-ntfy-visibility-notice-topic.md` in part: the rest of
  the topic URL was never sent to the page. It still is not, except after this tap.

**The problem.** Settings → Notifications said little about ntfy: setup and subscribing were
only in NOTIFICATIONS.md, and an owner who no longer had the topic URL at hand could not get
it from the page (it is the capability, so the page only ever saw its host).

**Decision.**

1. **Not configured:** the card says what ntfy is, links the apps (Google Play, F-Droid, App
   Store; the URLs from docs.ntfy.sh "Subscribe from your phone"), says how to choose a long
   random topic (`openssl rand -hex 16`, never reused, a publish-only user on an own server),
   where it is configured (`[ntfy] topic_url` unsealed, `aqmasd notice-topic` sealed) and links
   NOTIFICATIONS.md (the public repository's copy: the broker serves no documentation) and
   ntfy's guide.
2. **Configured:** a "Subscribe on your phone" section with the same app links and steps, and
   **Show the subscription…**: the topic URL after a **passkey tap of its own**, then the
   topic name to type, the server for "Use another server", an `ntfy://HOST/TOPIC` link
   (Android; `?secure=false` for http; none when the server is under a path) and the web link
   `https://HOST/TOPIC`, with "anyone with this link can read the notices" said plainly.
   **Hide** forgets it; it lives only in the page's memory.
3. **Why a tap, and not the session alone.** The topic is a capability like a Vault value: who
   has it reads every notice (hosts, paths, Refs, what was approved) and can send fake ones
   to the owner's phone, which is how phishing an approval would start. The Vault's pattern
   is the consistent one: a fresh tap that signs a text naming what is revealed (here the
   topic's host), never under an approval window or batch, audited by name only. Unlike a
   Vault reveal it opens no bucket (the topic is not sealed, BUCKETS.md §9) and needs no
   browser key: the answer goes to the session over TLS with `no-store`, as the configuration
   review's answer does. Showing it with the session alone (like Web Push subscribe, decision
   `261130-105500-02`) was rejected: a browser subscription reveals nothing the page does not,
   the topic does.
4. **Tripwire.** Each reveal is announced on ntfy and to every enabled browser with the
   client address and time (like a browser added, `261130-120000-01`), and audited
   `ntfy_reveal` with the host and passkey row. The URL is never logged, audited or put in a
   notice; a test checks the logs.
5. **Credentials in the URL** (ntfy's `auth` query parameter, or `user:password@`): they are
   the broker's, ideally publish-only. The page shows the whole URL (the owner asked for it)
   but never puts them into the topic name or either link, and says that the app should
   subscribe with a user that may read the topic, ideally a read-only one. An app link with
   the broker's credentials in it would hand them to whatever opens the link.
6. **No QR code:** it would need a library, and the release web build takes no new runtime
   dependency; a QR code would also be one more way to put the capability on a screen that
   others see. The deep link and the topic name cover a phone that shows the page and one
   that does not.
7. **Both broker modes.** On a sealed broker the signed text carries the installation and
   epoch and the signer must be the owner (`takeReview`); before organisations every passkey
   is the owner's and the tap is verified alone (the configuration review is not offered
   there, so its helper could not be reused as it is).
