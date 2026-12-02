# ntfy: the address phones subscribe at, set apart from the publish URL

- Date: 2026-12-02
- Decided by: the owner (the brief: the page tells phones to subscribe at the broker's LAN
  address, which a phone off home Wi-Fi cannot reach; add an optional "Subscribe at" setting,
  changed only with a passkey tap); design details by an AI agent
- Status: built on branch `ntfy-subscribe`, not released (documented as 0.16.0)
- Amends: `261201-234500-03-ntfy-subscribe-reveal.md` (item 2: the server and the links of the
  revealed subscription); nothing superseded

**The problem.** The broker has one ntfy address, the topic URL it publishes to (`[ntfy]
topic_url`, or `aqmasd notice-topic` on a sealed broker), and everything the page says about
subscribing is derived from it. A broker that publishes to a self-hosted ntfy over the LAN
(`http://192.0.2.7:8080/TOPIC`) therefore told the owner to subscribe at a LAN address. The
public name of the same server (`https://ntfy.example.com`) is what a phone needs.

**Decision.**

1. **An optional owner setting, "Phones subscribe at"**: an ntfy server base URL (an http or
   https origin and an optional path prefix), separate from the publish URL. The broker keeps
   publishing to its topic URL unchanged; Web Push and the reveal are not changed. Empty means
   not set, and the page behaves exactly as before.
2. **One rule, on the broker** (`normalSubscribeAddress`): printable ASCII, at most 256
   characters, http or https, no user name or password, no query (no `auth=`), no fragment, a
   valid host name or IPv6 literal, a port 1-65535, path segments of `A-Za-z0-9._~-`. A host
   that a browser would read as another one is refused, so that the signed text and the page's
   links always name the same server: a numeric host that is not dotted IPv4 (`0x7f.1`,
   `2130706433`, which browsers read as `127.0.0.1`) and an IPv4-mapped IPv6 address
   (`[::ffff:1.2.3.4]`, which browsers rewrite as `[::ffff:102:304]`). It must
   be sent in normal form (scheme and host in lower case, no default port, no trailing slash);
   anything else is 400, naming the normal form. The page mirrors the rule
   (`subscribeAddress`) only to say so at once, and normalises before sending. Plain http is
   accepted and the page warns: a phone away from the LAN normally needs https, and over http
   the topic name crosses the network unencrypted.
3. **A passkey tap to change it, and to clear it.** The address decides where the owner types
   the secret topic name; a hostile change would steer it into an attacker's server. So a
   session alone cannot change it (unlike Web Push subscribe, decision `261130-105500-02`).
   The closest precedent is the ntfy reveal, a v3 review of the `notifications` object that
   works on both broker modes, so the change is one too:
   `{"v":3,"object":"notifications","action":"ntfy-subscribe-at","id":"ntfy","old":OLD,
   "new":NEW,"revision":N,"issued_at","nonce"}`, plus `installation` and `epoch` on a sealed
   broker. `old` and `revision` (the revision the change makes) are the compare-and-swap of
   the organisation-request settings (`org_request_settings`, decision `261201-141827-01`):
   the page sends the address and revision it shows, the challenge is refused (409) when the
   broker has another, and the finish applies only over exactly `old` at `revision - 1` (409
   otherwise). The page checks the text against what it shows before offering the tap. The
   challenge is single use; a reveal's tap cannot change the address and a change's tap
   reveals nothing (each finish checks its own action and the record's object ID). Before
   organisations every passkey is the owner's; with them the signer must be the owner
   (`takeReview`), as for the reveal. It is never part of a window or batch. Clearing is the
   same flow with `new` = `""`.
   The organisation-request settings' own mechanism (a v2 catalogue signature with an
   `owner_id` plan) was not reused: it exists only with organisations, and notifications are
   configured before them too.
4. **Stored** in the database, table `ntfy_subscribe` (one row, `revision` and `address`),
   created by the first change; clearing keeps the row with an empty address so the revision
   only grows. Not sealed, like `notice_channel`: it is a server address, not a secret, and
   the page shows it in `GET /api/ui/notifications` (`ntfy.subscribe_at`,
   `ntfy.subscribe_revision`). An older broker ignores the table.
5. **Audited and announced.** Audit `ntfy_subscribe_at`, object `ntfy`, detail `old=… new=…
   revision=… passkey=… nonce=…` (`none` for empty). Every change is announced on ntfy and to
   every enabled browser (`settingsNotice`) with the client address and time, saying not to
   type the topic name into that server if the change was not the owner's. The notice goes to
   the topic the broker publishes to, which the setting does not touch.
6. **Setting needs a topic** (409 without one), so the card offers it only when ntfy is
   configured; clearing works without one, and the "not set up" card shows a stored address
   with **Clear**.
   A challenge does not outlive a seal: activation deletes every pending challenge in its
   transaction, a sealed broker deletes them at every start, and they expire after two
   minutes. A broker without organisations is never sealed (sealing needs them).
7. **What the page shows.** On the ntfy card, under "Phones subscribe at": the address with
   **Change…** and **Clear**, or, when unset, why one would set it (the broker may publish
   over the LAN; phones need the public name of the same server) and **Set the address phones
   subscribe at…**. When its host differs from the topic's host the card says so plainly (the
   page knows only the topic's host, so it compares host names). When set, the revealed
   subscription uses it for **Server**, the `ntfy://` deep link (the existing rule: none under
   a path prefix, `?secure=false` for http) and **Open in the browser**; the topic name is the
   publish URL's; the publish topic URL is still listed, labelled "Broker publishes to"; the
   credentials warning stays about the publish URL. The phone steps name the address for
   "Use another server".
8. **Not doing:** checking that the address reaches the same ntfy server (the broker would
   have to subscribe or publish through it, and the owner can send a test); a CLI or MCP
   command (the page is where the owner subscribes).
