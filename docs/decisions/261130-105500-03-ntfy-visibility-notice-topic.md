Superseded in part by `261201-234500-03-ntfy-subscribe-reveal.md` (item 1: the page may show the whole topic URL after a passkey tap of its own)

# ntfy: state on Settings, a test button, and `aqmasd notice-topic` for sealed brokers

- Date: 2026-11-30
- Decided by: a contributor (AI agent), implementing `261130-103833-02-notifications.md`
- Status: built on branch `ws/web-push`, not released

1. Settings → Notifications says whether ntfy is configured, the **host** of the topic URL and
   where it comes from (`[ntfy] topic_url` in the configuration, or the sealed store's
   `notice_channel`). The rest of the URL is never sent to the page: the topic name is the
   capability.
2. "Send a test to ntfy" publishes a fixed text synchronously and reports whether the server
   accepted it (session only, 5 s apart, audited `ntfy_test`).
3. **A sealed broker had no way to set or change its topic after sealing** (the configuration
   must not carry `ntfy.topic_url` once the manifest is pinned; the seal import copied it into
   `notice_channel`). New command `aqmasd notice-topic`, run as the service user on the
   bastion, reads the URL from **stdin** (never argv, which every local user can read) and
   writes `notice_channel`; an empty line clears it. It refuses on an unsealed broker (use the
   configuration there). The running broker re-reads `notice_channel` every sweep (15 s), so no
   restart is needed: a restart would close every bucket. Audited `notice_topic_set` /
   `notice_topic_clear` with the host only.
4. Setting the topic from the web page was not built: it would need a tapped canonical action
   for a value that redirects every alert, and the bastion command covers the rare change.
