# The owner's page is refused a configuration file that holds the notification topic

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of an independent security review of
  0.27.0
- Status: built on branch `fix/web-session`, not released
- Builds on: `261206-150000-01-config-proposals.md` (item 6), `261201-234500-03-ntfy-subscribe-reveal.md`
  (item 3)
- Changes: `docs/API.md` "Configuration proposals", `docs/NOTIFICATIONS.md` "Give it to the
  broker"

**The problem.** `GET /api/ui/config/file` gives the page the configuration file, so a
proposal's card can show the difference against it. It needs only a session. An unsealed
broker keeps `[ntfy] topic_url` in that file, and the topic URL is a capability (whoever has
it reads every notice and can send fake ones; it may carry a publishing token). Decision
`261201-234500-03` shows it to the page only after a passkey tap of its own, audited and
announced; decision `261206-150000-01` item 6 says such a file "is neither handed out nor
proposed against". The agent route (`GET /v2/config`) followed that; the owner's route
returned the raw file, unaudited.

**Decision.**

1. **The owner's route refuses what the agent's route refuses**, through the same function
   and with the same 409 and words: a file that holds the topic URL, and a file that does not
   parse (it cannot be checked for the topic). Nothing of the file is in the answer.
2. **Refusal, not redaction.** The page uses the route for one thing: the difference between
   the file and a proposal, shown only when the file's SHA-256 is the proposal's signed
   `old_sha256`. No proposal can be made against a file with the topic (the broker refuses to
   hand it to the host and to queue a proposal against it), so a redacted text could never be
   the base of a card; its digest would not be the file's, and the page would have to treat
   it as changed. A proposal that was queued before the owner put a topic into the file by
   hand was already unapprovable (the file changed); its card now says that the difference
   cannot be shown, and why. Redacting TOML by text is also the kind of code that fails open.
3. **No tap-gated variant.** A sealed broker never has the topic in the file, and an unsealed
   one cannot use proposals while it does, so there is nothing a tap would unlock here. The
   topic itself stays behind its own reveal.
4. **The read is audited**: `config_file_read`, object `config`, detail `sha256=… passkey=…`
   (the file's digest and the passkey row of the session), once per session and version of
   the file. The page asks again whenever it draws the card; a row per request would let a
   session fill the log. The memory of what was recorded is in the process (at most 256
   entries, then it starts again), so a restart records a read once more.
5. **What is still readable with a session:** the rest of the configuration (targets,
   `[ttl]`, Cloudflare zone names, `[access]`, `[updates]`), as the page's other views show
   most of it already. None of it is a credential: token values are in files or the sealed
   store, never in the configuration.

**Compatibility.** The answer's shape is unchanged. A file the route used to return and now
refuses answers 409 `conflict`; a file that cannot be read answers 409 where it answered 500.
No schema or configuration change.

**Tests.** `TestOwnerConfigFileWithholdsTopic` (`internal/server/configproposal_test.go`).
