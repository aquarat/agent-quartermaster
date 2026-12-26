# Sign out everywhere: one request ends every web session, with a session alone

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of an independent security review of
  0.27.0. Whether it needs a passkey tap is the owner's choice: it awaits the owner's
  confirmation
- Status: built on branch `fix/web-session`, not released
- Changes: `docs/API.md` section 2, `docs/NOTIFICATIONS.md` "Sign out everywhere",
  `docs/DESIGN.md` "Several passkeys"

**The problem.** Eight tripwire notices (a browser or an Apple device added or removed, the
ntfy topic shown, the address phones subscribe at changed, Cloudflare set up, changed or
removed) and NOTIFICATIONS.md told the owner to "sign out everywhere". Nothing did that.
`POST /api/ui/logout` ends the calling session; the others ended only at their 8 hours, or
when the passkey they signed in with was removed (which needs a second passkey and is not
what the notice says). A session in someone else's hands could put back what the owner had
just removed.

**Decision.**

1. **`POST /api/ui/logout/all`** ends every row of `web_sessions`, the calling one included,
   and with them every approval window, everything a session staged for the Vault and the
   sessions' env drafts (the same things `logout` ends for one session). Answer
   `{ok, sessions}`, the session cookie cleared.
2. **A session is enough; no passkey tap.** The route only takes access away: the worst a
   stolen session does with it is make every device sign in again, which is a nuisance, is
   audited and announced (item 4), and ends the stolen session too. A tap would add nothing
   for the owner it protects: an owner who is signed out gets a session by signing in, which
   is already a passkey tap, and one who is signed in should not need a second prompt in the
   one moment that calls for speed. The other routes that only take access away (ending an
   automatic approval, a fleet upgrade, a tree rule, a window) are session-only for the same
   reason. Rejected: a signed canonical action (a new text for the page, the app and the
   vectors, and on a sealed broker a review bound to the epoch, for an action that grants
   nothing).
3. **Every session, not "the others".** The calling session ends too. Keeping it would leave
   the owner unsure which session survived when two devices press the button, and a stolen
   session that called first would survive its own alarm.
4. **Audited and announced.** Audit `logout_all`, object the passkey of the calling session,
   detail `sessions=N`. A notice on ntfy and to every enabled browser says it happened, where
   from, and how many sessions ended, so a use the owner did not make shows.
5. **What it does not do.** It closes no bucket (that is Close all, a signed action), removes
   no passkey, browser, device, grant or rule, and does not sign anything out of Cloudflare
   Access. The notices keep naming the specific thing to remove; the documents say to do that
   first and then sign out everywhere.
6. **Where.** Settings → Sessions, a button with one inline question against a stray tap (as
   "Stop all vetting…": an unsigned control gets a question, decision `261130-233338-01`).
   The notices say "sign out everywhere (Settings)". The route is allowed wherever `logout`
   is (the personal cutover and seal staging fences).
7. **Not built:** a list of sessions with per-session Remove (the table holds no label,
   address or last use, so the list would say nothing an owner could act on); ending a
   passkey's older sessions at each sign-in (it would sign a second device out whenever the
   first signs in); an `aqmasd` command on the bastion (windows live in the running broker's
   memory, so a command writing the database alone would leave them).

**Compatibility.** A new route; no existing answer changes. No schema or configuration
change. Sessions are not ended by the upgrade itself.

**Tests.** `TestSignOutEverywhere`, `TestSignOutEverywhereEndsWindows`
(`internal/server/websession_test.go`); `web/test/sessions.dom.test.ts`.
