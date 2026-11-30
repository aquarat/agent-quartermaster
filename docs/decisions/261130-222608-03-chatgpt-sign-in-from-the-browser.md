Superseded in part by `261130-225906-01-vetting-socket-activation-and-security-review.md` (the finish order: exchange, checks, save, then revoke the old sign-in; the sign-in address is pinned to OpenAI's)

# The ChatGPT sign-in happens on the Shadow votes page

- Date: 2026-11-30
- Decided by: the owner ("Setting up vetting should be entirely possible via the web UI"), design
  by an AI agent (lead)
- Status: built
- Supersedes in part: `261130-213846-01-openai-vetter-on-chatgpt-plan.md`, "Operator command"
  (now the fallback) and "Start-up" (a vetter not signed in at start is registered and starts
  working at its sign-in, without a restart)

**What**: the running vetting service starts and finishes the sign-in itself; the broker relays.

- Socket endpoints (broker → service only; the service still has no way to write to the broker):
  `POST /v1/chatgpt/start` → `{attempt, authorize_url, expires_at}`. The attempt's PKCE verifier,
  state and nonce stay in the service, in memory; at most four are open, each for 15 minutes.
  `POST /v1/chatgpt/finish {attempt, callback}` takes the address the owner's browser was sent
  to, checks it belongs to the attempt (if not, the attempt stays open for the right address),
  then — the attempt is spent from here — revokes the sign-in it replaces, exchanges the code,
  verifies the ID token, writes the token file under its lock and makes one test call, answering
  `{signed_in, account, test, test_ok, revoked, note}`. `POST /v1/chatgpt/signout` removes the
  tokens and revokes them. No token ever leaves the service.
- The callback address is `http://127.0.0.1:<random port>/auth/callback` where nothing listens:
  the owner's browser fails to load it and the owner copies it from the address bar (the same
  paste the terminal flow already used). The code in it is useless without the attempt's
  verifier, which never leaves the service.
- Broker routes behind the owner session: `POST /api/ui/vetting/chatgpt/start` (unsigned: it
  changes nothing). Finishing and signing out are **passkey-signed vetting actions**, because
  they add or remove a destination for request metadata: object `vetting`, actions `sign-in`
  (id `chatgpt`, params `{"attempt","callback_sha256"}`: the SHA-256 of the pasted address,
  which travels beside the signature in `decide` and must hash to the signed value) and
  `sign-out` (params `{}`). Audited as `vetting_chatgpt_start`, `vetting_chatgpt_sign_in`
  (with the account) and `vetting_chatgpt_sign_out`.
- **A plan vetter is registered whether or not it is signed in**; while it is not (or its sign-in
  was refused) it is not called at all — no queued calls, no rows, replays refused — and the
  health lists it as unavailable ("not signed in to ChatGPT"). A sign-in is picked up from the
  token file at the next request.
- The page: a "OpenAI on your ChatGPT plan" panel with the state (account, renewal problems), a
  "Sign in with ChatGPT…" flow (open the address in a new tab, paste the address the browser
  landed on, check what the passkey signs, confirm) and "Sign out…".
- `aqmasd vet chatgpt-login|status|logout` stay as the terminal fallback.

**Accepted:** the authorization code passes through the broker in clear (bound by the owner's
signature to the attempt); it cannot be used without the service's PKCE verifier. A compromised
broker could still complete an attempt with an authorization code of another account obtained
through the same attempt's address; the page shows the signed-in account afterwards, and the
broker already has every request's metadata (SETUP.md, "What a signature does not prove").
