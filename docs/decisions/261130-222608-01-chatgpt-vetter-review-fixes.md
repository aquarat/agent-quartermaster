Superseded in part by `261130-225906-01-vetting-socket-activation-and-security-review.md` (a new sign-in revokes the one it replaces only after it is saved; an unsaved refresh is revoked too)

# Fixes to the ChatGPT-plan vetter after its independent review

- Date: 2026-11-30
- Decided by: an AI agent (lead), from an independent review of commit `6222093`
- Status: built
- Amends: `261130-213846-01-openai-vetter-on-chatgpt-plan.md` (refresh, revocation, sign-out and
  start-up behaviour below; the start-up rule is replaced by
  `261130-222608-03-chatgpt-sign-in-from-the-browser.md`)

**Refresh and the token file.**
- The access token is obtained *before* a call's own deadline starts, and a refresh runs detached
  from the caller's context with its own 30 s bound. A deadline can no longer cut a rotation after
  OpenAI rotated the refresh token but before the answer was read, and a worker that waited for
  another worker's refresh does not start its call with no time left.
- Refreshes are serialised inside the service (one at a time) and with every other program (the
  file lock). Under the lock the file is always re-read, whatever its time and size: a sign-in
  written meanwhile is adopted, never refreshed over.
- A refresh whose new tokens cannot be written keeps them in memory (the old refresh token is
  spent at OpenAI), uses them, logs the failure loudly, shows it in the health, and retries the
  save at every later access while the file still holds the sign-in it replaced.
- A refresh refused with `invalid_grant` marks the sign-in dead: the health says signed out with
  the reason, and the vetter is not called (no rows, no refresh attempts) until the file holds
  another sign-in. Before this, the health said "signed in" while every call failed.
- A 401 invalidates the access token only while it is still the current one (a 401 for a token
  another worker already replaced changes nothing), and a 401 or 429 carrying one of OpenCode's
  non-retryable token-sharing codes (`subscription_sharing_usage_limit_exceeded`, ...,
  `chatpass_v2_invalid_authorization_context`) is final: no refresh, no retry. The plan's retry is
  never dropped by an OpenAI money cap (its calls cost 0).

**Health.** `disabled` (vetters switched off in the configuration) is separate from `unavailable`
(a credential is missing), so a deliberately disabled vetter no longer opens the setup on every
visit. The sign-in shows its account (the ID token's email) and the last renewal problem.

**Sign-in, sign-out.**
- A new sign-in revokes the refresh token it replaces, under the file lock and *before* exchanging
  the new code: if OpenAI revokes per client rather than per grant, the next sign-in still works.
- A sign-out removes the tokens under the lock but keeps the client and host IDs (so the next
  sign-in reuses the client OpenAI issued instead of registering another), and revokes outside the
  lock, so the service's workers never wait for OpenAI. If the revocation fails the owner is told
  to remove "aqmas vetting" under ChatGPT → Settings → Connected apps.
- The loopback callback answers only its own attempt (a refusal without the attempt's state can no
  longer end a sign-in); a pasted address of another attempt is asked for again instead of ending
  it; an over-long pasted line ends the login with a message instead of a 15-minute wait.
- `auth = "chatgpt"` requires `base_url = "https://api.openai.com"` (unless
  `allow_insecure_base_url`, for tests): the plan's token is sent nowhere else.

**Replays on the plan** cost nothing in money, so `max_cost_usd` cannot stop them: a replay on the
plan is limited to 500 calls (inputs × prompts × repeat), refused before anything is stored, and
its run snapshot records `auth: chatgpt` instead of a price.

**Accepted:** a sign-in that keeps failing to save is held only in the service's memory; a restart
then loses it (the owner signs in again). The non-retryable codes are matched in the body as
OpenCode does; a new code OpenAI adds is retried once.
