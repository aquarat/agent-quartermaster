Superseded in part by `261130-222608-03-chatgpt-sign-in-from-the-browser.md` (the sign-in runs on the Shadow votes page; a vetter not signed in at start needs no restart) and amended by `261130-222608-01-chatgpt-vetter-review-fixes.md` (refresh, revocation, sign-out)

# The OpenAI vetter may run on the owner's ChatGPT plan ("Sign in with ChatGPT")

- Date: 2026-11-30
- Decided by: the owner ("Please give aqmas its own ChatGPT sign-in and token"), design by an AI
  agent (lead)
- Status: built
- Supersedes in part: `261130-124950-01-llm-vetting-confirmations.md` item 7 ("API keys, not
  subscription clients") for the OpenAI vetter. API keys stay the default and the Anthropic
  vetter is unchanged.

**What**: `[openai] auth = "chatgpt"` makes the OpenAI vetter authenticate with an access token
from the owner's ChatGPT account instead of an API key. The calls are the same Responses API
calls to `https://api.openai.com/v1/responses` (same body, same logging, same replay); they count
against the plan's usage limits instead of API credit, so they are logged at cost 0 with price
version `chatgpt-plan` and the parameter `auth: chatgpt` in each call's `params_json`. Nothing
changes for the broker, the scopes or the vetter's name.

**The sign-in** is OpenAI's "Sign in with ChatGPT" for third-party agents, the protocol OpenCode's
current ChatGPT sign-in uses: an authorization-code flow with PKCE, nonce and state at
`auth.openai.com/api/accounts/authorize`, requesting `chatgpt.tokens.use.direct` for the resource
`https://api.openai.com/v1`. A first sign-in registers a client of the owner's own
(`dynamic_agent_client`, with an agent name hint); OpenAI returns the issued client ID on the
callback and later sign-ins and refreshes use it. The ID token is verified (RS256 against the
issuer's JWKS; issuer, audience, expiry, nonce, subject). A sign-in without the token-sharing
scope is refused.

- **aqmas has its own sign-in**, separate from the one the site's OpenCode hub holds (the owner
  chose this over borrowing the hub's). Refresh tokens rotate, so two programs can never share
  one; a separate client also lets the owner revoke one without the other.
- **Operator command, run once on the bastion as the service's user**:
  `sudo -u aqmas-vet aqmasd vet chatgpt-login`. The bastion is headless, so the command prints the
  authorization URL and takes the redirected `http://127.0.0.1:<port>/auth/callback?...` address
  back by paste (it also listens on that loopback port, for a browser on the same machine). It
  then makes one real test call with the configured model and the verdict schema and reports
  whether the plan accepted it, because whether token sharing accepts every parameter the vetter
  sends (`text.format` with a strict schema, `reasoning.effort`, `max_output_tokens`,
  `store: false`) could not be tested without the owner's account. `chatgpt-status` and
  `chatgpt-logout` (revokes the refresh token at OpenAI, then removes the file) complete it.
  The commands refuse to run as root, so the file always belongs to the service.
- **Storage**: `/var/lib/aqmas-vet/chatgpt.json` (0600, the service's state directory, which is
  outside the bastion's backups), not a root-owned `LoadCredential=` file like the API keys: the
  service must rewrite it on every refresh. A token directory writable by others is refused.
  Every refresh and every write takes an exclusive `flock` on `chatgpt.json.lock`, and the service
  re-reads the file under that lock before refreshing, so a new sign-in written meanwhile is used
  instead of being overwritten with tokens of the old one.
- **Refresh**: before a call whose access token has under five minutes left; and once after an
  HTTP 401 (the call is retried once after refreshing: a 401 was not processed, so the retry
  cannot double a call). A refresh refused with `invalid_grant` makes the call a row with outcome
  `http`, HTTP status 0 and the text "ChatGPT sign-in expired or was revoked: run `aqmasd vet
  chatgpt-login` again"; nothing is sent to the API without a token, and such a row is not retried.
- **Start-up**: a vetter configured for the plan but not signed in when the service starts is not
  called (like a missing API key) and the health says why; a later sign-in then needs one restart.
  A re-sign-in while running is picked up from the file without a restart.
- **Visible**: the vetting health gains `auth` (per running cloud vetter: `key` or `chatgpt`),
  `unavailable` (configured vetters that are not called, and why) and `chatgpt` (signed in or not,
  when, access-token expiry, last refresh, error; never a token). The Shadow votes page shows a
  Credential column, shows the plan instead of dollars for OpenAI spending, and carries the setup
  steps for the Anthropic key, the ChatGPT sign-in, an OpenAI key and the local model, opened by
  itself while a configured vetter lacks its credential (the owner asked for these steps to be in
  the UI).

**Accepted**:
- An undocumented-for-us interface: if OpenAI changes the sign-in or token sharing, the OpenAI
  votes fail visibly (shadow data only) until aqmas follows; the API-key mode remains.
- Data handling may follow the owner's ChatGPT account's data controls rather than the API's;
  the setup steps tell the owner where to check the training setting.
- The plan's usage limits are shared with the owner's other use of the plan; when they are
  reached the OpenAI votes are recorded as errors until the limit resets.
- The token file is a live credential readable by the `aqmas-vet` user. A compromise of that user
  could already spend the API keys; with the plan it can spend the plan's limits instead.
