# Cloudflare from the web UI: choices made while building it

- Date: 2026-12-03
- Decided by: an AI agent (`cf-gui` workstream), building `261203-141315-01-cloudflare-from-the-web-ui.md`
- Status: built on branch `cf-gui`
- Builds on: `261203-141315-01-cloudflare-from-the-web-ui.md` (nothing in it is superseded)

1. **Nested values of the signed text are strings.** The token's facts, the account, the old
   token and the old and new configuration are canonical-JSON strings inside the v3 text (as
   `review` is, and as the Vault's `metadata` is), so the text stays one flat object that the
   page's `checkTap` compares byte for byte. Absent ones are `""` (no `old` before a setup, no
   `new` after a removal).
2. **Changing the account on the page is Remove, then Set up.** The broker accepts a
   `token-replace` with another account and a new configuration (a re-pin, API.md §5.8), but the
   page's Replace offers only a token of the configured account: choosing another account
   also means choosing its zones, tunnels and databases, which is exactly the setup. On a
   file-configured broker the account is the file's.
3. **A Look up is always a tap**, also while the bucket is open: one path, and a session
   without the passkey never lists the account with the stored token. It refreshes the stored
   token's facts (`cf_token`), which is how a token sealed at seal-import gets them.
4. **The runtime swap.** `cfState` holds an atomic pointer to an immutable runtime (the section,
   catalogue, proxy, minter); every request-time read goes through it. At start the runtime
   serves the loaded section itself (unchanged behaviour); a web change builds a new one from a
   copy. The proxy's in-memory state starts fresh at a swap.
5. **What a re-pin ends** is `organisations.Repin`'s own effects; the web adds the end of open
   approval windows whose rules name the set (audited `window_close`). `Repin` now takes any
   transaction (`organisations.Execer`) so it runs in the same transaction as the bucket and
   `cf_token` writes.
6. **Tests reach Cloudflare** through `Options.CloudflareBase` (Go) and
   `AQMASD_CLOUDFLARE_TEST_BASE` (binaries built with `-tags interop`), as GitHub's test base.
   The web configuration pins the base it was made with; a broker whose base differs does not
   use it (the review shows the difference).
7. **Expiry reminders** go out on ntfy, as GitHub's do; changes are announced on ntfy and Web
   Push (`ownerNotice`, which `settingsNotice` now uses).
8. **Coverage.** Go: the whole life cycle against the in-process fake Cloudflare (setup, a
   proxied call with the sealed token, configure ending the grant and a window, Replace keeping
   the grant, Look up, restart, remove, a file-configured broker, tampered pin, sentinel scan).
   Web: the canonical form, the template links, the expected texts, and the guided setup and item
   actions against the mock. Interop (`make interop-cf`): a web Replace of the sealed
   file-configured proxy parent through the page's own code, the grant continuing, and a Look up.
