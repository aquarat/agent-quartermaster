Superseded in part by `261130-150000-01-mcp-ssh-exec-deprecated.md` (the MCP tool list:
`aqmas_ssh_exec` is kept, deprecated).

# Release 0.12.0: the GitHub proxy next to exec, Web Push and shadow vetting

- Date: 2026-11-30
- Decided by: a contributor (AI agent), integrating `ws/github` (702bba4) on `release/0.12.0`
  after the five other branches
- Status: built on branch `release/0.12.0`

**MCP tools.** `aqmas_exec` replaces `aqmas_ssh_exec` (`261130-125300-01-exec-owner-answers.md`),
so `ws/github`'s edit of the `aqmas_ssh_exec` description is dropped with that tool;
`aqmas_with_github` is added. The list is `aqmas_guide`, `aqmas_status`,
`aqmas_list_credentials`, `aqmas_list_targets`, `aqmas_run`, `aqmas_sign`, `aqmas_with_ssh_key`,
`aqmas_store_env`, `aqmas_with_github`, `aqmas_exec`, in the server, its tests, the interop
check, AGENTS.md and API.md. AGENTS.md's kinds table lists both `github` and `aqmas exec`.

**Web Push.** A pending GitHub grant request goes through `announce` (ntfy as before, and a
Web Push snapshot) with push kind `github` ("GitHub access"), and the snapshot counts pending
`gh_requests` rows. The push names no repository (`TestPushForGitHub`; `TestPushForExec` is the
same check for exec). The proxy's notices after a push, a merge or a pull-request approval stay
ntfy-only: they report something done, not something waiting, like the other decision notices.

**Agent listener on HTTP/1.1 only** (`261130-173000-01-github-third-check.md`): nothing else
needs HTTP/2 there. Web Push is served on the web listener, the vetting service is HTTP/1.1 on
its own Unix socket, the exec helper is reached over SSH, and the CLI never negotiated HTTP/2.

**Schema.** `github_items` and `gh_requests` are created idempotently beside the numbered
ladder, as the other branches' tables; `PRAGMA user_version` is unchanged. The tokens are a
`signer_keys` row of scheme `github-pat` (`261130-134500-02-github-token-storage.md`); no other
branch adds a signer scheme.

**Interop.** `run.sh` starts the vetting service, then fakegh, then the broker, and keeps the
broker's PID in `BROKER_PID` (the cut-over restarts it by that); `env_scenario` runs the exec
scenario and then the GitHub scenario.

**Shadow vetting of GitHub is not wired (follow-up).** The vetting design names a `github`
request kind "once it exists" (`docs/LLM-VETTING.md` §3, `vetapi.KindGitHub`) but defines no
fields for it, and per-call vetting of proxied GitHub calls appears only as a later idea in
`docs/research/LLM-VETTING.md` §3. Repository names would need a withholding group of their own
(none of the existing groups covers them, and adding one changes the signed vetting settings),
and a per-call input would need an allow-list of request-body fields like `cfproxy.vetAllow`.
Both are design work for the owner and the vetting workstream, not integration; until then no
GitHub request or call is sent to the vetters.
