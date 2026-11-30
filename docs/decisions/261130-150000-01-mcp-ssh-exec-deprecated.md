# MCP: keep `aqmas_ssh_exec` in 0.12.0, deprecated, next to `aqmas_exec`

- Date: 2026-11-30
- Decided by: the owner (relayed by the lead); built by a contributor (AI agent)
- Status: built on branch `release/0.12.0`
- Supersedes in part: `261130-125300-01-exec-owner-answers.md` item 1 ("`aqmas_ssh_exec` is
  replaced by `aqmas_exec`")

Both MCP tools ship in 0.12.0. `aqmas_ssh_exec` (a login certificate and the remote login
shell, as before 0.12.0) stays for targets that do not have the exec helper yet; its
description, the guide (AGENTS.md), API.md and the README mark it deprecated. It will be
removed in a later release, once targets have the helper.

For a target that offers exec, `aqmas_ssh_exec` refuses (a usage error naming `aqmas_exec`), so
wherever the helper exists MCP agents still never receive a login certificate. How it knows:
`GET /v1/ssh-target` answers `exec: true` for a target with `exec_helper` on a cut-over broker
(additive field). The tool asks the broker every time: when the broker cannot be reached it
refuses instead of reusing a cached certificate, since it cannot tell whether the target offers
exec. `aqmas ssh` on the CLI is unchanged.

Tests: `TestSSHRefuseExecTarget` (client), `TestResolveTargetSaysExec` (server), the tool list
in `TestMCPServer` and the interop MCP session.
