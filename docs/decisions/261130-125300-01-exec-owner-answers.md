Superseded in part by `261130-150000-01-mcp-ssh-exec-deprecated.md` (item 1: `aqmas_ssh_exec`
stays in 0.12.0, deprecated, next to `aqmas_exec`).

# Exec: the owner's answers to the design questions

- Date: 2026-11-30
- Decided by: the owner (items 1-4), relayed by the lead; items 5-9 are the lead's defaults,
  to which the owner did not object
- Status: to build on `ws/exec-kind`

1. **MCP**: `aqmas_ssh_exec` is replaced by `aqmas_exec`; MCP agents never receive a login
   certificate. `aqmas ssh HOST -- CMD` on the CLI stays a login for now.
2. **High tier** (login user root, high-risk target, shell or interpreter, sudo-like commands):
   allowed, with a red card and an individual tap every time; never by template, approval
   window, batch or standing rule.
3. **Replay and stdin: build the target helper first.** The helper is the aqmas CLI itself
   (`aqmas exec-helper`), run by the certificate's forced command on the target. It verifies a
   broker-signed exec ticket, enforces single use, supports stdin when the ticket allows it and
   runs the argv without a shell. Targets without the helper are refused. See
   `261130-125300-02-exec-helper.md`.
4. An existing SSH standing rule ("don't ask again") for the same host, target and login user
   also approves ordinary-tier exec requests.
5. `--env` stays: public values, signed, shown on the card, never part of a template.
6. Template parameter types `enum`, `int`, `name`, `path` are enough for v1.
7. Templates are per organisation, with explicit target lists.
8. Default caps: 60 template approvals per template per host per hour, 120 per host per hour.
9. Exec only on brokers that have cut over to organisations, and only for OpenSSH targets.

Supersedes in part: `261130-124500-02-exec-encoding.md` (replaced by the helper) and
`261130-124500-06-exec-clients.md` (the MCP question is decided).
