Superseded by 261130-120027-03-github-local-proxy.md (the restart residual it accepted does not exist with the proxy)

# GitHub tokens: a grant that mints one token per command, delivered only to the child

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), for the lead's and owner's review
- Status: proposed (design in `docs/GITHUB.md` §4)

An approval creates a grant (account, repositories, permissions, TTL, number of tokens), used
like an SSH login grant: later `aqmas gh` calls for a subset reuse it without a tap. Each command
gets its own installation token for exactly what it asked, minted by the broker on demand.
`aqmas gh PATH ... -- COMMAND` stays the command's parent (it does not exec it), gives it
`GH_TOKEN`/`GITHUB_TOKEN` and a git credential helper for `https://github.com` through
`GIT_CONFIG_*` (an empty helper first, so stored personal tokens are not used; SSH remotes
rewritten to HTTPS), revokes the token itself with `DELETE /installation/token` when the command
ends, and tells the broker. The broker keeps each token in memory only and revokes what is left
when the grant ends. No command or MCP tool prints or returns a token. The first mint of a grant
pins the repository IDs GitHub returned; every mint checks GitHub's answer is exactly what was
asked.

Why: one token per command keeps commands from revoking each other's tokens and makes command
end a revocation point; the host revokes directly because it holds the token and has egress,
which also works when the broker restarted and lost its copy. Tokens are not written anywhere,
so after a broker restart early revocation is lost and a token lives until its command ends or
GitHub's hour; accepted for phase 1 and shown in Security.

Proxy mode (token never leaves the bastion) is deferred to a later phase: it is the only way to
bind use to the host's address, since installation tokens are not address-bound, but it needs
git smart-HTTP, uploads, LFS and GraphQL handling.
