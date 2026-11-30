Superseded by 261130-134500-03-github-capabilities.md

# GitHub approvals and limits with the owner's answers

- Date: 2026-11-30
- Decided by: the owner's answers (relayed by the lead) applied by an AI agent
- Status: proposed (design in `docs/GITHUB.md` §2)
- Replaces: `261130-104617-04-github-approval-rules.md`

Every request is an individual passkey tap over a v3 Vault canonical (`github-approve`,
`github-deny`) signing the requested and approved repositories and level, the TTL and the
standing choice; the owner may narrow, never widen. No policy-auto; no batches or windows.
"Don't ask again" for any non-high-risk request, up to the item's limit, which is off until the
owner sets it. High risk (`actions`, `workflows`): red card, at most one hour, no rule.
`write` is normal and its card warns that pushes start workflows that may use secrets.

Item bounds: repository patterns (default `*/*`, the owner's whole reach), levels offered
(`read`, `write` by default), wildcards in requests (off by default), 10 repositories a request
(at most 100), TTL default and maximum one hour (at most eight), "don't ask again" limit 0. Per
host: 30 requests an hour, 600 proxied calls and 60 writes a minute.
