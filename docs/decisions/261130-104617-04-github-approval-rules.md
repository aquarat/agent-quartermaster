Superseded by 261130-120027-05-github-approvals.md

# GitHub approvals: individual taps, narrowing allowed, high-risk permissions, opt-in "don't ask again"

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), for the lead's and owner's review
- Status: proposed (design in `docs/GITHUB.md` §2)

Every GitHub request is decided by an individual passkey tap over a v3 Vault canonical
(`github-approve` / `github-deny`) that signs the exact repository and permission lists, both as
requested and as approved. The owner may narrow (fewer repositories, lower levels, fewer
permissions, shorter TTL, fewer tokens), never widen. No policy-auto, no batches, no approval
windows in phase 1. "Don't ask again" works as for env sets, up to the item's
`standing_cap_seconds`, which is 0 (off) for a new item, and never with a high-risk permission.

High risk (red card, grant at most one hour, no rule): `administration`, `workflows`, `secrets`,
`dependabot_secrets`, `codespaces_secrets`, `environments`, `actions`, `repository_hooks`,
`deployments` and Actions variables at `write`; the owner may add more per item. The card notes
for every `contents:write` that pushes trigger workflows, which can reach CI secrets.

Limits: 10 repositories a request by default (100 at most), one account a request, 10 tokens a
grant (100), grant TTL 1 hour by default (8 hours at most), 30 requests and 120 tokens an hour
per host. Organisation and user permissions are not offered.

Why: GitHub write access is supply-chain access; the owner asked for a passkey tap per request,
and the permissions that reach secrets or protections are marked so the card stands out.
Narrowing lets the owner approve the safe part of an over-broad request without a second
round trip.
