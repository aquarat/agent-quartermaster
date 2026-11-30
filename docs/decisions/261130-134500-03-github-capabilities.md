# GitHub grants: two levels plus capabilities; the workflow token stays

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), applying the owner's answers
- Status: building
- Replaces: `261130-120027-04-github-route-policy.md`, `261130-120027-05-github-approvals.md`

A grant is repositories, a level (`read` or `write`) and capabilities. Normal capabilities:
`account` (account-wide reads and harmless account state, search across GitHub), `gists`,
`forks`. High-risk capabilities (red card, at most one hour, no "don't ask again"): `approve`,
`actions`, `workflows`, `secrets`, `admin`, `delete`, `create`, `org`, `user`. Repository
creation and deletion are high risk; forks and gists are ordinary account actions. Every call is
mapped by `ghscope` to repositories, a level and capabilities; nothing is refused for ever, only
calls that cannot be attributed. Each item's bounds say which levels and capabilities it offers
(all by default; wildcards off; "don't ask again" off).

The optional second token with the `workflow` scope stays: GitHub then refuses workflow-file
changes made under any other grant, which aqmas cannot see in a pushed pack. It costs one extra
paste and one branch in the proxy. Without it, `workflows` is offered only when the main token has
the `workflow` scope, and the item and every `write` card say that workflow files are then
writable at `write`.

Missing scopes surface as GitHub's 403/404; when GitHub names the scopes it wanted
(`X-Accepted-OAuth-Scopes`) and the token lacks them, aqmasd adds an `X-Aqmas-Warning` that
`aqmas gh` prints.

Approvals otherwise as in `261130-120027-05`: individual taps that may narrow, no policy-auto,
never batches or windows, "don't ask again" for any non-high-risk request up to the item's limit,
10 repositories a request by default, 1 hour by default, 30 requests an hour per host.
