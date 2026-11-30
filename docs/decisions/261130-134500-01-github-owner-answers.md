# GitHub through aqmas: the owner's answers of 2026-11-30 (second round)

- Date: 2026-11-30
- Decided by: the owner (relayed by the lead)
- Status: building on `ws/github`

1. **macOS:** Linux first. On macOS git works through the proxy; `aqmas gh` says that gh itself is
   not supported there yet. A macOS route for gh is a later spike.
2. **Approving pull requests** is allowed through aqmas, as a high-risk capability (red card, at
   most one hour, no "don't ask again").
3. **Nothing is refused for ever:** "Everything currently possible should be possible, but
   approved via aqmas." Every call the owner's token can make is reachable with the right grant.
   Ordinary `read` and `write`, with the `write` card warning that pushes start workflows, and
   high-risk capabilities for the dangerous categories (administration and settings, branch
   protection and rulesets, secrets and variables, webhooks, deploy keys and collaborators,
   deleting, transferring and visibility, workflows, Actions, approving pull requests,
   organisation administration, the user's own keys and emails). Forks, repository creation and
   gists are wanted. The owner creates the token with the scopes these need.
4. **Inference:** the repositories come from the current directory's git remotes, and the item is
   the host's only GitHub item, when not given.

Also confirmed: wildcards are a per-item bound, off by default; the gqlparser dependency and an
embedded copy of the public schema are acceptable if their licences permit (both MIT: checked,
see `261130-134500-04`); unknown schema fields are refused; the documentation warns that
everything acts as the owner and that approving is high risk.

Supersedes the "never through aqmas" list of `261130-120027-04-github-route-policy.md`.
