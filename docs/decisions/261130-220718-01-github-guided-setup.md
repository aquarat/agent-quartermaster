# The GitHub item is set up through a guided flow

- Date: 2026-11-30
- Decided by: an AI agent (GitHub guided-setup workstream), on the owner's request ("There should
  be a more guided way of configuring GitHub credentials too (the root level GitHub
  credentials)"), for the lead's and owner's review
- Status: built on `github-guided` (docs/GITHUB.md §1.1)
- Builds on: `261130-120027-01-github-pat-proxy.md`, `261130-134500-01-github-owner-answers.md`,
  `261130-134500-03-github-capabilities.md` (the workflow token stays)

Vault → Add item → GitHub becomes a five-step guided setup in one card: what it is (and why a
classic token), the main token, the optional workflow token, what GitHub says, name and limits;
one passkey tap at the end, as before. Choices:

1. **Same taps, same signed facts, same routes.** The flow is page-only around the existing
   `POST /api/ui/github/check` and `github-create`. Tokens are still encrypted in the browser to
   the one-time broker key, the fields are cleared at the Check click, nothing returns a token.
   No server change was needed for the setup itself (one additive server warning: "GitHub
   reported no scopes", for a fine-grained token).
2. **Both tokens are pasted before one check.** The check binds one sealed packet holding both
   tokens to the attempt that `github-create` names; checking the main token alone first would
   mean pasting it twice (GitHub shows a token once) or a new packet format. The main token
   stays in its password field while the owner is on the workflow step, exactly as long as the
   old one-form page kept it.
3. **Prefilled GitHub links.** `https://github.com/settings/tokens/new?scopes=a,b&description=…`
   in a new tab (`noreferrer noopener`), note `aqmas main token (ORG/SERVICE), DATE` (or
   `workflow`). GitHub documents prefill parameters only for fine-grained tokens; the classic
   `scopes`/`description` parameters are community-documented and widely used, but **not
   verified against GitHub's documentation**. So the page also lists the scopes to tick by hand
   and says what to do if the link ticks nothing. The scopes parameter only ever carries scope
   characters.
4. **Expiry: 90 days recommended**, the workflow token on the same date. Nothing is refused for
   a longer or no expiry (a warning for none, a note beyond a year); an expired token is refused.
5. **Refused in the flow** (it cannot go on): a pasted `github_pat_` (fine-grained) or
   `ghu_/ghs_/ghr_` (app) token, before anything is sent; GitHub reporting no scopes; a workflow
   token without `workflow`; an expired token; two accounts (the broker's existing refusal).
   These are page refusals, not new server rules: the API still accepts what it accepted.
6. **`workflow` on the main token** stays possible (the existing design allows it), shown red
   with its consequence, and going on needs an explicit tick.
7. **Missing recommended scopes are warnings, never refusals**: the owner may want a smaller
   token. Each names what GitHub will refuse and which level or capabilities stop working
   fully (decision `-05`). The default bounds keep every capability; the bounds editor marks a
   capability the token cannot fully serve ("the token lacks SCOPE") instead of unticking it,
   because offering it is harmless (GitHub refuses) and partial coverage is common.
8. **Extra scopes** are notes ("not needed", or "write:packages is more than aqmas needs:
   read:packages is enough").
9. **The broker's own `warnings`** are not shown separately: the page's findings cover each of
   them in more detail.
10. **Entry points**: `#/vault/new-github` (Add item with GitHub chosen, starting in a service
    with the slug `github` when one exists); a "Set up GitHub…" pointer in the Vault's empty
    pane while no GitHub item exists; search ("Set up GitHub"); Help (For agents → GitHub); the
    CLI's `not_found` message for `aqmas gh` without `--item`, and the agents' guide, name
    Vault → Add item → GitHub. The Approvals page shows no pointer: it lists what waits, and an
    owner without GitHub would see it for ever.
11. Name and slug default to `GitHub` / `github`.
