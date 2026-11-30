Superseded by 261130-120027-02-github-pat-item.md (the App design is deferred, not built)

# A GitHub App is one Vault item, its key stored as a signer, with signed bounds

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), for the lead's and owner's review
- Status: proposed (design in `docs/GITHUB.md`)

A GitHub App is a Vault item of a new kind `github-app` under an ordinary application service
(`org/github/app`). Its private key is stored the way SSH keys are: a `signer_keys` row with
the scheme `github-app-rs256` in the item's own bucket (kind `signer`), which signs only App
JWTs built by the broker; `aqmas sign` and the SSH routes refuse it. Public metadata (App ID,
slug, owner, permissions, installations) lives in marker tables, changed only by signed Vault
actions. Each item carries **bounds** (repository patterns, maximum permission levels, extra
high-risk permissions, maximum repositories, TTL, tokens and "don't ask again"), signed at
creation and by `github-bounds`; a request outside them is refused before a card exists.

Recommended: one private App per GitHub account (a private App can be installed only on the
account that owns it); a public App can be imported and the card says so.

Why: reusing the signer storage needs no change to the bucket kinds, record roles or recovery
code, and an older binary signs nothing with an unknown scheme. One item per App instead of
several "profile" sets sharing a key: admission covers every set of an organisation, so
profile sets would not limit who may ask, and a bucket belongs to one scope, so one key cannot
serve two organisations; hosts that must see different repositories go in different
organisations with their own App. Nothing goes into the configuration file (owner decision
`261130-103833-01`).
