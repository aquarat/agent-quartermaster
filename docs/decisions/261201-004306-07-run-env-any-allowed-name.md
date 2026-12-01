# `aqmas run --env NAME` takes any allowed name

- Date: 2026-12-01
- Decided by: a contributor (AI agent)
- Status: built on branch `envset-names`, not released
- Supersedes: `261130-235314-08-run-env-rename.md`

With every well-formed name allowed unless blocked (decision `-01`), there is no class of
names only the owner may allow, so `--env` takes any name that is not blocked. A blocked
`--env` name is a usage error. A secret whose own name is blocked now is withheld: `--env`
cannot deliver it under another name (the broker does not send it); the owner renames it in
the Vault.
