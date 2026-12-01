# Env names: every name allowed except a blocklist; the owner reviews every name

- Date: 2026-12-01
- Decided by: the owner (the model), a contributor (AI agent) (the details)
- Status: built on branch `envset-names`, not released
- Supersedes: `261130-235314-01-env-names-three-classes.md`,
  `261130-235314-04-default-credential-names.md`, `261130-235314-05-plain-config-by-approval.md`

The owner's decision (Forgejo #3): "Allow all env names by default but have a deny/blocklist
for the obvious problematic ones. It's then up to the user to review and approve the addition
of those envs. As part of the review the user should be able to deselect and rename those
ENVs."

So a name is in one of two classes:

- **allowed**: any well-formed name (`^[A-Z][A-Z0-9_]{0,63}$`, upper case only, which also keeps
  out `http_proxy` and `npm_config_*`) that the blocklist does not block;
- **blocked**: the blocklist (decision `-02`). Never stored or delivered under that name,
  whatever the owner approves.

The 0.13.0 draft's third class ("approvable", with an `outside_defaults` list signed on the
card and the set's revisions as its allow-list) is gone: no released version used it, and
with every name allowed it has nothing left to do. Every change to a set is still the owner's
passkey tap on a card that names every key (added, replaced, removed), says the values come
from the host and may name programs, files or URLs, and lets the owner drop or rename any
name (decision `-03`). Credential suffixes, qualifiers and a list of "harmless config names"
no longer decide anything; plain settings such as `RAILS_ENV` or `PORT` are simply allowed.

Why the blocklist is enough: its job is to keep out names that change how the command that
receives the values runs, which a reviewer could miss in a long list of innocent names. Every
other name is the owner's call on the card, where it already was.
