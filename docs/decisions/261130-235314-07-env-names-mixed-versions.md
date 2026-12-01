Superseded by 261201-004306-05-env-names-mixed-versions.md
# Env names across versions: an older CLI is refused a set it could not deliver

- Date: 2026-11-30
- Decided by: a contributor (AI agent), for Forgejo #2 and #3
- Status: built on branch `envset-names`, not released

A CLI checks every name it delivers. A 0.12 CLI accepts only the 0.12 rule, and it checks only
after collecting the values, which uses up the release the owner approved. So:

- **old CLI, new bastion, delivery.** A 0.13 CLI sends `"name_rules": 2` in
  `POST /v2/env/requests`. Without it, a set holding any name outside the 0.12 rule is refused
  at once with 409 `upgrade_required` ("upgrade aqmas on this host"), before a card is shown or
  a "don't ask again" rule approves it. A set of 0.12 names is delivered as before.
- **old CLI, new bastion, writes.** The old CLI only sends 0.12 names (it checks the file
  first), which are all allowed by default; its proposals carry `outside_defaults: []`, which
  it ignores.
- **new CLI, old bastion.** The old bastion ignores `name_rules` and answers without
  `outside_defaults`; the CLI treats a missing list as empty, which is right because the old
  bastion accepts only default names. A proposal or upload with names the old bastion refuses
  gets its 400 ("invalid edit commitment") with a note naming those names and saying the bastion
  may predate 0.13.0.
- **pending records across the upgrade.** A proposal or draft stored before the upgrade has no
  `outside_defaults`; it is read as `[]`, which is what it held (0.12 names only). The commit
  recomputes the list and refuses a mismatch (decision `-01`).
- **a page cached from before the upgrade** does not know the new key and draws a proposal as
  "cannot read safely; reload" instead of offering a tap.
- **rolling the bastion back** to 0.12: sets that hold new names fail its name check when
  released or edited (as a damaged revision) until they are imported again without them; nothing else
  changes. The rollback notes (docs/UPDATES.md) say so.

All changes are additive: one new request field, one new key at the end of two records, one
optional key in two Vault metadata objects.
