# Env names across versions, with the blocklist model

- Date: 2026-12-01
- Decided by: a contributor (AI agent)
- Status: built on branch `envset-names`, not released
- Supersedes: `261130-235314-07-env-names-mixed-versions.md`

- **Old CLI, new bastion, delivery.** A 0.13 CLI sends `"name_rules": 2` with a release
  request. Without it, a set holding any name 0.12 refused, or any blocked name, is refused at
  once with 409 `upgrade_required`, before a card is shown or a "don't ask again" rule approves
  it: a 0.12 CLI checks names only after collecting (using up the release), and does not expect
  a name to be withheld. A set of 0.12 names none of which is blocked is delivered as before.
- **Old CLI, new bastion, writes.** A 0.12 CLI sends only 0.12 names. Those the blocklist now
  covers (`PIP_INDEX_URL`) arrive on the card marked blocked, like any other. Its proposals
  never carry `dropped`/`renamed` while pending, and it ignores them afterwards.
- **New CLI, old bastion.** The old bastion ignores `name_rules`; its proposals never carry
  `dropped`/`renamed`. An edit with names it refuses gets its 400, with a note from the CLI
  naming those names. The CLI withholds names its own blocklist blocks even when the old
  bastion delivers them.
- **Pages.** A page cached from before the upgrade builds a commit canonical without `drop`,
  `rename` and the outcome, so the broker's text differs and no tap is offered; reloading
  fixes it. The new page refuses a commit canonical whose outcome differs from its own.
- **Rolling back to 0.12** (docs/UPDATES.md): sets holding names 0.12 refuses fail its checks
  when delivered or edited; a renamed key (record field `s`) fails authentication on 0.12
  until it is stored again.

All changes are additive on the wire: one request field (`name_rules`), three optional
Proposal/Collection fields (`dropped`, `renamed`, `withheld`), the review fields in commit
canonicals, one vault action (`rename`), one optional record field (`s`).
