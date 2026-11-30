# Command templates live in the catalogue, changed by one signed action per organisation

- Date: 2026-11-30
- Decided by: a contributor (AI agent); the lead asked to prefer the sealed store / Vault edited
  from the page over the configuration file
- Status: proposed (Phase 1 design, `docs/EXEC.md` §7); awaiting review

Command templates are stored in the catalogue database per organisation, at an organisation
template revision, and edited on the approval page (Vault: the target's page and a Templates
list per organisation). Every change is one passkey-signed canonical v2 action
`exec_templates:replace` whose `plan` holds the complete old and new template lists; applying
it re-checks the old revision, bumps it, ends the exec-templates bucket hold, and is audited.
It opens no bucket and is never window- or batch-eligible. Each template names explicit target
sets of that organisation (never "all") and login users.

Not in the configuration file: on a cut-over broker any configuration change stops the broker
until it is re-pinned (`261130-103833-03-config-change-review.md`, being built on
`ws/config-review`), templates are owner policy that changes often, and they belong with the
organisation's other approval rules (policy auto, standing limits), which are signed catalogue
rows already. Not encrypted in a bucket: they are policy, not secrets, and hosts may list them
when the organisation allows listing; their integrity is that of the other signed catalogue
rows.

Replaces: nothing.
