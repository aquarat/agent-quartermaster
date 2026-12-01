Superseded by 261201-004306-01-env-names-blocklist-only.md (the owner chose two classes: allowed, and a blocklist; the owner reviews, drops and renames names on the card)
# Env names: allowed by default, approvable per set, never

- Date: 2026-11-30
- Decided by: a contributor (AI agent), for Forgejo #3
- Status: built on branch `envset-names`, not released

Until 0.12 a name was stored only when it started with `APP_` or ended in a credential suffix,
and was not under a block-listed prefix. A real Rails `.env` passed 15 of 50 names; the only
workaround (store `APP_<NAME>`, strip the prefix in a wrapper) defeats the guard. The guard that
matters is the block-list: a set's values go into a command's environment (`aqmas run`,
`checkout-shell`), where `LD_PRELOAD`, `BASH_ENV` or `NODE_OPTIONS` run code. The allow-list
only made the owner notice unusual names.

Every name is now in exactly one class (`envset.ClassifyName`, `web/src/vault.ts`
`nameClass`, vectors in `test/vectors/envnames.json`):

- **allowed by default**: credential-shaped names (decision `-04`) and every name 0.12
  accepted;
- **approvable**: any other well-formed name not in the never list. It is stored only by an
  edit whose approval card lists it under "outside the defaults"; the owner's tap on that card
  allows it for that set;
- **never**: the never list (decision `-03`). Refused outright, whatever the owner approves.

**Where the approval lives.** A set's names at its current revision are its allow-list. Every
revision is written only by an owner-signed commit (a host's proposal, an owner-device draft or
the Vault form), so a host cannot add a name without a new tap, and a name the set already holds
is not flagged again when its value changes. No separate table, policy field or Binding field:
nothing to migrate, nothing that can drift from the revisions, and releases, standing rules and
older CLIs see the same Binding as before. Removing a name ends its approval; adding it back asks
again.

**What is signed.** The edit's names outside the defaults that the set does not hold yet
(`Edit.OutsideDefaults`) are part of the record the owner signs:

- `Proposal.outside_defaults` and `Draft.outside_defaults`: a new last key, always present
  (`[]` when none), so the page's strict key check rejects a record from a broker that leaves it
  out. The broker computes it when the edit arrives and recomputes it at commit (and before
  offering the tap); a mismatch, such as a proposal made before an upgrade that changed the
  rules, is a 409 "propose again".
- the Vault form's `commit` and `secret-create` metadata: `outside_defaults` only when there are
  some, so a save of default names signs exactly what it signed before.

The card shows the names in the changes list ("Outside the defaults") and in a sentence that
says committing allows them for the set; the Vault editor badges them, and badges names in the
key list that are "allowed for this set".

Alternatives not taken: a per-set allow-list stored apart from the revisions (more state, a
second thing to sign and audit, and a way for names to stay allowed after they left the set);
dropping the allow-list and keeping only the never list (the owner would no longer be told when
a set starts holding plain configuration).
