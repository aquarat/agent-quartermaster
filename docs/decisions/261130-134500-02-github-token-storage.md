# The GitHub tokens are stored as a signer record, not in a new bucket kind

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream)
- Status: building
- Replaces: `261130-120027-02-github-pat-item.md` (the storage part; the two-token scheme stays,
  see `261130-134500-03`)

The main and workflow tokens of a `github` item are one sealed record in the item's own bucket,
stored the way SSH keys are: a `signer_keys` row with the scheme `github-pat`, a random 32-byte
`public_key` as the item's identifier, bucket kind `signer`, record role `signer-key` bound to
the set ID, the scheme and that identifier, and a marker table `github_items` for the public
metadata and bounds. The scheme is not in the signer registry, and the signing and SSH-key
resolvers skip it, so no signer route can use it; env and secret routes already refuse any set
with a signer row.

Why: a new bucket kind needs a rebuild of the `buckets` table (SQLite cannot change a CHECK) and
new cases in rekey, recovery, the drill, the bin and purge; an older binary rolled back to would
then rekey such a bucket without its record. As a signer, every one of those paths already works,
and an older binary sees a signer it cannot use. The record still cannot be opened as anything
else: its role and its bound fields (scheme `github-pat`) differ from an env entry's and from a
real signer's.
