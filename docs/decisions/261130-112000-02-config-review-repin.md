Superseded in part by `261130-140000-01-config-review-hardening.md` (the history is signed by
the SSH CA; completeness; restored sets).

# Configuration change review: the signed review and what the re-pin does

- Date: 2026-11-30
- Decided by: a contributor (AI agent), building `261130-103833-03-config-change-review.md`
- Status: built on branch `ws/config-review`

**The difference.** Computed on the fingerprinted JSON form, key by key in declaration order and
named by TOML key, for every `[[targets]]` entry (added, removed, changed), `[ttl]`,
`[cloudflare]` and the effective Cloudflare scopes. A key a later binary adds with `omitempty`
(such as `source_address` from `ws/target-source-address`) appears as soon as it is set, without
changes to the diff. Added and removed targets list only the keys that are set.

**What is signed.** One v3 review (`object` "config", `action` "repin", `id` = the new
fingerprint, installation and epoch on a sealed broker) whose `review` is the whole difference as
one JSON string: both fingerprints, every changed key with old and new value, what is held and
the catalogue effects. The page rebuilds the text from what it shows before the tap. It is its
own endpoint (`/api/ui/config/review/...`), never a pending item, so no approval window or batch
can sign it. It works on unsealed cut-over brokers too.

**Conflicts.** The broker derives the difference again inside the re-pin transaction from the pin
in the store and the loaded configuration and requires the signed text byte for byte; it also
re-reads the configuration file and refuses if it changed again since the start. A second tab's
review after a re-pin is a conflict.

**The re-pin.** Per catalogue object: `add` (create the set and its alias, or restore the archived
set with the same deterministic ID, with a revision bump), `archive`, `revise`. Revisions are
bumped on the sets only: bumping the fleet service would end the approvals of unchanged targets.
Requests, grants and auto-approvals bound to an affected set end, as when an organisation's policy
is replaced; a removed target's set is archived, so nothing of it stays live. New sets get the
cut-over's default policy rows at the organisation's current policy revision.

**History.** `personal_cutover.config_sha256` moves to the new fingerprint; each re-pin appends a
row to `config_repins` (append-only: old and new fingerprint, the pinned public configuration, the
signed text, the signer). The broker accepts the store only if the history leads from the
cut-over's fingerprint to the pin. A sealed store's activation manifest names the pin of its
activation, so its config digest is accepted when it is any step of that history. A binary from
before this change refuses to start a sealed store after a re-pin (fail-closed).

**Discarding** a change is restoring the file and restarting: the broker never edits its own
configuration.

Why: the owner's decision asks for one tap over exactly the difference and both fingerprints with
the usual revision bumps; the rest keeps that tap honest across restarts and two tabs.
