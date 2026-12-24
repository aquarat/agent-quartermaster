# A key is held under one scheme only

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0
- Status: built on branch `fix/vault-rules`, not released
- Changes: `docs/SIGNING.md` "Schemes"; `docs/API.md` (Vault, SSH keys)

**What.** `docs/SIGNING.md` says a key is created for one scheme and signs only under it, and
that this is what keeps a signature over a 32-byte message from being passed off as a
signature over a file with that digest. The broker enforced the neighbouring rule (one key is
a signing key or an SSH key, never both) but accepted the same pasted Ed25519 key as an
`ed25519` item and as an `ed25519-sha256` item. Both sign with plain Ed25519, over the bytes
given and over the 32 digest bytes, so a signature made through the first item over 32 chosen
bytes verified as the second item's signature over any file with that digest, whatever the
second item's own approvals were.

`oneFamilyKey` now also refuses (409) a key the broker already holds under any other scheme,
items in the bin included. The refusal names the scheme, not the item.

**Choices.**

- *Any other scheme, not only the two plain Ed25519 ones.* `ed25519ph` is domain-separated and
  the ECDSA keys are another curve, so only `ed25519` with `ed25519-sha256` is exploitable
  today. The uniform rule is what the document says, and it needs no list to keep up to date
  when a scheme is added.
- *The same key twice under the same scheme* is still accepted, as before: both items sign
  the same thing.
- *Nothing is done to items that exist.* The check is where a key is created. An installation
  that already holds one key under two schemes keeps both; deleting and purging one of them is
  the owner's step.
- *A copy of the key used outside aqmas* is beyond the broker's knowledge; the document says
  so.

**Compatibility.** No schema, configuration, signed text or API change; one more 409 on
`signer-create` and `ssh-key-create`. The web mock refuses the same.

**Tests.** `TestSSHKeyCreate` (the same seed under `ed25519-sha256` and `ed25519ph`);
`web/test/sshbin.test.ts`.
