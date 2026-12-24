# Close all drops the Vault's secrets in transit

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review
- Status: built, not released
- Changes: `docs/BUCKETS.md` §5 (Close all), `docs/SEALED.md` Appendix A,
  `docs/BASTION-ACCESS.md` §4 rule 5

**The problem.** A Vault ceremony keeps a secret in memory between its first step and its
tap, for at most five minutes: a pasted secret's HPKE packet together with the private key
it was sealed to, or a freshly generated signer or SSH key waiting for the signature that
stores it. Close all cleared open buckets, windows, pending taps, their transport keys and
the passkey-enable and organisation-key stages, but not these, and the close before a root
session on the bastion reported every key gone while they were still held. The documents
said Close all "wipes every key and hold" and that an upload's private key is evicted at
Close all.

**What.** Close all (`closeAll`, so also the close before a root session) and shutdown drop
every pending Vault ceremony: a generated key is cleared, an upload's recipient key and
packet are released. The owner's ceremony, if one was in progress, is refused as expired
("upload attempt expired or already used; start again") and starts again. That is the cost:
a Close all tapped in another tab ends a paste that was waiting for its tap.

**Not done.** A generated key still waits for its tap in an ordinary byte slice, not a
locked page: signer keys differ in size and form (a `seal.Key` holds 32 bytes), and each
pending ceremony would hold a locked page against `LimitMEMLOCK`. It is cleared when the
ceremony ends, expires, at logout and now at Close all. An upload's recipient key is a
library object and is released, not wiped
(`261224-202054-01-key-scalars-read-from-the-locked-page.md`, "What is still not wiped").

**Tests.** `TestCloseAllDropsVaultSecretsInTransit`.
