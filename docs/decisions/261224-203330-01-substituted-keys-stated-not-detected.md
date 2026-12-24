# A database writer's substituted bucket key is stated, not detected; the name exception is in the table

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review. The choice
  between the words and a stored tag awaits the owner's confirmation
- Status: documents and a test; no code change
- Changes: `docs/BUCKETS.md` §1 (row "DB writer") and §3.2

**The problem.** `docs/BUCKETS.md` §1 said of a writer of the database who holds no key: "A
substituted key is refused the next time that bucket or scope is opened (the opened scalar
must match)". That is true of a scope key only. A passkey wrap and the recovery wrap are
bound to the scope's public key, so they do not open under a replaced one. A bucket wrap is
HPKE to the scope's *public* key: anyone can make one, and the check after the unwrap
compares the scalar with the public key stored beside the wrap, which the writer replaced
too. The next tap opens the writer's key without complaint and new values are sealed to it.
And in both cases a writer who puts the old row back before the next open, sealing what it
read again to the old key, leaves nothing to notice.

§3.2 said "A record cannot move between buckets, sets, names or roles". A renamed entry
keeps its ciphertext and records the name it was sealed under (`s`) until the next delivery
or reveal seals it again, and until then a database writer can use that field to deliver an
existing value under another name of the same set. Decision
`261201-011454-02-relabelled-records-sealed-again.md` accepted that; the table did not say it.

**What.** Both sentences now say what happens. No code, stored format, wrap, associated data
or derivation changes. `TestSubstitutedKeysAtTheNextOpen` pins the two halves: a key pair
wrapped to a scope's public key opens as the bucket; a passkey wrap and a recovery wrap do
not open under a replaced scope public key.

**Why not detection.** The review suggested a tag over `(bucket ID, pkB)` under a key derived
from the scope key, written whenever the scope key is open and checked at every later open.
It was not built:

- **A bucket is created without any key** (§3.2: "Creating a bucket needs only `pkS`"), which
  is what lets an agent's import or the owner's form create a set with nothing open. A new
  bucket therefore has no tag until its first open, and a writer can present a replaced
  bucket as a new one by removing the tag. Refusing untagged buckets would end tapless
  creation; accepting them makes the tag advisory.
- **It would not see the case that matters.** The writer who restores the row before the
  next open is caught by no tag, and that writer has read everything written in between.
- **It is a stored-format change in the sealed store** (a column, its migration, rekey and
  `seal-recover` writing it, older brokers ignoring it), for a class of attacker the design
  states it does not defend against: database integrity was never a goal.

What a persistent substitution does show today: values sealed to the bucket's old key no
longer open, so deliveries of the older values fail.

**Awaits the owner.** The alternative is the tag as described, shown under Security →
Buckets as "not confirmed by a scope key yet" for buckets without one, and a refusal when a
tagged bucket's key no longer matches. Likewise for `s`: refusing it on a record whose
bucket has been opened since the rename needs stored state per record and was left as
decided on 2026-12-01.
