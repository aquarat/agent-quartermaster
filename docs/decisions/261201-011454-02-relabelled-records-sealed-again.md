# A relabelled record is sealed again under its name at the next delivery

- Date: 2026-12-01
- Decided by: a contributor (AI agent), from a second security review
- Status: built on branch `envset-names`, not released
- Supersedes in part: `261201-004306-03-review-drop-rename.md` (its paragraph "Values stay
  sealed", whose reasoning was wrong)

Each env record's ciphertext is bound to the set, a random record ID and the name. A
renamed record keeps its ciphertext and records the name it was sealed under (`s`), so it can
be renamed without opening the bucket. The earlier record said the name binding was only
consistency, since anyone who can write the database can seal new values to the bucket's
public key. That was wrong: a database writer can seal *their own* values, but without the
binding they can also move an *existing* value (one only the owner and the hosts know) to
another name of the same set, or swap two values, which the binding made fail. With `s`
accepted on any record, that became possible for every record.

Now:

- **The bucket open for a delivery or a reveal seals relabelled records again** under their
  names (new record ID, no `s`) and stores them in place in the same revision (no new
  revision, so no release, rule or proposal is ended by it). Audited as `env_reseal`. A
  relabelled record thus carries `s` from the rename to the next time its set is delivered or
  revealed.
- **The residual, accepted:** until then, a database writer can relabel records of that set
  (add or change `s`) to move existing values between names of the same set. Values cannot
  move between sets (the set ID is bound), and a database writer could already replace any
  value with one of their own. A rekey keeps `s` (it re-encrypts under the same fields).
- **One check on every write.** `writeRevision`, which every write path ends in, refuses a
  record that is new or newly labelled in this revision if its name is blocked; records it
  keeps unchanged may hold a name blocked since (they stay withheld).
