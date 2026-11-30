# GitHub guided setup: fixes from the independent review

- Date: 2026-11-30
- Decided by: an AI agent (GitHub guided-setup workstream), on the lead's relay of an
  independent review of `5ed56af`, for the lead's and owner's review
- Status: built on `github-guided`
- Amends: `261130-220718-02-github-check-again.md`, `261130-220718-04-github-expiry-notices.md`

1. **Only a 401 says a token is bad.** GitHub's answer to `GET /user` is classified: 200 with a
   readable body → `ok`; 401 → `refused`; 429, or 403 with `X-RateLimit-Remaining: 0` or a
   `Retry-After` → `rate_limited`; any other status, or a 200 whose body cannot be read →
   `github_error`; no answer → `unreachable`. Check again reports each in its own words; only
   `refused` and `other_user` are shown as a problem with the token (red, with "Replace the
   tokens…"); the others are warnings to try later. The setup's check uses the same wording.
2. **Check again cannot describe tokens the item no longer holds.** After opening the sealed
   record the broker requires its digests to equal the records it read, and before recording
   anything it re-reads the live item and requires the same digests: otherwise 409 "the GitHub
   item changed meanwhile; check again", and neither `checked_at` nor the audit is written. A
   binned item answers 404.
3. **A 423 does not use up the ten-second spacing**: the spacing is taken only once the record
   opened and its digests matched.
4. **The page drops a Check again answer about other tokens**: it is kept with the digests it was
   about and ignored (and forgotten) when the item's digests differ; a Replace also forgets it.
5. **Expiry notices** (amends `-04`): sent from 09:00 on the broker's local clock (not just
   after midnight UTC), once a local day per token, from ten days before expiry until **three
   days after** it (then the item alone says so). The day of the last notice is kept in the
   store (`github_expiry_notices`: set, digest, day; additive table, created with the other
   GitHub tables, emptied with the item on purge), so a restart does not repeat it. The sweep
   does nothing while the broker does not serve.
6. The setup's "Check with GitHub" is off while a check runs, and an answer that arrives after
   "Paste other tokens" is dropped.
7. The scope map nests `manage_runners:org` under `admin:org`.
