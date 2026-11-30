Amended by 261130-222617-01-github-guide-review-fixes.md (local hour, three days after expiry, the day kept in the store)

# GitHub token expiry notices are sent by the broker's sweeper

- Date: 2026-11-30
- Decided by: an AI agent (GitHub guided-setup workstream), for the lead's and owner's review
- Status: built on `github-guided` (docs/GITHUB.md §1.3, docs/API.md "Audit and notifications")

GITHUB.md §1 promised that "ten days before a token expires the item and a push say so"; the
item did, but no notice was ever sent (no code read the token expiry outside the check). The
guided rotation depends on that reminder, so it is built:

1. The existing 15-second sweeper calls `ghExpirySweep` while the sealed store serves; it looks
   at the live GitHub items at most once an hour. Expiry comes from the public, signed token
   records (`github_items`): the token itself is not needed and no bucket opens.
2. A token that expires within `TokenExpiryWarnDays` (10) or has expired gets one notice through
   the existing notifier (ntfy), text `aqmas: the GitHub main token of PATH expires in N days
   (DATE): make a new one and Replace it in the Vault`, linking to the item.
3. At most once a UTC day per token (by item and digest), remembered in memory only: a restart
   may repeat the day's notice once. No new table, and a Replace (new digest) starts afresh.
4. Web Push is not used for it: Web Push in this codebase announces what waits on the Approvals
   page, and a reminder is not a request.
