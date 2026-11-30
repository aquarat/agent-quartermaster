Amended by 261130-222617-01-github-guide-review-fixes.md (statuses, 409 on a change meanwhile, spacing)

# "Check again": a read-only, tap-free re-check of a GitHub item's sealed tokens

- Date: 2026-11-30
- Decided by: an AI agent (GitHub guided-setup workstream), for the lead's and owner's review
- Status: built on `github-guided` (docs/GITHUB.md §1.3, docs/API.md "GitHub proxy")

New owner-session route `POST /api/ui/github/recheck {set_id}`. The broker opens the item's
sealed record, calls `GET /user` with each token and answers what GitHub says now.

1. **No tap, and no bucket opening.** The route uses the token only while the item's bucket is
   already open (a live grant or rule, or a Reopen), exactly as the proxy does; otherwise 423,
   and the page says the bucket is closed, not that the token is bad. Opening the bucket for a
   check would need a tap and a new signed action; a check that is only possible while the
   token is in use anyway covers the case that matters (is the token still good while agents
   use it), and the expiry notices (decision `-04`) cover the rest without the token.
2. **Read-only towards GitHub and towards what was signed.** Only `GET /user`. The signed token
   records, the bounds and the revision never change, so no grant ends. Scopes or expiry that
   GitHub reports differently from the sealed record (a classic token's scopes can be edited on
   GitHub) are **reported, not applied**: changing a signed fact needs a tap (Replace). The
   main token gaining `workflow` on GitHub is called out with its consequence.
3. **What is recorded:** `checked_at` (the existing `github_items.checked` column), only when
   every token answered as the item's user; an audit row `vault_github_check` with the path,
   digests and statuses. No new table or column.
4. **Answer shape:** stored digests with GitHub's current scopes and expiry, a status per token
   (`ok`, `refused`, `other_user`, `unreachable`, `none`) and plain sentences. The token never
   appears in the answer, the audit or the logs (tested with the sentinel token).
5. **Spacing:** one check per item every ten seconds (429), since each spends the owner's GitHub
   rate limit.
6. The page keeps the last answer in page memory across redraws (a successful check moves
   `checked_at`, which rebuilds the item).
