Superseded in part by `261223-144500-01-github-search-limits.md` (item 2: the results of a GraphQL search limited by `repo:` qualifiers are own; an advanced issue search is rebuilt with its groups)

# GitHub proxy: what a second independent review changed

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), on the lead's instructions after a second review
- Status: built on `ws/github`
- Refines: `261130-150000-01-github-review-fixes.md`

1. **ID aliases are attributed like names.** `/organizations/{id}/...` is resolved to the
   organisation's login and decided exactly as `/orgs/{login}/...`; `/user/{id}` as
   `/users/{login}`; every `/repositories/{id}/...` sub-path as `/repos/{owner}/{name}/...`.
2. **Search is forwarded as parsed.** Only exact lower-case qualifier names, one plain quoted
   phrase per quoted token; the proxy rebuilds `q` from the parsed tokens and forwards that, as it
   forwards re-serialised bodies. GraphQL search results are foreign objects (identity fields
   only).
3. A route whose decision reads the body refuses a query string; a GET or HEAD with a body is
   refused.
4. **Fork networks.** A compare `basehead`, a pull request's `head`/`head_repo` and
   `createPullRequest`'s head repository must name a granted repository; `merge-upstream` (which
   needs the parent) is refused. Residual: git object SHAs (git data API, `createRef`,
   `mergeBranch`) can name objects GitHub shares across a fork network; aqmas cannot attribute a
   SHA.
5. **Limits come first.** The per-host rate and a limit of 16 calls in flight apply before any
   classification (refusals count); GraphQL validation work is bounded; the broker's own ID
   lookups spend the grant's hourly budget.
6. **`user-keys`** is a separate high-risk capability for what outlives the grant or hands out
   repository access: SSH, GPG and signing keys, user migrations (repository exports),
   installation repository access, Codespace exports. Its card says that an SSH key is git access
   to every repository the owner can reach. `user` keeps profile, settings, emails, blocks and
   status. The `admin` card says deploy keys outlive the grant. Nothing is refused: the card is
   truthful and the tier is high, as the owner wants.
7. Lesser: a `repository(name:)` under an owner reached for identity needs `account`; a
   non-string ID is refused; reading webhooks, collaborators, invitations and runners needs
   `admin`; a Codespace request naming two repositories is refused; node and repository lookups
   are cached for one minute (issues move, repositories are renamed); GraphQL
   `repository(owner,name)` is resolved to the repository's current name, which must be granted.
8. **Tokenised download URLs are passed through, not followed.** GitHub answers archive and raw
   content requests (`/tarball`, `/zipball`, contents `download_url`, release asset downloads)
   with redirects to `codeload.github.com`, `raw.githubusercontent.com` or object storage carrying
   a short-lived token scoped to that one object. The proxy never follows redirects with the
   owner's token; the host follows them itself through a blind tunnel. Such a URL grants only the
   object the granted call already returned, and expires within minutes; the residual is that it
   works from any address until then. Following them in the broker would put large downloads
   through the bastion for no gain in scope.
9. The extra GraphQL identity fields `gh pr create` needs (`description`, `sshUrl`,
   `viewerPermission`, settings flags) apply to `Repository` only.
