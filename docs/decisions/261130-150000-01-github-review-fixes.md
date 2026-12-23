Superseded in part by `261223-144500-01-github-search-limits.md` (item 9: an advanced issue search reads `AND`, `OR` and parentheses)

# GitHub proxy: what an independent review changed

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), on the lead's instructions after an independent review
- Status: built on `ws/github`
- Refines: `261130-120027-04` (as superseded by `261130-134500-03`) and `261130-134500-04`

The review found no token leak, but ways for a compromised host to make GitHub act outside its
grant. Decisions:

1. **Bodies are forwarded as they were judged.** Every body the proxy reads to decide (GraphQL,
   reviews, repository creation and generation, forks, repository settings, LFS batches) is
   decoded strictly: exact key names (Go's case-insensitive matching is not used), no duplicate
   key at any level, no unknown key where the shape is known, no `Content-Encoding`. The proxy
   forwards the **re-serialised** JSON it checked, as `application/json`, never the caller's
   bytes. A query string on `POST /graphql` is refused.
2. **Query parameters**: a repeated key or an `x[]` key is refused wherever a decision reads the
   query.
3. **`account` lists, it does not read content.** With `account`, traversal from the viewer, a
   user, an organisation or a repository owner to repositories stays identity-only (names,
   descriptions-level identity fields), and code search still needs every `repo:` qualifier
   granted. The capability's wording says so.
4. **GraphQL traversal is deny-by-default.** An object reached from a granted repository that
   can belong to another repository (anything with a `repository`, refs, commits, trees, blobs,
   tags, discussions, projects, and unions or interfaces that include them) exposes identity
   fields only, unless the schema guarantees it is the granted repository's own direct child.
   URL arguments that cannot be attributed (`subIssueUrl`) are refused. A foreign repository's
   short metadata and the owner's own permission on it (`description`, `sshUrl`,
   `viewerPermission`, settings flags) count as identity: `gh pr create` reads them about a fork's
   parent, and they are not repository content.
5. **Fragments** are memoised per fragment, type and context, and the total number of visited
   selections and the depth are capped across spreads (a fragment bomb is refused quickly).
6. A ruleset whose source is an organisation needs `org`; renaming through `updateRepository`
   needs `delete`, as a REST rename does.
7. **Creating a Codespace** needs `secrets` (a Codespace receives Codespaces secrets); the
   capability's wording says so.
8. **Node IDs** of labels, milestones, refs, check suites and runs, deployments, review threads,
   discussion comments and the other types the mutation table accepts resolve to their
   repository (or owner); an ID that resolves to neither is refused. The fake GitHub resolves
   only what it was told, so tests show real attribution.
9. Lesser: search allows only known qualifiers and no boolean operators or parentheses; check
   suite and run re-requests need `actions`; a fork's destination must be in the grant;
   organisation migration archives need `org`; sub-issue calls by numeric ID are refused (GitHub
   has no lookup of an issue's repository by that ID); the broker's lookup caches are bounded
   with eviction; each grant may make at most 1500 proxied calls an hour.
