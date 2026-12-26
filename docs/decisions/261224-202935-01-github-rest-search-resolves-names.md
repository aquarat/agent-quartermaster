# GitHub REST search: a `repo:` name is resolved, and the repository it moved to is touched too

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0
- Status: built, not released
- Changes: `docs/GITHUB.md` §3.3 ("Search")

**Problem.** GitHub answers a renamed or transferred repository's old name with the
repository it moved to. Three places therefore resolve a name before attributing a call and
require a grant for both the name written and the current one: git URLs, GraphQL
`repository(owner, name)` and a GraphQL `search` limited by `repo:`. REST search
(`/search/issues|code|commits|repositories` with `repo:` qualifiers) took the names as
written. A grant that names `acme/old`, or bounds such as `acme/*`, would then cover a search
of whatever repository that name now leads to. Whether GitHub's search follows an old name
was not tried against GitHub; the rule is safe either way.

**What.** A limited REST search resolves each `repo:` name with `Resolver.Canonical`, as the
GraphQL search does, and touches both names. A name that does not resolve is refused (403).
A search may name at most 16 repositories (the GraphQL bound), since each new name is a
lookup with the owner's token, counted against the grant's hourly budget and cached for a
minute. Searches that `repo:` does not limit (users, topics, a widened or negated query)
resolve nothing and need `account` as before.

**Cost.** One cached lookup per name. A limited search that names a repository the owner's
token cannot see used to be passed on, and GitHub answered 422; it is now refused by aqmas,
as the same GraphQL search is. Like the other lookups made before the grant is checked, the
refusal tells a host with any grant whether a name resolves.

**Not changed.** `createCommitOnBranch` reads `repositoryNameWithOwner` as written; that rule
is in the GraphQL mutation table and was left to a change there.

**Tests.** `ghscope` `TestRESTSearchResolved`: the four limited kinds by an old name, by a
name that does not resolve and by both names; an old name inside a group of an advanced
search; searches that are not limited; a grant for the old name alone; the bound.
