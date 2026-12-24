# Forgejo: a pull request's files are read until an empty page

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0
- Status: accepted, not yet released
- Changes: `docs/FORGEJO.md` §3.1

Before a merge or an update of a pull request the broker reads the list of its changed files
and asks for `workflows` when one is a workflow file. It asked for pages of 50 and took a
page with fewer entries as the last. Forgejo caps a page at its configured maximum (`[api]
MAX_RESPONSE_ITEMS`, 50 by default), so on a Forgejo set lower the first page was short and
the rest of the list was never read.

The broker now reads page after page until one comes back empty. That is one more lookup for
every merge, and it does not depend on a header or a setting of Forgejo's. The bounds: 1000
files as before, and 100 pages; beyond either, or when a page cannot be read, the call is
refused as it was for a list that could not be read.

The alternatives were Forgejo's `X-Total-Count` or `X-HasMore` headers, or reading the page
size from `/settings/api`; both rest on Forgejo saying how long the list is. That Forgejo
answers a page past the end with an empty list was not tried against a Forgejo; if it
answers with an error instead, merges through the proxy are refused, not passed.

**Tests.** `TestForgejoLookups` (pages of two files, a workflow file on the second).
