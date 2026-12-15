# Linear's public GraphQL schema

`schema.graphql` is a verbatim copy of `packages/sdk/src/schema.graphql` from Linear's own
SDK repository, [linear/linear](https://github.com/linear/linear), at commit
`c63e12e087dbdb34deb75bda112d2afbea0e94fe` (2026-12-09, "chore(release): update schema and
version packages"), fetched from GitHub on 2026-12-15 (no call to Linear's API was made). It is
licensed under the MIT licence in `LICENSE`, copied from the same commit.

It is newer than the copy `schpet/linear-cli` 4.2.0-alpha.2 pins (`graphql/schema.graphql`,
which is under that project's ISC licence); Linear's own repository is the source of record.

`internal/server/linscope` embeds it to classify GraphQL calls through the Linear proxy
(docs/LINEAR.md §3.1). A field, argument, type or root field this copy does not know is
refused. Refresh it with releases: download the file from the repository above into an empty
directory, compare, replace both files here, update the commit and date above, run the
linscope tests (`TestEveryRootFieldClassified` lists every new root field that needs a rule)
and review the new types against `neverTypePrefixes` and `typeCaps`.
