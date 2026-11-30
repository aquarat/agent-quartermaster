# GitHub's public GraphQL schema

`schema.graphql` is a verbatim copy of `schema.graphql` from
[octokit/graphql-schema](https://github.com/octokit/graphql-schema) at commit
`35101cbbe5e9d8aaf38d8436a0d2db11c8e93c9e` (2026-11-29), an automatically updated copy of
GitHub's public GraphQL schema. It is licensed under the MIT licence in `LICENSE.md` (copied from
the same commit).

`internal/server/ghscope` embeds it to attribute GraphQL calls through the GitHub proxy
(docs/GITHUB.md §3.3). A field, argument or mutation this copy does not know is refused. Refresh
it with releases: download the file from the repository above into an empty directory, compare,
replace both files here, update the commit and date above, and run the ghscope tests.
