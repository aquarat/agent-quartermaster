# GraphQL attribution with gqlparser and octokit's copy of GitHub's schema

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), with the owner's consent to the dependency
- Status: building

The proxy parses GraphQL with `github.com/vektah/gqlparser/v2` (MIT) and validates it against
`schema.graphql` from `octokit/graphql-schema` (MIT; an automatically updated copy of GitHub's
public schema), embedded in `internal/server/ghscope` with its licence and source noted next to
it. Fields and mutations the embedded schema does not know are refused; the copy is refreshed
with releases.

Why: attribution of GraphQL needs the types of fields and arguments (which arguments are IDs,
which fields return repositories); a schema is the only reliable source, and both licences permit
redistribution.
