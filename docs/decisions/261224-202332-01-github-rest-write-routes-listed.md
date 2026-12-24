# GitHub REST: under a repository a write passes only on a listed route and method

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0; the list itself and
  the points under "For the owner" await the owner's confirmation
- Status: built, not released
- Changes: `docs/GITHUB.md` §3.3, §5, §6; `docs/AGENTS.md` (GitHub)
- Refines: `261130-134500-03` ("nothing is refused for ever, only calls that cannot be
  attributed")

**Problem.** `repo()` in `ghscope/rest.go` decides a call under `/repos/{owner}/{repo}` (or
`/repositories/{id}`) by a chain of rules for the routes it knows. A call no rule matched was
allowed: `read` for GET and HEAD, `write` for any other method, on the repository in the
path, the body passed on unread. GraphQL is the other way round: a field or mutation outside
the schema and the table is refused. So every REST route GitHub has or adds that the chain
does not know passed as soon as its path named a granted repository. Routes that name
another repository or an object by ID in the body passed that way
(`261224-201847-01`); so did a route that creates a repository
(`security-advisories/{id}/forks`, with neither `forks` nor `create`), and methods a
capability rule does not name (`POST` and `PATCH` on `contents/.github/workflows/...` where
`PUT` and `DELETE` need `workflows`; `PUT` on `codespaces` where `POST` needs `secrets`).
0.27.0 closed such method gaps on several routes one by one (`261223-160000-01`).

**What.** A write (any method but GET and HEAD) that reaches the end of `repo()` undecided is
a plain `write` only when its method and route are in `plainWrites`, a list in `rest.go`.
Any other is refused (403 `refused`, "not one the catalogue lists"). The rules before the
end are unchanged: the capability routes (`admin`, `actions`, `secrets`, `workflows`,
`delete`, by first word and any shape, as before), the routes decided on their body (`pulls`,
reviews, `forks`, `generate`, settings) and the refusals. `compare/...` is a read only: a
write there was passed on as a write of the repositories it named and is now refused.

A route in the list is segments: a word is itself, `#` is a number, `*` is one segment, `**`
is one or more (a ref, a branch, a label or a file path). Numbers are numbers so that a
later `issues/something` cannot be taken for `issues/{n}`.

**Where the list comes from.** Three sources, in this order:

1. Every plain write the existing tests expect (`TestREST`, `TestEncodedSlash`, the broker's
   and the fake's tests, the interop script): creating an issue, merging a pull request,
   updating a review, files by `PUT` and `DELETE`, refs, labels, commit comments, renaming a
   branch, `merges`, creating a release. None of them changed.
2. The REST writes of gh's commands under a repository that are not capability routes:
   releases (`release create|edit|delete|upload|delete-asset`: `POST releases`, `PATCH|DELETE
   releases/{id}`, `DELETE releases/assets/{id}`, `POST releases/generate-notes`), labels
   (`label create|edit|delete|clone`), refs (`pr merge|close --delete-branch`, `release
   delete --cleanup-tag`, `repo sync`: `PATCH|DELETE git/refs/...`), requested reviewers
   (`pr create|edit` where gh does not use GraphQL). Written from knowledge of gh's source,
   not read from it for this change; gh's other writes are GraphQL or capability routes.
3. GitHub's documented routes for the content a `write` grant is for (issues, pull requests,
   commits, git data, files, releases, checks, security findings), each read for what its
   path and body can name: only the repository in the path, numbers and names inside it,
   commits by SHA (the fork-network residual of §3.3) and account or team names.

The list is in `docs/GITHUB.md` §3.3 by group and in `rest.go` route by route.
`TestRESTWrites` has a case for every route and method of the list, by name and by
repository ID, and fails when a route is added without one.

**Left off on purpose** (refused now, plain writes before):

- `security-advisories/{id}/forks`: creates a private repository.
- `secret-scanning/push-protection-bypasses`: lifts a protection for a secret.
- `check-suites/preferences`: a repository setting (GitHub asks for administration).
- `import` and `tags/protection`: retired by GitHub.
- Anything not in GitHub's REST reference as the contributor knows it.

**Reads stay allowed by default.** A GET or HEAD no rule matches is still a `read` of the
repository in the path. A read passes no body, so what it can name is in the path and query;
the rules cover the reads known to reach further (`compare`, a variant analysis result) and
the ones that need a capability. A list for reads would have to hold every route gh and
scripts read, and a miss breaks a tool without protecting a write. A read GitHub adds later
that names another repository in its path would pass until a rule is written for it; that
is the residual.

**For the owner.**

- The list is the contributor's reading of GitHub's reference, made without network access.
  A route that should be there and is not is refused with a message that says so; adding it
  is one line and one test case.
- `pulls/{n}/update-branch` is listed although it writes outside the path's repository when
  the pull request's head is in a fork (GitHub merges the base branch into the head branch).
  It was a plain write before, and its GraphQL twin `updatePullRequestBranch`, which `gh pr
  update-branch` uses, is a plain write in the mutation table. Refusing only the REST form
  would close nothing; attributing both needs a lookup of the pull request's head
  repository. Left as it was and now said in §3.3. The alternative: refuse both until the
  lookup exists.
- `branches/{branch}/rename` stays a plain write (an existing test expects it). GitHub asks
  for administration to rename the default branch; aqmas does not know which branch that is.
- The capability rules still take any route under their first word (`actions/...`,
  `hooks/...`, `environments/...`): a write GitHub adds there needs the capability and is
  not checked against a list.
- `POST issues`, `PATCH issues/{n}` and `POST issues/{n}/assignees` are listed and their
  bodies are not read. If GitHub's REST API takes the agent settings that the GraphQL
  `agentAssignment` input carries (refused there, `261223-143202-01`), they pass here. Not
  verified either way and not changed: reading these bodies would put a size limit and
  re-serialisation on the commonest write.

**What rests on GitHub.** Nothing new: a listed route is taken to do what GitHub's reference
says. No call was made to GitHub for this change.

**Compatibility.** No configuration, schema, API field or signed text changes. A CLI of an
earlier version shows the refusal as it shows any other (`aqmas refused: ...`). A host that
used an unlisted write through `gh api` or `curl` is now refused; the audit log records it
(`github_call_refused`).

**Tests.** `ghscope` `TestRESTWrites` (every listed route and method; a table of writes that
must be refused, by name and by ID; unknown reads; the capability rules before the list);
`TestEncodedSlashSameAsPlain` still holds for every listed tail; `server`
`TestGitHubUnlistedWrite` (refused before GitHub and audited; a listed write forwarded and
audited; an unknown read forwarded).
