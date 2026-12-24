# GitHub REST: issue dependency changes and CodeQL variant analyses are refused

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0; the two points
  marked below await the owner's confirmation
- Status: built, not released
- Changes: `docs/GITHUB.md` §3.3

**Problem.** Under `/repos/{owner}/{repo}` (and `/repositories/{id}`) a write the catalogue
had no rule for was a plain `write` on the repository in the path, its body passed on unread.
Two of GitHub's routes name something outside that repository in the body:

- `issues/{n}/dependencies/blocked_by` takes `issue_id`, the ID of the blocking issue, which
  may be an issue of any repository. The sub-issue routes take an ID in the same way and have
  been refused since the first review (`261130-150000-01`, item 9: GitHub has no lookup of an
  issue's repository by that ID); the GraphQL `addBlockedBy` and `removeBlockedBy` are not in
  the mutation table and are refused too.
- `code-scanning/codeql/variant-analyses` takes `repositories`, `repository_lists` or
  `repository_owners`: the repositories a CodeQL query runs over. The repository in the path
  is the controller: it runs the workflow and keeps the results, which are read per
  repository at `variant-analyses/{id}/repos/{owner}/{repo}`.

How GitHub treats an issue or a repository outside the caller's reach on these routes was not
tried against GitHub; the rules below are safe either way.

**What.**

- Any write (`POST`, `PUT`, `PATCH`, `DELETE`) under `issues/{n}/dependencies` is refused
  (403 `refused`). There is no form aqmas can attribute: REST takes the numeric ID only.
- Any write under `code-scanning/codeql/variant-analyses` is refused. Reading the body and
  touching each repository it names was the alternative; it was not taken because the body
  also names repositories by list and by owner, which a grant cannot be compared with, and
  because the call starts a workflow run in the controller without `actions`.
- `GET variant-analyses/{id}/repos/{owner}/{repo}` touches the repository it names as well as
  the controller, as `compare` does for `OWNER:REPO:BRANCH`: the grant must cover both. Any
  other read below `variant-analyses/{id}` is refused; `GET variant-analyses/{id}` itself
  stays a read of the controller.

**Left as they were, for the owner to confirm.**

- Reads of `issues/{n}/dependencies/...` stay a `read` of the repository in the path. They
  answer with the linked issues as GitHub's issue objects, and a linked issue may be in
  another repository. A host can no longer make such a link through aqmas, so what is read
  is what the owner or a collaborator linked: the same residual as the sub-issue list, and
  added to "Accepted residual" beside it. The alternative is to refuse these reads.
- `GET variant-analyses/{id}` lists the repositories an analysis ran over (names, privacy,
  result counts). Only an analysis started outside aqmas can exist; also added to "Accepted
  residual". The alternative is to refuse it.

**Tests.** `ghscope` `TestREST` (dependency writes by each method, by repository ID and with
another letter case; the variant analysis write, its summary, a result of another repository,
of the controller, and malformed result paths); `server` `TestGitHubWritesNamingOthers`
(refused before GitHub under a `write` grant; a result of another repository answers
`no_grant` with the flags).
