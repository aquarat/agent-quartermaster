# GitHub: reviewers and assignees by login (`requestReviewsByLogin`, `replaceActorsForAssignable`) are `write`

- Date: 2026-12-23
- Decided by: the owner asked for the gaps in gh's coverage to be closed (an audit ran gh
  2.103.3's commands through the catalogue); a contributor (AI agent) for the level, what is
  resolved, the refusal of `agentAssignment` and what was left out
- Status: accepted, released in 0.27.0
- Changes: `docs/GITHUB.md` §3.3

**Problem.** On github.com gh 2.103.3 sets reviewers and assignees by login:

    mutation RequestReviewsByLogin($input:RequestReviewsByLoginInput!){requestReviewsByLogin(input: $input){clientMutationId}}
    {"input":{"pullRequestId":"…","userLogins":["…"],"botLogins":[],"teamSlugs":["org/team"],"union":true}}

    mutation ReplaceActorsForAssignable($input:ReplaceActorsForAssignableInput!){replaceActorsForAssignable(input: $input){__typename}}
    {"input":{"assignableId":"…","actorLogins":["…"]}}

Neither mutation was in the table, so `gh pr create --reviewer`, `gh pr create|issue create
--assignee`, `gh pr edit --add-reviewer|--add-assignee` and `gh issue edit --add-assignee`
were refused ("not one aqmas knows how to attribute"). `pr create` and `issue create` had
made the pull request or issue by then and failed afterwards.

**What.** Both are in the mutation table as plain `write`, no capability, like their ID forms
`requestReviews` and `addAssigneesToAssignable`, which were there already, and like the REST
routes `POST pulls/{n}/requested_reviewers` and `POST issues/{n}/assignees`.

**Attribution.** The repository is that of `pullRequestId` or `assignableId`, resolved like
every ID; an ID that does not resolve is refused. The rest of the inputs:

- `userLogins`, `botLogins`, `actorLogins`: account names. They select no repository; which
  accounts may be asked on the pull request or issue is GitHub's rule.
- `teamSlugs` (`org/team-slug`): a team, by name. It selects no repository either, also
  when it names another organisation; which teams may be asked is GitHub's rule. No `org`
  capability: asking a team for a review administers nothing, and `requestReviews` with
  `teamIds` was already `write`.
- `actorIds` and `assignees[].actorId`: IDs, resolved by the table's general rule. A user or a
  bot adds nothing; a node of a repository makes the call touch that repository, and one
  that resolves to nothing is refused.
- `union`, `rationale`, `confidence`, `suggest`, `clientMutationId`: no reach.
- The payloads (`pullRequest`, `assignable`, `actor`, `requestedReviewersEdge`) are walked
  like every payload: the pull request or issue is own, what it reaches beyond its repository
  is identity only, an owner's other fields need `account`.

**`agentAssignment` is refused.** `replaceActorsForAssignable` takes an `agentAssignment`
(`targetRepositoryId`, `baseRef`, `customAgent`, `customInstructions`) for the coding agent
that assigning Copilot starts. gh sends none. Its ID would be resolved like any other, but
what GitHub reads in `baseRef` and the other strings was not tried, and the house rule is to
pass on nothing that was not needed and looked at: an input with a non-null `agentAssignment`
is refused (403). `createIssue`, `updateIssue` and `addAssigneesToAssignable` take the same
input and passed it on as a plain write before (independent review, 2026-12-23): it is
refused in all four (`TestAgentAssignmentRefused`).

**What the owner should know (not changed here).** Assigning `copilot-swe-agent[bot]` (gh's
`--assignee @copilot`) asks GitHub's coding agent to work on the issue in its repository, on
the owner's Copilot allowance; asking `copilot-pull-request-reviewer[bot]` for a review
(`--reviewer @copilot`) asks for an automated review of the pull request. What those agents
then do is GitHub's and was not tried here. Both requests could already be made under `write`
before this change, through the ID mutations and the REST routes above, and both concern the
repository the grant covers, so no capability was added. If starting an agent should be a
card of its own, that is a new capability on all of those routes, and the owner's call.

**Accepted residual.** GitHub's error for a login or team it will not accept may tell a host
with a `write` grant whether a user or a team of that name exists and can be asked on the
granted repository. User names are public; a team name in an organisation the owner belongs
to is the only new fact, and the ID form told the same.

**Left out.**

- `agentAssignment`, as above.
- The lookups gh's interactive prompts make to suggest reviewers and assignees were not part
  of this change; the audit ran gh with flags, not prompts.

**Tests.** `ghscope` `TestReviewersAndAssigneesByLogin`: gh's eight documents as sent (users,
a team, the two Copilot bots, on a pull request and an issue), the ID forms, a pull request
or issue of another repository (not covered by a grant for the first), a `read` grant, IDs
that resolve to nothing or to a gist, every `agentAssignment` shape, an unknown input field,
and payload selections that stay inside, need `account`, or are refused.
