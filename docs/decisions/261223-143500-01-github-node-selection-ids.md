# GitHub GraphQL: ID arguments inside a `node(...)` selection are resolved, not refused (`gh pr checks`)

- Date: 2026-12-23
- Decided by: the owner asked for the gaps in gh's coverage to be closed (an audit ran gh
  2.103.3's commands through the catalogue); a contributor (AI agent) for the rule and the
  alternatives turned down
- Status: accepted, released in 0.27.0
- Changes: `docs/GITHUB.md` §3.3 (replaces "ID arguments inside a `node(...)` selection are
  refused")

**Problem.** `gh pr checks` asks

    query PullRequestStatusChecks($id: ID!, $endCursor: String) {
      node(id: $id) { ...on PullRequest { statusCheckRollup: commits(last: 1) { nodes { commit {
        statusCheckRollup { contexts(first:100,after:$endCursor) { nodes {
          ...on StatusContext { …, isRequired(pullRequestId: $id) }
          ...on CheckRun { …, isRequired(pullRequestId: $id) } } } } } } } } }

and was refused: "node ID arguments inside node(...) selections cannot be attributed; query
them separately". gh has no other form of the command.

**Why the refusal existed.** The catalogue's guarantee for IDs is: every ID-typed value in a
call is resolved, and its repository is one the call touches (or it is an owner, a ProjectV2
node with `account`, an organisation's ruleset with `org`); nothing goes to GitHub with an ID
that was not attributed. IDs are resolved once, in one `nodes(ids:)` lookup. A `node(...)`
selection can only be walked after that lookup, because the walk needs the node's type and
whether it belongs to a repository; so an ID argument met during that walk came too late for
the resolution. Rather than resolve a second time, the call was refused. The refusal was
about that order, not about such arguments being dangerous: the same field under
`repository(owner, name) { pullRequest(number:) { … isRequired(pullRequestId: X) } }` was
always accepted, with `X` resolved and its repository touched.

**What.** Before the resolution, the selection of every `node(...)` and `nodes(...)` field is
read once for the ID-typed arguments of its fields (through inline fragments and named
fragments, each fragment once; `@skip` and `@include` are not evaluated, so a skipped field's
ID counts). Those IDs go into the one resolution with the call's other IDs and are attributed
by the same rules. Then the selections are walked as before. The walk meets the same
arguments again; any that was not attributed in the first pass refuses the call with the old
message. That check cannot fire unless the two passes disagree, and is kept so that a
disagreement fails closed.

So an ID argument inside a `node(...)` selection now means what it means everywhere else:

- it resolves to a node of a repository → the call touches that repository, and the grant
  must cover it (for `gh pr checks` it is the pull request's own, already touched);
- it resolves to an owner → nothing more; to a ProjectV2 node → `account`;
- it resolves to nothing, or to a node of no repository (a gist) → refused;
- it is not a non-empty string → refused; more than 100 IDs in a call → refused.

**Why the guarantee holds.** Attribution of an argument never widens what a selection may
read: the own-and-foreign rules judge every field as before, by its parent type and the edge
it follows, and an argument's repository is added to what the grant must cover, never to
what is own. A field that takes an ID and answers about that object (`isRequired` says
whether the check is required for that pull request, which is that repository's branch
protection) is therefore covered: the grant includes the argument's repository or the call is
not made. One lookup is still made per call, and the 100-ID limit counts these IDs too.

**Alternatives turned down.**

- *Accept only an ID that the call already names outside the selection* (gh's case: the same
  `$id`). Narrower, but a second rule for the same argument depending on whether the query
  starts at `node` or at `repository`, and it buys nothing: an ID of another repository is
  accepted under `repository(...)` today, with that repository required.
- *Accept only IDs that resolve into a repository the call already touches.* The same
  objection, and "already" would depend on the order of top-level fields.
- *Resolve a second time after the walk.* A second upstream lookup per call for no gain.
- *List `isRequired` as an exception.* The embedded schema has other ID-typed arguments on
  fields below nodes; a list would need care at every schema refresh, the general rule does
  not.

**Left out.** Nothing gh sends needs more. URL-typed arguments inside selections stay
refused as before.

**Tests.** `ghscope` `TestNodeSelectionIDs`: gh's document as sent (one resolution); an inner
ID of another repository (both repositories needed, a grant for one does not allow it), one
that resolves to nothing, a gist, an empty string, null, by variable; through fragments
spread once and twice and under `nodes(ids:)`; inside the selection of an owner node; content
beyond the node still refused with an attributed argument beside it; the same argument under
`repository(...)`.
