# GitHub: the notice of a write is decided by the rule that recognises the call

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0; the two
  additions (auto-merge, merge queue) await the owner's confirmation
- Status: accepted
- Changes: `docs/GITHUB.md` §3.2 step 7 and §3.4, `docs/API.md` "Audit and notifications"

`GITHUB.md` §3.2 says aqmasd pushes a notice for pushes, merges and approvals. The condition
looked for `/merge` in the route text of the audit row. That text keeps the first word after
the repository and shortens the rest, so `PUT /repos/{o}/{r}/pulls/{n}/merge` read `pulls/…`,
and a GraphQL route reads `POST api.github.com/graphql mutation mergePullRequest`: neither
holds `/merge`. Only `POST /repos/{o}/{r}/merges` produced the notice. A pull request merged
through the proxy, over REST or as `gh pr merge` does it, was not announced.

**Decided.**

1. What a write is announced as is a field of the classification (`Need.Notices`), set where
   the call is recognised and never derived from the route text: a push (`git-receive-pack`);
   a merge (`pulls/{n}/merge` and `merges` over REST; `mergePullRequest` and `mergeBranch` over
   GraphQL); an approving review (the `approve` capability, as before).
2. A REST merge is known by its path whatever the write method. GitHub has taken one method
   for another on other routes; whether it does here was not tried, and the notice does not
   depend on it.
3. `enablePullRequestAutoMerge` and `enqueuePullRequest` are announced too ("set a pull request
   to merge automatically", "queued a pull request to merge"). After either, GitHub merges
   with no further call through aqmas, so without them a merge the host started would again
   arrive unannounced. Alternative: announce only the calls that merge at once, and leave
   these two to the audit log.
4. One operation can do several of these (an approving review and a merge in one GraphQL
   document): the notice names each, "approved a pull request and merged".
5. The text is the host, what it did and the Ref of the grant's request, then after `: ` the
   repositories and the detail, which the caller chose and which alone is shortened
   (`261224-202650-01-applied-notice-text.md`): `aqmas: build-1 merged [ref ABC123]: acme/web
   pulls/7/merge`. The words changed from "merged in" to "merged".
6. A REST pull request merge adds `pulls/{n}/merge` to the audit row's detail (the number only
   when it is one), since the route template does not say that it was a merge.
7. The audit route of a GraphQL mutation lists every mutation the operation runs. It listed
   only fields written directly in the operation, so a mutation spread from a fragment
   (`mutation { ...F }`) was audited with no name. The classification already read fragments.

**Not known.** The notice is sent when GitHub answers with a status below 300. A GraphQL
answer and git's answer to a push can report a refusal inside a 200; aqmasd does not read
answers, so such a call is still announced. Not exercised against GitHub.

**Tests.** `TestNotices` (classification: REST, GraphQL direct and through fragments, push,
approval, the calls that get none), `TestGitHubWriteNotices` (through the proxy: a pull
request merge, a branch merge, a push, a read), `TestGitHubWriteNoticeText`.
