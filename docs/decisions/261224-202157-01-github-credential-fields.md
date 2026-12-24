# GitHub GraphQL: fields that answer with a credential are refused; the commit e-mail fields need `user`

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0. Which capability
  the e-mail fields need, and refusing rather than gating the clone token, await the owner's
  confirmation
- Status: accepted, not yet released
- Changes: `docs/GITHUB.md` §3.3 ("Owners", "Fields refused whatever the grant", "Accepted
  residual")
- Narrows `261130-150000-01-github-review-fixes.md` (what an own object returns is read in
  full): two exceptions and two fields behind a capability

**Problem.** A repository the call touches is "own", and every scalar of an own object was
read freely. Three scalars of `Repository` are not the repository's data:

- `tempCloneToken` is, in the schema's words, a "temporary authentication token for cloning
  this repository". A host with `read` on a private repository could ask for it and then
  fetch the repository from GitHub directly: from any address, with no check per call, no
  audit row and no rate limit, and after the grant was revoked, for as long as GitHub honours
  the token. That is against what the documents promise of a grant ("the token stays on the
  bastion; revoking stops the next call"). The rule for an owner's repository list already
  refused this field by name.
- `viewerPossibleCommitEmails` and `viewerDefaultCommitEmail` answer with the token owner's
  e-mail addresses. Everywhere else those are behind the high-risk capability `user`
  (`GET /user/emails`; the repository list refuses both fields for that reason).

**What.**

- `Repository.tempCloneToken` is refused whatever the grant (403 `refused`), on a granted
  repository, in a mutation's payload and in a limited search result alike. The check is
  made on the field as validation matched it to its type, so an alias, a directive, an inline
  or a named fragment changes nothing.
- `EnterpriseIdentityProvider.recoveryCodes` (single sign-on recovery codes) is refused the
  same way. It was reachable with `account` through `enterprise { ownerInfo {
  samlIdentityProvider } }`; GitHub answers it only to an enterprise owner whose token has an
  enterprise scope, which is not among the recommended ones.
- The two e-mail fields need `user`, on top of `read` on the repository.

**Why refuse, not gate.** No capability describes "a credential that works without aqmas",
and none should: the point of the proxy is that the token never reaches a host. Cloning
works through `aqmas gh -- git clone`, which is checked and audited call by call. The earlier
decision that accepted tokenised download URLs in answers (`261130-163000-01`, item 8) rested
on each being good for one object the granted call had already returned, for minutes; a clone
token is the whole repository, later pushes included, for its lifetime.

**A list, kept honest by a test.** The refused fields are a short table
(`refusedFields`). `TestCredentialFieldsJudged` walks the embedded schema: every output field
of an object or interface type whose name contains `token`, `secret`, `password`,
`passphrase`, `recoverycode`, `credential`, `privatekey` or `apikey` must be in that table or
in the test's own list of fields that were looked at, with a reason (a DNS challenge for
domain verification, booleans and dates about tokens, lookups that take a token as an
argument). A schema refresh that brings a new such field fails until someone judges it. The
name pattern is a net, not a proof: a credential under an unrelated name would pass it.

**Not done: REST answers.** GitHub's description of a REST repository object names a
`temp_clone_token` member. aqmasd passes answers on unread (it streams them), so there is
no place to remove a member, and building one means parsing and rewriting every JSON answer
of every route that can hold a repository object (lists, search, pull requests with their
head and base, events). That is a larger change with its own risks and was left out;
`docs/GITHUB.md` says so under "Accepted residual". Whether a classic token's REST answers
carry a value there was not checked against GitHub.

**For the owner.**

- The e-mail fields could be refused outright instead of needing `user`; `user` was chosen
  because that is where the same addresses already are.
- If REST answers do carry a clone token, the choice is between a response filter for
  repository objects and accepting it in writing.

**Tests.** `ghscope` (`fields_test.go`): the clone token by seventeen routes (alias, fragments
of every kind, directives, `node`, `nodes`, an issue's repository, a search result, a
mutation's payload), each checked to be refused by this rule; the e-mail fields need `user`
and are named as the missing flag; both tables name fields of the embedded schema; the
schema check above. Not tested: GitHub itself.
