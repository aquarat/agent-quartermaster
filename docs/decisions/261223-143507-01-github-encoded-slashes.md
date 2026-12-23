# GitHub: an encoded slash (`%2F`) is accepted in the ref, branch, tag, label or file path that ends a listed REST route

- Date: 2026-12-23
- Decided by: the owner asked for the gaps an audit of gh 2.103.3 found in the GitHub proxy to
  be closed; a contributor (AI agent) for the rule, the list of routes, the refusals, the
  branch-protection change and what was left out
- Status: accepted, released in 0.27.0
- Changes: `docs/GITHUB.md` §3.2, §3.3 ("Paths"), §5, §6

**Problem.** The catalogue took its path rules from the Cloudflare proxy: any segment that
decodes to a value with `/` in it is refused (400 `bad_path`). gh builds every REST path from
components it percent-encodes one by one, so a ref, a branch, a tag or a file path with a
slash arrives as one segment with `%2F` in it:

    DELETE /repos/acme/web/git/refs/heads%2Ffeature            gh pr merge|close --delete-branch
    DELETE /repos/acme/web/git/refs/tags%2Fv1.0.0              gh release delete --cleanup-tag
    GET    /repos/acme/web/git/ref/tags%2Fv1.0.0               gh release verify
    GET    /repos/acme/web/contents/.github%2Fworkflows%2Fci.yml   gh workflow view --yaml
    GET    /repos/acme/web/rules/branches/feat%2Fx             gh ruleset check feat/x
    GET    /repos/acme/web/branches/feat%2Fx                   gh api

All were refused, the first two after gh had already merged or closed the pull request or
deleted the release.

**What.** On `api.github.com`, under `/repos/{owner}/{repo}/` and `/repositories/{id}/`, the
segments after one of these route words may hold `%2F`:

    branches   commits   compare   contents   git/ref   git/refs   git/matching-refs
    labels   readme   releases/tags   rules/branches   tarball   zipball

Such a segment is read as the segments it names. `git/refs/heads%2Ffeature` gives the rules
the segments `git refs heads feature`, exactly what `git/refs/heads/feature` gives them, so a
call is classified the same whichever way its tail is written
(`TestEncodedSlashSameAsPlain`: every listed route, six methods, 23 tails, four ways of
encoding). The rules that read a tail already joined its segments with `/`: `PUT|DELETE
contents/.github%2Fworkflows%2Fci.yml` needs `workflows`, `compare/main...evil%3Aother%3Aa%2Fb`
touches `evil/other`, `compare/main...evil%3Aa%2Fb` is refused as a fork that cannot be
attributed.

**Where the list comes from.** GitHub's REST description (`github/rest-api-description`,
read 2026-12-23) marks the path parameters that may span segments with `x-multi-segment`.
Under `/repos/{owner}/{repo}` those are `branches/{branch}` (with `/protection/...` and
`/rename` after it), `commits/{ref}` (with `/status`, `/check-runs`, ... after it),
`compare/{basehead}`, `contents/{path}`, `git/ref/{ref}`, `git/refs/{ref}`,
`git/matching-refs/{ref}`, `readme/{dir}`, `releases/tags/{tag}`, `rules/branches/{branch}`,
`tarball/{ref}`, `zipball/{ref}`, and four named by SHA or digest (`git/commits`, `git/trees`,
`statuses`, `attestations`), which are left out: nothing sends a slash there. `labels/{name}`
is not marked, but a label's name may hold a slash (`kind/bug`) and gh sends it encoded
(`gh label edit|delete`); no rule reads anything after `labels`.

**Why this is sound.**

- *The repository.* The exception applies only when the owner and repository segments (or the
  numeric ID) carry no percent-encoding at all and the route words match as written (in any
  case, as the catalogue reads them). An encoded slash before the tail, in the owner, the
  repository, the ID or a route word (`git/refs%2Fheads%2Fx`), is refused as before. The
  repository a call touches therefore still comes from literal segments, and from the tail
  only where it already did (compare).
- *No rule moves.* The rules of `repo()` key on the first one or two segments after the
  repository, which on a listed route are literal route words or the first piece of the tail
  with no rule attached. Rules that read a later position (`environments/{name}/secrets`,
  `actions/secrets/...`, `issues/{n}/sub_issues`, `pulls/{n}/reviews`, `check-runs/{id}/rerequest`)
  are on routes that are not listed, where an encoded slash stays refused. The one positional
  rule on a listed route was branch protection (`branches/{branch}/protection` → `admin` for a
  write), read at a fixed position; see below.
- *What GitHub sees.* GitHub matches the route on the escaped segments and decodes, once,
  inside a parameter (independent review, 2026-12-23, anonymous reads of a public
  repository: `branches/master%2Fprotection` is a branch named `master/protection`, not the
  protection route; `git/refs%2Fheads%2Fmaster` is no route; `%256d` is not decoded twice;
  `x%2F..%2Fmaster` is not normalised). The catalogue reads `%2F` as a separator as well, so
  it sees every route word GitHub sees and possibly more: its reading asks for at least what
  GitHub's needs, never less (`PUT branches/main%2Fprotection` needs `admin` here and is no
  route there). The two rules that read a name (`workflowPath`, compare) join the tail and
  get the same string either way. **A new rule that reads a position on a listed route must
  hold under both readings.** A dot segment, an empty segment, a backslash or a NUL after decoding is refused
  (`a%2F..%2Fb`, `a%2F%2Fb`, `%2Fa`, `a%2F`, `a%5Cb`), whatever a server would make of them:
  if GitHub normalised `contents/a%2F..%2F..%2F..%2Fevil%2Fother%2F...` after decoding, the
  call would leave the repository, so no such path is forwarded. A tail that still holds a
  percent-escape after decoding (`heads%252Ffeature`) is refused as encoded twice: a server
  that decoded once more would read another path than the one classified. That check is new
  for these tails also when no slash is encoded (before, `contents/a%252Fb` was forwarded as
  a file named `a%2Fb`); a name that really holds `%` followed by two hex digits cannot be
  addressed on these routes.
- *What is forwarded.* The path as received, byte for byte (`%2F` stays `%2F`): the bytes
  the decision read are the bytes GitHub gets (`TestGitHubEncodedSlash` reads the request
  target on the wire). Go's URL type rebuilds the escaped path from the decoded one when a
  target holds a byte it would escape (`"`, `|`, `<`, a raw byte above 0x7f), which turned
  every `%2F` into `/` before the catalogue saw the path (found by the independent review;
  the rebuilt path was what was judged and forwarded, so nothing was mis-attributed, but an
  encoded slash was accepted anywhere). aqmasd now refuses a target that differs from Go's
  escaped path (400 `bad_path`). Rewriting `%2F` to `/` was considered and rejected: on
  `labels/{name}` and wherever GitHub matches one segment, the two differ, and the proxy
  would turn a call that works into one that does not.
- *What rests on GitHub.* That in these parameters `%2F` means the `/` of a name, as its
  description says and the anonymous reads showed for branches and refs. If GitHub read
  `X%2FY` on one of these routes as something the path `X/Y` does not need, the
  classification would be short; nothing found says so. No write and no call with the
  owner's token was made for this work, so the write routes were not tried against GitHub.

**Branch protection.** `branches/{branch}/protection` is multi-segment in GitHub's
description, so `PUT /repos/o/r/branches/release/1.0/protection` is a route GitHub serves
with plain slashes too. The rule looked for `protection` in the third position only, so that
call, and now `branches/release%2F1.0/protection`, needed only `write`. The rule now takes
`protection` anywhere after the first segment of the branch's name for the route word. A
branch that has a segment named `protection` (`x/protection/y`) needs `admin` for any write
under `branches/`, which errs on the safe side. Whether GitHub accepted the plain form before
was not tried; the gap was in the rule either way.

**Left refused.**

- An encoded slash on every other route, among them `environments/{name}/...` (an environment
  named `prod/eu`): the secrets and variables rules read the position after the name, and
  listing the route would mean rewriting them. `gh secret set --env prod/eu` stays refused.
- `issues/{n}/labels/{name}`, `actions/workflows/{file}`, `git/trees/{ref}`: nothing gh sends
  needs them.
- `github.com` (git, LFS, archives, raw files) and `uploads.github.com`: no encoded slash.
- The Cloudflare proxy is unchanged.

**Tests.** `ghscope` (`encodedslash_test.go`): gh's paths, the capability and repository
rules through the encoding, the refusals (the repository and route words, unlisted
routes, dot and empty segments, backslashes, NULs, double encoding, the other hosts), the
same-as-plain comparison, grants that do and do not cover a call. The broker
(`TestGitHubEncodedSlash`): what GitHub receives, `no_grant` with the flags for a workflow
file, branch protection, a compare and another repository, and refusals that reach nothing.
The local proxy (`TestGitHubProxyEncodedPath`): the escaped path and query reach the broker
byte for byte. Interop: a `contents` write with `%2F` read back under its plain path, and the workflow
refusal (added, not run for this change: the coordinator runs the suite).
