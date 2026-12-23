# GitHub attachments (`gh ... --attach`) need write on the repository `repository_id` names

- Date: 2026-12-23
- Decided by: the owner chose the issue (Forgejo #28, whose text proposed the route, the
  lookup and `write` without a capability); a contributor (AI agent) for the strict query, the
  refusal statuses, the 100 MiB limit and what was left out
- Status: accepted, released in 0.27.0
- Changes: `docs/GITHUB.md` §2.2, §2.5, §3.3, §6; `docs/AGENTS.md` (GitHub)

**Problem.** `gh` 2.99.0 and later take `--attach FILE` on `pr create|edit|comment` and `issue
create|edit|comment`. gh reads the repository's numeric ID and the viewer's permission, uploads
each file with

    POST https://uploads.github.com/user-attachments/assets?name=…&content_type=…&repository_id=…

(the body is the file, `Content-Type: application/octet-stream`), and writes the `url` of each
answer into the Markdown body. The proxy served only release assets on that host and refused
the upload, so `gh pr create --attach` made no pull request and the other commands left the
body unwritten.

**What.** `POST uploads.github.com/user-attachments/assets` is a route of the catalogue: it
touches the repository `repository_id` names and needs `write` there, no capability. An
attachment is part of writing an issue, a pull request or a comment, which `write` already
allows; a file it could carry out could as well go into a comment, a commit or a release asset
under the same grant.

**Attribution.** The path names no repository, so the decision rests on the query alone, and
the query is read strictly:

- exactly `name`, `content_type` and `repository_id`, each once (the catalogue already refuses
  a repeated parameter and `key[]`); any other parameter is 400, so nothing GitHub might read
  as another way to name the target passes;
- `repository_id` is a positive decimal number without a sign, spaces or leading zeros, mapped
  to `owner/name` by the lookup `/repositories/{id}/...` already uses (`GET /repositories/{id}`
  with the main token, cached ten minutes per item, counted against the grant's hourly budget:
  a command with fifty attachments costs one lookup);
- `name` is a base name (no `/`, `\`, control or format character, not `.` or `..`, at most 255
  bytes); `content_type` is `type/subtype` in RFC 6838's restricted names, without parameters;
- GitHub gets the query rebuilt from those three (`Need.Query`), never the caller's string;
- the path must be written exactly `/user-attachments/assets` (no percent-encoding, no other
  case): the proxy chooses the body limit by it;
- the body is the file and nothing else (independent review, 2026-12-23): exactly one
  `Content-Type`, `application/octet-stream` (what gh sends), and no `Content-Encoding`;
  anything else is 400, and GitHub gets `Content-Type: application/octet-stream` without
  parameters. This is the first route attributed by a query parameter alone, and a form,
  multipart or JSON body naming `repository_id` (or `_method`) is something GitHub's stack
  might read; what it would do with one was not tested, so none is passed on.

**Refusals.** No `repository_id`, one that is not such a number, and one GitHub does not
resolve for the token: 403 `refused` (the call cannot be attributed), as the issue asked. A
resolved repository the grant does not cover, or a `read` grant: 403 `no_grant` with
`X-Aqmas-Needs` (`--repo owner/name`, `--access write`). A malformed `name` or `content_type`,
or an unknown parameter: 400. Refused uploads are audited like other refused writes; an
accepted one is a `github_write` row with the route and the repository. No notice is pushed
(notices are for pushes, merges and approvals).

**Media types are not a list.** gh sends one of eight image and video types and checks sizes
itself (10 MiB an image, 100 MiB a video). The proxy checks the shape of `content_type`, not
its value: which types and sizes an attachment may have is GitHub's rule and changes on
GitHub's side, and the grant already allows writing any bytes to the repository.

**Size.** At most 100 MiB (`ghaccess.MaxAttachmentBodyBytes`), gh's own largest; refused on the
declared length before any work (413). A body of undeclared length is cut off at that many
bytes, which have gone to GitHub as an unfinished request by then, and the caller hears 413
too (before, any stream cut off at its limit answered 502 "GitHub could not be reached";
that is fixed for git packs and release assets as well). Release assets and git packs keep
2 GiB.

**`gh pr edit` and overlapping fields.** The issue also asked for `gh pr edit --attach` to be
checked: it failed before any upload, as `gh pr edit` always had through the proxy, with
`Fields "name" conflict because they return conflicting types "String" and "String!"`. gh's
query selects `name` on a `User` (String) and on a `Team` (String!) inside one
`requestedReviewer`. The specification's rule "overlapping fields can be merged" refuses
that; GitHub accepts it (the two parent types cannot both apply), and the proxy's validator
followed the specification. The proxy now validates with every rule but that one
(`ghscope.LoadQuery`). The rule protects the shape of the answer, which is GitHub's to
enforce and which GitHub still enforces on the forwarded document. The catalogue's decision
does not rest on it: the walk visits every field of every selection and attributes each one,
whatever its alias, so two fields under one response name that reach two repositories need a
grant for both (`TestOverlappingFields`; the independent review put nineteen documents the
rule would have refused through the classifier, twelve of which now validate: each was
attributed to everything it reaches or refused). A narrower exception (only type conflicts, only
under exclusive parents) would have meant reading the validator's error texts or carrying a
copy of the rule; both were judged worse than leaving the rule to GitHub. The bound on fields
sharing a response name in one selection (12) stays. The Linear proxy keeps the full rule
set: nothing there has needed otherwise.

**Left out.**

- Other paths under `/user-attachments/` (GitHub's web page uploads documents through other
  routes): refused until something needs them.
- `*.ghe.com` upload hosts: the proxy serves the three github.com hosts only.
- Reading an attachment back: `https://github.com/user-attachments/assets/…` is a page of the
  website, which the proxy does not serve; a private repository's attachment cannot be fetched
  through `aqmas gh`.
- A redirect from the upload endpoint: the proxy never follows one and passes it to the
  caller. What gh then does with it was not tried; the token is not on the host either way.
- The lookup tells a host with any live grant the name of a repository from its ID
  (`X-Aqmas-Needs: --repo owner/name`), for every repository the owner's token can see, as
  `/repositories/{id}` already did.

**Tests.** `ghscope` (route table, the rebuilt query, grants that do and do not cover it), the
broker (`TestGitHubAttachment`: what GitHub receives, the lookup, audit, the four refusals, the
size limit), `fakegh` (the endpoint, comments and issue edits for gh's flows), and interop:
curl everywhere, and where `gh` is installed `--attach` on all six commands. The release
workflow's image has no `gh`, so those six run only where it is installed.
