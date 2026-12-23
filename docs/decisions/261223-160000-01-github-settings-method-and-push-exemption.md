# GitHub: a repository's settings only by PATCH; the push exemption only on the git host

- Date: 2026-12-23
- Decided by: a contributor (AI agent), from two findings of the independent review of the
  encoded-slash change (`261223-143507-01`); both are in rules older than that change
- Status: accepted, released in 0.27.0
- Changes: `docs/GITHUB.md` §3.3

**Settings by another method.** `PATCH /repos/{owner}/{repo}` needs `admin`, and `delete`
with another `name`; `DELETE` needs `delete`. Any other write method on the same path
(`POST`, `PUT`) fell through to a plain `write`. GitHub has accepted `POST` where it documents
`PATCH`; whether it still does for this route was not tried against GitHub. If it does, a
`write` grant could change a repository's settings, visibility or name. Those methods are now
refused on `/repos/{owner}/{repo}` and `/repositories/{id}` (403 `refused`); nothing gh sends
uses them there.

**The same for routes decided on a POST's body** (second independent review, 2026-12-23):
`forks`, `generate`, `pulls`, `pulls/{n}/reviews` and `pulls/{n}/reviews/{id}/events` read the
body only for `POST` (the fork's or new repository's name, the head's repository, a review's
`APPROVE`). `PUT`, `PATCH` and `DELETE` on exactly those paths passed as a plain write with
the body unread; they are refused now. Whether GitHub takes them was not tried.

**The push exemption.** A call whose body the decision reads may carry no query string and no
`Content-Encoding`, except a push (`git-receive-pack`, whose query and coding are git's own).
The exception was recognised by the path's ending on any host, so on the API a repository
named `git-receive-pack` was exempt: `PATCH /repos/acme/git-receive-pack?name=x` reached the
settings rule with a query string GitHub might read in the body's place. The exception now
applies on the git host only.

**Tests.** `TestREST`: settings by `POST` and `PUT`, by ID too, and the repository named
`git-receive-pack`.
