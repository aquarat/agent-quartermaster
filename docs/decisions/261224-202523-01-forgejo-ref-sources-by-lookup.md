# Forgejo: what a branch, tag or release starts from is looked up and sent by its full name

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0. The two choices
  under "For the owner" await the owner's confirmation.
- Status: accepted, not yet released
- Changes: `docs/FORGEJO.md` §3.1 and §5, `docs/AGENTS.md`; `fjscope.Resolver.RefExists`

## The problem

`docs/FORGEJO.md` §5 says a branch, tag or release is made only from a branch or tag of the
repository by name, never from a pull request's ref or a commit ID, because Forgejo does not
refuse ref updates that change workflow files: a branch or tag made at such a commit is a push
that runs the commit's workflow files with the repository's secrets, which is what the
`workflows` capability gates.

The check was on the name's form only (`refOK`): no `refs/pull/` or `refs/for/`, no revision
expression, no string of 7 or more hex digits. Forgejo resolves these fields the way
`git rev-parse` does, and git reads more than that as a commit ID: an abbreviation of 4 to 6
hex digits, and anything that ends in `-g` and an abbreviated ID (the output of
`git describe`), also after `refs/heads/` when no such ref exists. A plain name is ambiguous
in another way too: git tries `refs/NAME` before `refs/tags/NAME` and `refs/heads/NAME`, so
`NAME` can be a ref outside both (a migrated repository keeps its upstream's refs) even when
a branch has that name.

## Decision

For `old_ref_name` and `old_branch_name` (`POST …/branches`), `target` (`POST …/tags`) and
`target_commitish` (`POST …/releases`, `PATCH …/releases/{id}`):

1. **The name must be a branch or tag the repository has.** The broker asks Forgejo
   (`GET …/branches/{name}`, then `GET …/tags/{name}`; only the one named when the caller wrote
   `refs/heads/…` or `refs/tags/…`) and requires the answer to carry the same name. Each
   lookup counts against the grant's hourly calls and is not cached. No answer, or another
   answer than "found" or "not found", refuses the call.
2. **Forgejo is sent the full name** (`refs/heads/NAME` or `refs/tags/NAME`), which git reads
   in one way. A plain name is the branch when there is one, else the tag. The field is
   written under its exact name whatever the case of the caller's key.
3. **`old_branch_name` goes on as `old_ref_name`** with the branch's full name (it names a
   branch only). Both fields with a value in one call is refused (400): which of them Forgejo
   prefers is not something the decision should rest on.
4. **A name git could read as a commit ID is refused whatever exists**: 4 or more hex digits,
   or an ending of `-g` and 4 or more hex digits, plain or after `refs/heads/` or
   `refs/tags/`. Between the lookup and Forgejo's own resolution the branch can be deleted,
   and then git falls back to reading the name as an ID. The earlier refusals (pull request
   and AGit refs, other `refs/` namespaces, revision expressions) stay, and a name with an
   empty, `.` or `..` segment or a control character is refused before any lookup.
5. An empty or absent field is the default branch, as before, with no lookup.

## Consequences

- One or two more calls to Forgejo for each of these writes.
- Forgejo's answers show the full name where they echo the field: a release made with
  `target_commitish: main` is stored with `refs/heads/main`.
- A branch or tag whose name is 4 or more hex digits (`cafe`, `2024`) or ends in `-g` and hex
  digits cannot be the source of these calls. Names of 7 or more hex digits already could
  not. Git over SSH is not affected.
- What a caller could do before and cannot now: start from anything that is not a branch or
  tag (`HEAD`, `heads/main`, `tags/v1`, a ref in another namespace).

## Not exercised against Forgejo

How Forgejo resolves each field, that `refs/heads/NAME` is accepted in all of them, and what
its web pages show for a release whose target is a full ref name were not tried against a
Forgejo. The classifier and the broker's lookups are tested against stand-ins.

## For the owner

- **The full name in a release's `target_commitish`.** The alternative is to send plain names
  for releases and rely on the form checks alone there; it keeps Forgejo's display as before
  and leaves the ambiguity of plain names for that field.
- **Hex-like names stay refused even with `refs/heads/` in front.** With the lookup and the
  full name, a branch called `cafe` could be allowed (git cannot read `refs/heads/cafe` as an
  ID); it is refused so that the outcome does not depend on Forgejo passing the field to git
  untouched.
