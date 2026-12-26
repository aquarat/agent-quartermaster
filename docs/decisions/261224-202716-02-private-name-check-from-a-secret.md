# The release workflows take the private-name patterns from a secret, and say so when there is none

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0; the two secrets it
  asks for are the owner's to set
- Status: built, not released yet; the workflows were not run (they run only on a forge)
- Changes: `Makefile` (`check-private`), `.github/workflows/release.yml`,
  `.forgejo/workflows/release.yml`, `docs/UPDATES.md` ("CI")

**What was wrong.** `make check-private` keeps an installation's own names out of the tree.
Its patterns are private, so they live in an untracked file or an environment variable.
Neither release workflow supplied one: GitHub's never ran the check, and the second builder
ran it from a clone without the file, where it printed "nothing checked" into a log and
passed. The release pipeline looked as if it checked and did not.

**Decision.**

1. Both workflows have one step for it, before the tests and the build. It reads the Actions
   secret `AQMAS_PRIVATE_PATTERNS` (one extended regex per line) and runs
   `make check-private`.
2. **No secret, no failure.** A fork, or an installation with no such names, has nothing to
   check: the step says that nothing was checked (a notice on GitHub) and passes. Silence was
   the defect, not the absence of patterns.
3. **With the secret, the check gates the release.** A match fails the build before anything
   is published. So does a line git cannot use as a pattern: before, `git grep`'s error was
   read as "no match" and reported as clean.
4. **The log gets file names only** (`AQMAS_PRIVATE_QUIET`): GitHub's job log is public for a
   public repository, and the matching line would print the name next to a finger pointing at
   it. git's own messages are dropped there too, since they quote the pattern. Locally the
   check prints the lines as before.
5. **The secret stays in that step.** It is not passed to the tests or the build, which load
   third-party code; `make vet` inside the second builder's test run therefore still reports
   "nothing checked" for itself, and the test `TestNoPrivateNamesInTree` is still skipped
   there. The step above them is the check.
6. **Blank lines and surrounding space are dropped** from the patterns, as the Go test
   already does: a secret pasted with a stray space on a line would otherwise match every
   line of the tree.

**Limit.** A release build runs after the commit is pushed and mirrored, so this stops a
release, not a publication. The check that prevents one is `make vet` before pushing.

**Alternative left to the owner:** fail the build when the secret is absent, on the forges
that are known to have patterns. It was not done because the workflows are generic (they
name no installation) and must pass where there is nothing to check.
