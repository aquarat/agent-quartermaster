# Release workflows: the UI flow tests run, no install scripts, and the second builder's tests see no job environment

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0; pinning the
  second builder's image by digest is left to the owner (point 4)
- Status: built, not released yet; the workflows were not run (they run only on a forge)
- Changes: `.github/workflows/release.yml`, `.forgejo/workflows/release.yml`, `Makefile`
  (`test`), `docs/UPDATES.md` ("CI")

1. **The UI flow tests run in both workflows and in `make test`.** `TestUIFlows`,
   `TestUIFlowsCloudflare` and `TestUIFlowsVetting` are the tests that drive the Go broker
   with the approval page's own code. They are skipped unless `AQMAS_WEB_DIR` names a `web/`
   checkout, and nothing set it, so no release was ever gated on them. Both workflows now set
   it for `go test`, after the web dependencies are installed (the tests import `web/src` and
   need `web/node_modules`, not the built bundle). On GitHub that moves `go test` behind
   `bun install`; the order install, test, `make release` is the one the second builder
   always had, so the build's inputs are the same on both. `make test` sets the variable when
   `web/node_modules` exists and says that the tests are skipped when it does not.
2. **No package script at install.** The second builder's `bun install` gains
   `--ignore-scripts`, which GitHub's workflow, the installer's sandbox and `make release`
   already had, and `make build` (which the interop run uses) now installs that way by
   default. Neither the web tests nor the build need an install script. `make release`
   passes the same flags as before. One install is left as it was: the migration interop
   builds an old tag with that tag's own commands.
3. **The second builder's tests, interop run and build start with an empty environment**
   (`env -i`, then `HOME` and `PATH`). They ran with the whole job environment, in which a
   Forgejo or Gitea runner places its own tokens and service addresses; whether one of them
   can write to the repository depends on the forge's version, which was not established.
   The tests load third-party development dependencies, so they get nothing they do not
   need. A runner that depends on more there (proxy variables, for instance) must add it to
   that line: the price of an allowlist. The suite was run that way in a container, not on a
   runner.
4. **The image stays named by tag for now.** The second builder's jobs run in
   `node:24-bookworm`, and the `publish` job gives its last step a token that can write
   releases. Every action is pinned by commit; the image is not, so whoever can change what
   the tag resolves to for that runner is in the same position. The fix is a digest
   (`node:24-bookworm@sha256:...`) in both `container:` lines. It was not written here
   because the digest was not at hand without asking the registry, and an invented or stale
   one is worse than none; the workflow and `docs/UPDATES.md` say that the tag is unpinned and
   how to pin it. Awaits the owner.
5. **The `publish` job is unchanged**: it checks out nothing, verifies the artefact against
   its manifests, and only its last step holds the token.

`TestReleaseWorkflows` (package `ci`) reads both workflow files and fails when a
`bun install` lacks `--ignore-scripts`, when `go test` runs without `AQMAS_WEB_DIR` or before
the install, when the private-name step is missing, or when the second builder's run loses
`env -i`.
