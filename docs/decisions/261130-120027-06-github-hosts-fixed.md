# The GitHub hosts are fixed in the code; tests use Options or a build tag

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), for the lead's and owner's review
- Status: proposed (design in `docs/GITHUB.md` §6)
- Replaces: `261130-104617-05-github-api-base-fixed.md`

aqmasd forwards only to `github.com`, `api.github.com` and `uploads.github.com`, constants in
the code, and the local proxy terminates TLS only for those three. There is no configuration key
for them. Go tests reach a fake through `Options`; interop builds the binaries with a `fakegh`
build tag that adds a flag accepting a loopback address only.

Why: whoever receives the forwarded calls receives the owner's PAT, so the destination must not
be changeable by a configuration edit, an environment variable or the page. GitHub Enterprise
Server is out of scope.
