Superseded by 261130-120027-06-github-hosts-fixed.md

# The GitHub API base is fixed in the code; tests use Options or a build tag

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), for the lead's and owner's review
- Status: proposed (design in `docs/GITHUB.md` §8)

Production code talks only to `https://api.github.com` and `https://github.com`; `api_base` is
signed on every card. There is no configuration key for it. Go tests pass a fake base through
`Options`; interop builds the binaries with a `fakegh` build tag, which adds a flag accepting a
loopback base only.

Why: whoever receives the App JWTs can mint tokens for every installation for up to ten minutes,
so the base must not be changeable by a configuration edit, an environment variable or the
page; a release binary has no override at all. GitHub Enterprise Server is out of scope; adding
it later means a signed per-item base, not a configuration key.
