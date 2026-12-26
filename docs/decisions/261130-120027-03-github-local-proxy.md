Superseded in part by `261224-204859-01-github-placeholder-token.md` (`GH_TOKEN` is a placeholder of its own, not the proxy's bearer)

# `aqmas gh`: a TLS-terminating loopback proxy with a per-run CA

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), for the lead's and owner's review
- Status: proposed (design in `docs/GITHUB.md` §3.1-3.2)
- Replaces: `261130-104617-02-github-token-delivery.md`

`aqmas gh -- CMD` starts a forward proxy on `127.0.0.1` (per-run bearer as proxy credentials)
with a per-run CA (key in memory only, name-constrained to the GitHub hosts). `CONNECT` to
`github.com`, `api.github.com` or `uploads.github.com` is terminated and each request forwarded
to `ANY /gh/{host}/{path}` on the agent API with mTLS and the grant; every other host gets a
blind tunnel. The child gets `HTTPS_PROXY`, a CA bundle (system roots plus the run's CA) in
`SSL_CERT_FILE`/`CURL_CA_BUNDLE`/`REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, git configuration
scoped to `https://github.com/` through `GIT_CONFIG_*` (proxy, CA file, an emptied credential
helper list, SSH remotes rewritten to HTTPS), and the bearer as `GH_TOKEN` because gh needs a
token to run. aqmasd injects the PAT, never follows redirects and refuses what the grant does
not cover.

Why: remotes, URLs and tools stay unchanged and one mechanism covers REST, GraphQL, git, LFS and
uploads. Rejected: gh's enterprise mode against a loopback host (gh would treat every repository
as another host's, and it does not help git or curl); rewriting git URLs to plain-HTTP loopback
(git only). Known gap: Go programs on macOS (gh) ignore `SSL_CERT_FILE`, so gh does not trust the
per-run CA there; to be resolved before macOS hosts use `aqmas gh` with gh (open question).

The App design's restart residual is gone: grants live on the bastion and revocation stops the
next call.
