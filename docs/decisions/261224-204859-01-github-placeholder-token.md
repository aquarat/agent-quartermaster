# aqmas gh: GH_TOKEN is a placeholder of its own, not the local proxy's bearer

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of an independent review of the
  GitHub proxy
- Status: accepted, not yet released
- Supersedes in part: `261130-120027-03-github-local-proxy.md` ("the bearer as `GH_TOKEN`")
- Changes: `docs/GITHUB.md` §3.1 and §5

The local proxy of `aqmas gh` answers only requests that carry its per-run bearer as proxy
credentials; that is what keeps another user of the host, who can reach `127.0.0.1` as well,
from using the grant. The same value was handed to the command as `GH_TOKEN` and
`GITHUB_TOKEN`, because gh will not start without a token.

A GitHub token variable travels much further than a proxy URL. Tools put it into
`Authorization` for hosts the proxy only tunnels (`*.githubusercontent.com`, `ghcr.io`,
whatever a script names), and print it in debug output and logs. Whoever read it there and
could reach the loopback port could use the proxy, and so the grant, for the rest of the run.

The command now gets a separate per-run placeholder, `aqmas_placeholder_` followed by 32
random hex digits (the form `aqmas linear` already uses for `LINEAR_API_KEY`). It is no
credential anywhere: the proxy drops `Authorization` from every call as before and does not
compare it with anything. The bearer stays where a proxy credential belongs, in
`HTTPS_PROXY` and git's `http.proxy`.

**Residual.** A client that prints its proxy URL still shows the bearer to whoever reads that
output; `docs/GITHUB.md` §5 says so. The placeholder is recognisable and of another shape
than the value before (64 hex digits): gh and git do not look at its form.

**Not exercised.** Real `gh` with the placeholder: the package's `gh` test and the interop
scenario run `gh` only where it is installed, and it was not installed where this change
was tested (git and curl through the proxy were). No call to GitHub itself was made.

**Test.** `TestGitHubThroughProxy` (the value given as `GH_TOKEN` is refused as proxy
credentials and is not part of the proxy URL).
