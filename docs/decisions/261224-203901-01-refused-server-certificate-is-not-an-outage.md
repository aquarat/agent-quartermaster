# A server certificate the pinned CA refuses is reported as that, not handled as an outage

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of an independent review of the CLI;
  awaits the owner's confirmation (it takes away a fallback, see "Cost")
- Status: accepted, not yet released
- Changes: `docs/API.md` section 3 (`aqmas ssh`, exit codes), `docs/DESIGN.md` ("Cached
  certificates after revoke"), `docs/AGENTS.md` (exit code 5)

**What was wrong.** The API client wraps every transport failure in `UnreachableError`,
a certificate that the pinned CA does not vouch for (`TrustError`) included. Everything that
is lenient during an outage was therefore lenient there too: `aqmas ssh`, `aqmas cert` and
the bastion's inspect session fell back to a cached certificate with a warning about
reachability, and the waits retried. `TrustError` exists to tell the two apart ("a problem
of trust, never an outage"); only the fleet upgrade timer used it.

There is no direct gain for an attacker in this: whoever can answer for the broker with
another certificate can also drop the packets, and reuse during an outage is a documented
choice. But a refused certificate is the one event that is evidence of interception (or of
a broken installation), and it was the event the CLI passed over most quietly.

**What.** Two predicates in `internal/client/apiclient.go`: `untrusted(err)` (a
`TrustError` anywhere in the chain) and `offline(err)` (an `UnreachableError` that is not
`untrusted`).

- `EnsureSSHCert`, `stillGranted`, `EnsureBastionInspect` and `bastionStillGranted` use a
  cached certificate only when `offline`. On a refused certificate the command fails.
- `transient` (the request wait, the setup-task wait) and the owner wait of proposals and
  organisation requests retry only when `offline`; a refused certificate ends the wait.
- The exit code stays 5, so scripts that test for it keep working. The message is "the
  server's certificate was refused (this is not an outage: what answered is not vouched for
  by the pinned CA): …" followed by the verifier's reason (not the pinned CA, expired, wrong
  name). The MCP failure text tells the agent to stop and tell the owner instead of "the
  bastion or the network is down".

**Cost.** `TrustError` also covers the bastion's own certificate having expired and a wrong
clock on the host. In those cases a cached SSH certificate, which the target's sshd would
still accept, is no longer offered by `aqmas ssh` or `aqmas bastion`, although "aqmasd is
down" is when its logs are wanted. The files are still in the cache; the message says why
they were not used. The alternative is to warn in the same words and still fall back; then
the event is reported but changes nothing.

**Not changed.** `aqmas cf token` reuses a cached child token when the status check fails
with any `UnreachableError` (`cftoken.go`), and the enrolment wait retries any of them five
times; both belong to other parts of the client and were left as they are.

**Tests.** `TestUntrustedServerIsNotAnOutage`, `TestOwnerWaitEndsOnUntrustedServer`.
