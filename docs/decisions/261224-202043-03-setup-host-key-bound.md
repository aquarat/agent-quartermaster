# Setup reads a host key only for the machine's own repository, a limited number of times

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of an independent security review of
  0.27.0
- Status: built on branch `fix/web-session`, not released
- Changes: `docs/SETUP.md` (web API), `test/interop/run-setup.sh`

**The problem.** `POST /api/ui/setup/host-key {repo}` has the broker run `ssh-keyscan` against
the host and port of an `ssh://` repository address, so the owner can compare the forge's
host key before signing "Enable self-update". It needs a session and no passkey tap, took any
address of the right shape, and left no trace: a session alone could ask the bastion whether
an SSH server answers at any name and port its networks reach, and what its host key is, as
often as it liked.

**Decision.**

1. **Only the machine's own repository.** The broker connects only when `repo` is exactly the
   repository "Enable self-update" accepts: the release source fixed at the machine (the pin
   of `maint-init --repo`, else the `[updates]` table, else the compiled default;
   `maint.EffectiveSources`, what `GET /api/ui/setup` reports as `update_sources.repo`). Any
   other address is refused (409) before anything runs. The page never sent another: the
   signed task refuses other sources already, so a key for another host could not be used.
   A session can no longer choose where the broker connects.
2. **A limit:** 10 reads per 10 minutes, for every session together (429 `rate_limited`).
   The one host that is left is the owner's forge; the limit keeps a session from making the
   broker knock on it without end. An owner fixing a firewall rule has room to retry.
3. **Audited before the connection:** `setup_host_key`, object `setup:enable-updates`, detail
   `host=…`. Written first, so a read is never missing from the log because the client went
   away during the 15 seconds the scan may take; when the row cannot be written nothing runs.
   Refused requests are not recorded (they do nothing, and a row each would let a session
   fill the log).
4. **Not a passkey tap.** The keys only count once the owner signs them into the
   enable-updates parameters, and with item 1 the read reaches one host the owner chose at
   the machine. A tap before the page can even show what will be signed would be a second
   prompt for nothing.

**The interop script.** `test/interop/run-setup.sh` asked for the SSH repository's host key
while the machine was still pinned to the GitHub-only stand-in. It now checks that this is
refused, and reads the key after `maint-init --repo` has pinned the SSH repository. The key
it puts into the parameters of the earlier "a request cannot add a second source" check comes
from the test sshd's key file, which the lookup was compared against before.

**Compatibility.** The answer's shape is unchanged. No schema or configuration change.

**Tests.** `TestSetupHostKey` (`internal/server/setup_test.go`).
