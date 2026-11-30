# A root fleet-upgrade timer trusts only what root pinned at enable time

- Date: 2026-11-30
- Decided by: a contributor (AI agent), fixing a finding of the independent review of the
  first fleet-upgrade commit
- Status: built on branch `fleet-upgrade`, not released
- Supersedes in part: `261130-213545-01-fleet-upgrade-pull-agent.md`, where the root timer read
  the enrolling user's configuration exactly as `sudo aqmas upgrade` does.

The finding: the root timer dropped to the user who enabled it and loaded that user's
`~/.config/aqmas/config.toml`. Its `server`, `server_ca`/`server_ca_sha256` and `[github]`
are only checked for being owned by that user, so anything running as the user (an agent, with
no sudo) could point them at its own bastion and its own "GitHub" serving matching checksums.
Within five minutes the fake bastion says "follow 99.0.0" and root installs that binary into
`/usr/local/bin`, then runs it as root every five minutes. `sudo aqmas upgrade` has the same
trust, but a human types sudo each time; the timer would make it unattended and permanent.

Decision:

- `sudo aqmas autoupgrade enable` (as the user, before taking root back) reads the enrolment
  and writes into the root-owned unit (or launchd daemon): `--uid`, `--gid`, the enrolment
  directory (`--config-dir`), the agent API address (`--server`) and the CA pin (`--ca-pin`,
  from the enrolment's CA). An enrolment with a `[github]` table (another API, or a token
  file) is refused for a root timer: it always uses the public GitHub API.
- `aqmas autoupgrade run` with those flags (root only, all five required) builds its trust
  only from them: the TLS client trusts the pinned CA and talks to the pinned address. The
  user's directory supplies the client certificate and key (with the existing ownership and
  permission checks), and the directory must still be owned by the pinned uid. When the
  user's configuration no longer names the same server, CA pin, or has a `[github]` table, the
  run installs nothing and reports the mismatch, to the pinned bastion only. Re-enrolling with
  another bastion therefore needs `sudo aqmas autoupgrade enable` again.
- The run consults no sudo environment and never falls back to root's own enrolment (it used
  to through `SudoInvoker`'s "not enrolled" case). A deleted account whose uid is reused fails
  unless the new account owns that very directory, and even then only reaches the pinned
  bastion.
- A root timer of root's own enrolment (no sudo user) names only its directory: that
  configuration is root's and nobody else can change it.

The bound this gives (UPDATES.md "Trust"): what a root timer installs is a strictly newer
release that the pinned bastion's verified record names and that the public GitHub release's
`SHA256SUMS` lists with the same digest. A process running as the enrolling user can make the
timer fail (by breaking or changing the configuration, or the certificate), not make it
install something else. A compromised bastion is bounded as before by GitHub's checksums.
