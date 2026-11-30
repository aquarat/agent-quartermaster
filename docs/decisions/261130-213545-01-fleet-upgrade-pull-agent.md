# Fleet CLI upgrades: an opt-in timer on each host pulls; the bastion never pushes

Superseded in part by `261130-221734-01-fleet-root-timer-pins-trust.md` (what a root timer trusts) and amended by `261130-221734-02-fleet-review-fixes.md`.

- Date: 2026-11-30
- Decided by: a contributor (AI agent), following the lead's recommended design for the
  owner's request "aqmas should offer an automated upgrade option in the UI to upgrade all
  fleet machines previously enrolled"
- Status: built on branch `fleet-upgrade`, not released

The bastion gains no SSH access, no root and no new channel into fleet hosts. Instead each host
opts in once with `aqmas autoupgrade enable`, which installs a timer:

- an install the user owns (`~/.local/bin`): a systemd user service and timer
  (`~/.config/systemd/user/aqmas-autoupgrade.{service,timer}`), or a launchd agent on macOS
  (`~/Library/LaunchAgents/aqmas-autoupgrade.plist`);
- a root-controlled install (`/usr/local/bin`, needed on `aqmas exec-helper` targets):
  `sudo aqmas autoupgrade enable` writes a system service and timer, or a launchd daemon, that
  runs as root.

Every 5 minutes the timer runs `aqmas autoupgrade run`, which checks in with the host's
existing mTLS identity (`POST /v1/fleet/checkin`) and, when the owner's order is on and the
bastion's verified release is strictly newer, runs the existing upgrade code with `yes` and
`expect-sha256` set to the digest the bastion vouches for this platform. Nothing in that path
is relaxed: GitHub's `SHA256SUMS` is still fetched and compared by the host itself, the install
directory checks are the same, `--allow-single-source` is never used, only a strictly newer
release installs (no downgrade), and the old executable stays as `aqmas.prev`.

The root timer reads the enrolment of the user who enabled it exactly as `sudo aqmas upgrade`
does: the unit carries `--uid`/`--gid` (and `--config-dir` for a non-default enrolment), the
run builds the same `Invoker` from them, drops to that user (no supplementary groups) for
everything and takes root back only to replace the executable. The flags are refused unless
the process is root. If that user's enrolment disappears, the run fails rather than falling
back to root's own enrolment. Enabling a user install under sudo is refused, so root never
writes into a user's directories.

Failures: the attempt is reported to the bastion (outcome and one line of error text) and
retried for the same release after 5 minutes, doubling up to 6 hours. The local state
(`autoupgrade-state` in the enrolment directory, also the run's lock) keeps a fleet behind one
address from downloading a broken release or exhausting GitHub's anonymous rate limit every
five minutes. Runs with nothing to do print nothing.

Why pull: push would need the bastion to hold credentials that reach every host as root, which
turns a bastion compromise into a fleet compromise, and the whole point of aqmas is that
nothing holds such standing access. The pull agent reuses the identity and the checks that
already exist.

Alternatives considered: SSH from the bastion with an aqmas-issued certificate (refused: the
bastion would mint its own access), a long-poll connection held by each host (more moving parts
than a five-minute timer for an action that is not urgent), and a cron entry written by aqmas
(only as the manual fallback when systemd is missing: aqmas does not edit crontabs).

Revisit if a host platform without systemd or launchd joins the fleet.
