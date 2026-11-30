# Fleet upgrades: smaller fixes from the independent review

- Date: 2026-11-30
- Decided by: a contributor (AI agent), fixing findings of the independent review of the
  first fleet-upgrade commit
- Status: built on branch `fleet-upgrade`, not released
- Amends: `261130-213545-01-fleet-upgrade-pull-agent.md` and
  `261130-213545-03-fleet-client-reporting.md` on the points below.

1. **The version after an upgrade.** The outcome report comes from the process that replaced
   its own executable. It now names the installed version, and the bastion also records
   `result.to` as the host's version for an `upgraded` outcome (for a client that does not),
   so the host is not shown as behind until its next run.
2. **`disable` resolves nobody's enrolment.** `sudo aqmas autoupgrade disable` only removes
   files and stops the timer; it no longer fails on an odd or missing enrolment directory.
3. **Every timer names its enrolment directory** (`--config-dir`), user and system alike: a
   timer sees neither the shell's `AQMAS_CONFIG_DIR` nor (for root) the HOME sudo kept. This
   also covers root's own enrolment in a non-default directory. User units always go to
   `~/.config/systemd/user`, which the user manager reads whatever a shell sets
   `XDG_CONFIG_HOME` to.
4. **Stale failures and repeated reports.** A run that finds the host at or past the target
   clears the recorded failures, and `status` ignores failures for a release the CLI has
   reached. The bastion records, audits and announces the same outcome of one host at most
   once an hour; the same outcome again within the hour only counts as a check-in.
5. **An unreachable or paused bastion is not a failure of the host.** Connection, TLS and
   HTTP 502-504 answers end the run with exit 0; the first one is logged and kept in the state
   file (shown by `status`), later ones are quiet until the bastion answers again. Otherwise a
   bastion outage would mark the systemd unit failed every five minutes and grow the launchd
   log without bound. Outside normal serving (maintenance, migration) the check-in route now
   answers 503 ("later") instead of 404, which the CLI read as "this bastion has no fleet
   upgrades".
6. **Units.** The user unit no longer names `network-online.target` (the user manager has
   none). The timer's random delay is 4 minutes, so hosts behind one address do not all call
   GitHub's anonymous API (60 calls an hour) in the same minute after the order is turned on.
