# Command analysis: systemctl start of a shutdown unit, the manager's environment, -H

- Date: 2026-12-24
- Decided by: a contributor (AI agent), on a finding of an independent security review; within
  the owner's decision of `261206-140527-01-command-analysis.md`
- Status: built on branch `fix/exec-risk`; awaiting review
- Changes: `docs/EXEC.md` §5.1

The systemctl rules knew `systemctl poweroff` and `systemctl isolate` but had no case for
`start`, so `systemctl start poweroff.target` drew nothing, and an auto template `systemctl
restart {unit}` with a `name` parameter would have approved the shutdown targets without a
tap. They also said nothing of the manager's environment, of re-executing the manager, or of
`-H`.

**Decided.**

1. `start`, `reload-or-start` and the `restart` verbs of a unit whose start is a shutdown, a
   reboot, a sleep state or the rescue shell (`poweroff.target`, `reboot.target`,
   `halt.target`, `kexec.target`, `emergency.target`, `rescue.target`, `suspend.target`, ...,
   `systemd-poweroff.service` and the like; a pattern that matches one) are `service.reboot`
   (high), as `systemctl poweroff` is.
2. `set-environment NAME=VALUE` and `import-environment NAME` follow the rules of `env
   NAME=VALUE`: a name the exec request itself may not set (the env blocklist, `LD_PRELOAD`,
   `PATH`, ...) is refused or high by the same codes; other names draw nothing. The manager's
   environment reaches every unit started afterwards, and the request's own `--env` rules do
   not see this route.
3. `daemon-reexec` is `service.restart-critical` (a warning): the manager itself restarts.
4. `-H`/`--host` is network egress to that host (`network.internal`, `network.external`):
   systemctl runs over ssh with the target account's keys.

**Not done.** `start debug-shell.service` (a root shell on a console: no existing code says
that, and a new one for one unit name is a list of one); `-M` (a local container or
`user@.host`); `set-environment` of an allowed name as a finding of its own.

**Tests.** `internal/cmdcheck` `TestSystemctlVerbsAndOptions`.
