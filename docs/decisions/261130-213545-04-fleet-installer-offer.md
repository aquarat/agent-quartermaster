# The Help page's installer offers automatic upgrades, default yes

- Date: 2026-11-30
- Decided by: a contributor (AI agent)
- Status: built on branch `fleet-upgrade`, not released

The one-command installer under Help → "Install aqmas and enroll a machine" asks, after the
enrolment has been approved, "Upgrade aqmas on this machine automatically when the owner
orders fleet upgrades? [Y/n]" on the terminal and runs `aqmas autoupgrade enable` on yes or
Enter. It installs into `~/.local/bin`, so this is the user timer (no sudo). A failure to
enable does not fail the install: it prints the command to run later. Declining the enrolment,
or a paste with no terminal, skips the question.

Why default yes: the owner wants fleet upgrades to be automatic, and enabling the timer
changes nothing until the owner turns the order on under Hosts; each upgrade still goes
through every check of `aqmas upgrade`. Why after the enrolment: the timer is useless without
an enrolment it can read, and `enable` checks that it can.

The Help page also explains `aqmas autoupgrade enable|status|disable` next to `aqmas upgrade`,
including `sudo aqmas autoupgrade enable` for a system-wide install.
