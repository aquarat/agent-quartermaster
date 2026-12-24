# Exec classification: more wrappers and command-taking options in the lists

- Date: 2026-12-24
- Decided by: a contributor (AI agent), on a finding of an independent security review
- Status: built on branch `fix/exec-risk`; awaiting review
- Builds on: `261130-140158-01-exec-command-positions.md`,
  `261206-151655-01-command-analysis-review-fixes.md` (item 6: every listed wrapper is looked
  through)
- Changes: `docs/EXEC.md` §5, §5.1

Standard programs that run the command after their own options were in no list, so the
command behind them was neither classified nor analysed.

**Added to `wrappers` and `indirect`** (flagged by their own name, every later word a command
position, looked through by the analysis with their own option grammar): `setarch` and its
link names `linux32`, `linux64`, `uname26`, `i386`, `x86_64`; `prlimit`, `runcon`, `logsave`,
`systemd-inhibit`, `systemd-cat`, `dbus-run-session`, `dbus-launch`, `chronic`, `ifne`,
`unbuffer`, `choom`, `setpgid`, `fakeroot`, `faketime`, `eatmydata`, `torsocks`, `torify`,
`proxychains`, `proxychains4`, `xvfb-run`, `dumb-init`, `tini`. `setarch`'s other link names
(`aarch64`, `ppc64`, ...) are left to the rule for a first word in no list
(`261224-205121-01`): as arguments (`--arch aarch64`) they are too common to flag.

**`split` is `indirect` by its name**, not `filter` a command-taking option: `split
--filter=COMMAND` runs a shell command for every piece, and getopt takes any abbreviation
(`--filt=`), which an exact option name would miss; `--filter` is also a common option of
programs that run nothing (`lsblk --filter`). Every `split` therefore costs a tap. The
analysis reads the filter as a script, abbreviated or not.

**Added to `command_options`** (the option makes the request `indirect`, its value is
classified and read as a command): `compress-program` (`sort`), `strip-program` (`install`),
`use-askpass` (`wget`), `dbus-daemon` (`dbus-run-session`). Their abbreviations are caught by
the rule for a first word in no list when the value names a listed program; none of these
programs is in `plain`.

**Tests.** `internal/execspec` `TestClassifierUnknownFirstWord` (each wrapper flagged by its
own name), `internal/cmdcheck` `TestWrappersOutsideTheListsAreLookedThrough` and
`TestEveryClassifierWrapperIsLookedThrough`.
