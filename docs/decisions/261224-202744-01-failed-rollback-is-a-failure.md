# A rollback that fails is a failure, and its retries are bounded

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a review of the installer's recovery pass; the
  choice in point 3 awaits the owner's confirmation
- Status: built, not released
- Changes: `docs/UPDATES.md` "Approval, install and recovery", `docs/SETUP.md` "What the runner
  trusts" (last paragraph)

**What was wrong.** When an installed release is unhealthy and the previous binary is unhealthy
too, the installer writes `URGENT: automatic rollback failed` and keeps its journal
(`pending-rollback.json`). The journal starts the runner again, and in that recovery pass the
installer ended with exit status 0 whatever the restore did. The runner recorded "Previous
broker restored after an interrupted upgrade", exited cleanly without its retry delay, and was
started again at once: aqmasd was restarted about three times a minute, without end, while the
Setup page said the opposite of what had happened.

1. **The installer's exit status says whether the previous broker is back.** A restore that
   fails ends the installer with an error in every pass.
2. **The runner believes the journal, not the exit status.** A journal that is still there
   after a pass is a failed restore, also when the installer exits 0 (an installer of an
   earlier release, run by this runner). Only a pass that removed the journal is recorded as
   "Previous broker restored".
3. **Six attempts, then a person.** The attempts are counted in root's state directory
   (`pending-rollback.json.attempts`), before each try, as a task journal counts its own. After
   `maxRecoveries` (6) the journal is renamed to `pending-rollback.json.stuck`: the path unit no
   longer starts the runner, the broker is no longer restarted, the Upgrade task ends as
   failed with the command that puts the journal back, and every new request is refused
   ("an earlier task did not finish and needs attention on the machine first") as it is for
   a task journal that is stuck. Putting the file back gives one more attempt each time; a
   successful restore, or the next approved install, clears the count.

   Refusing new tasks is the conservative choice: the installed binary may be neither release's
   healthy broker, and the documents already send a person to the machine here. The
   alternative is to keep accepting tasks while the journal is set aside (a restart or a disk
   report could help to diagnose from the page); the owner may prefer that.

**Not changed.** Each attempt still restarts aqmasd and waits 20 seconds for it; a previous
binary that needs longer to become healthy is reported as a failed rollback and, after the six
attempts, left running. The journal's format is unchanged (it becomes `latest.json` when the
restore succeeds), which is why the count is a file of its own.

**Tests.** `TestUpdaterActivatesAndRollsBack` and `TestUpdaterRecoveryPass` run the installer's
activation and recovery steps without root (systemd, the health request, `sleep` and `sync`
are shell functions; the broker is a real process started from the installed file);
`TestUpgradeRecoveryRetriesAreBounded` covers the runner.
