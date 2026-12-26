# Command analysis: a path is read where the command runs

- Date: 2026-12-24
- Decided by: a contributor (AI agent), on a finding of an independent security review; within
  the owner's decision of `261206-140527-01-command-analysis.md` (raise risk and warn)
- Status: built on branch `fix/exec-risk`; awaiting review. The points marked (owner) await
  the owner's confirmation
- Builds on: `261206-140527-01-command-analysis.md`,
  `261206-151655-01-command-analysis-review-fixes.md` (not superseded: this adds to them)
- Changes: `docs/EXEC.md` §5.1, §9, §10; `docs/AGENTS.md` "Writing commands that pass"

**What was wrong.** The path rules (credential files, startup files, SSH keys, aqmas's own
state, system directories) read a path as text. They knew a home directory only by `~`,
`/root` and `/home/USER`, and the analysis was not told where the command runs. The exec helper
runs a command in the login user's home unless the request names a `cwd`, so `.ssh/id_ed25519`,
`.bashrc`, `.config/systemd/user/x.service` and `.local/state/aqmas/exec` named exactly the
files the rules exist for and drew no finding: ordinary tier, where the absolute spelling was
high. `/proc/self/root/etc/shadow` likewise.

**Decided.**

1. **The analysis is told the working directory.** `cmdcheck.AnalyzeIn(cwd, argv, env,
   stdin)`; `Analyze` stays and means the home directory. The broker, the CLI (`--check` and
   the check before asking) and the exec helper pass the request's `cwd`. "One function" of
   `261206-140527-01` becomes one function and its form with a directory; nothing else of the
   API changes, and no stored or signed field is added (the `cwd` was already stored, signed
   and in the ticket).
2. **A relative path is joined to it.** Without a `cwd` the directory is the home, written
   `~` as the rules already know it. A path that climbs out of the home is read as for a home
   directly under `/home` (`../bob/x` is `/home/bob/x`, `../../etc/x` is `/etc/x`): the broker
   does not know where the account's home is. That is exact for ordinary accounts and wrong by
   one level for `root`, whose requests are high tier by the `root` flag anyway.
3. **The `/proc` names of the root and of the working directory are replaced by what they
   name**: `/proc/self/root`, `/proc/thread-self/root`, `/proc/PID/root`,
   `/proc/PID/task/TID/root`, and the same with `cwd`. Another process's directories are read as
   the command's own (a guess that can only add a finding). The path is walked left to right,
   as the kernel walks it, so `..` after such a link climbs from what the link names.
4. **Never lower.** A path is judged as it resolves and as it is written, and either is
   enough, so nothing that drew a finding before draws none now (`rm -rf .` and `tar -x -C .`
   stay high under any `cwd`, although under `/srv/app` they resolve to an ordinary
   directory).
5. **A dot path under a `cwd` is also read as in a home** (owner): under a working directory
   the rules cannot tell from a home (`/var/lib/postgresql`, `/srv/deploy`), `.bashrc`,
   `.ssh/rc` or `.config/systemd/user/x.service` is judged as `~/...` too. Only dot paths:
   `bin/app` under `/srv/app` is not read as `~/bin/app`, which would have turned ordinary
   deployments high. The alternative is to resolve against the `cwd` only, and leave such
   homes to the absolute spelling's own gap (§9).
6. **Wildcards in a relative pattern follow the shell's rule for dot files.** `rm *` in the
   home would otherwise match the sample `~/.bashrc` and turn high; `*` at the start of a name
   matches no dot file, so it stays the warning it was. Patterns written absolutely or with `~`
   keep the old, coarser matching (point 4), and so do words with expansions, where `*` stands
   for any value.

**Consequences.** A command that was ordinary and names such a file relatively is now high
tier: a red card and a tap every time. Only up: a pending request made before the upgrade is
shown and signed with the new findings (they are derived again from the stored command); a
"don't ask again" rule or a template for such a command stops approving it, because rules and
templates are tried only for a request the broker classifies as ordinary now, and the rule
simply lapses at its time. A helper newer than the broker refuses (126) an ordinary ticket for
such a command, as `261206-151655-01` item 7 decided; an older helper runs what a newer broker
approved as high.

**Not done.** Symbolic links on the target are not followed (the broker cannot; the helper
could for an ordinary ticket, at the price of commands the broker approves and the helper
then refuses). A home outside `/home` and `/root` named by its absolute path. A relative path
after `cd` inside a script (scripts are high tier by the shell's own flag; the finding is
missing from a red card). These stay in EXEC.md §9.

**Tests.** `internal/cmdcheck` `TestPathsAreReadAgainstTheWorkingDirectory`; `internal/client`
`TestExecHelperResolution` (an ordinary ticket for a key named relatively is refused);
`internal/server` `TestExecRelativePathsFollowTheWorkingDirectory`.
