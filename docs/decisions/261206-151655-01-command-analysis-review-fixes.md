# Command analysis: fixes after an independent review

- Date: 2026-12-06
- Decided by: an AI agent (`cmd-analysis` workstream), on an independent review's findings
  that the coordinator passed on; within the owner's decision of
  `261206-140527-01-command-analysis.md` (raise risk and warn, refuse the unreadable)
- Status: built on branch `cmd-analysis`, for 0.18.0
- Builds on: `261206-140527-01-command-analysis.md` (not superseded: this adds to it)

A review probed the analysis with a few hundred commands and found bypasses. Each confirmed one
is now a regression test (`internal/cmdcheck/review_test.go`). What changed, and why:

1. **Options are parsed getopt style per program.** Exact matches on `-o` missed clusters
   (`curl -sSLo FILE`), attached values (`-o/etc/cron.d/x`, `-T/etc/passwd`, `-d@FILE`) and
   options after operands. `parseOpts` now handles all three; curl, wget, the wrappers, ssh,
   tar, rsync and the rest use it. `--output-dir`, `-P`/`--directory-prefix` and curl's and
   wget's other output files are writes; uploaded and configuration files are checked as
   credential reads.
2. **Write targets.** A directory destination of `cp`/`mv`/`install`/`ln` receives each source
   under its own name (`cp .bashrc ~/` writes `~/.bashrc`); a trailing slash or none, both are
   checked. Anything in `~/.ssh` (`rc`, `environment`, `config`) is an SSH-key write;
   `.bash_aliases`, `.gitconfig`, `.git/hooks/`, `~/.config/autostart/`, `~/bin` and other rc
   files are startup files. Unpacking an archive (`tar -x -C`, `unzip -d`, `7z -o`) into `/`, a
   home directory, `~/.ssh` or a system directory is a new high finding,
   `destructive.extract`.
3. **Globs and brace expansions.** A program name that is one (`{rm,-rf,/}`, `r{m,}`,
   `/???/?m`) is refused (`obfuscation.glob-name`); so is a program name outside printable
   ASCII (`obfuscation.non-ascii-name`). A path word with a glob, braces or an expansion is
   matched as a pattern against representative credential and system files (`cat /etc/shad*`,
   `cat ~/.ssh/*`, `cat /proc/$$/environ`, `> /etc/pass*`); `$HOME` stands for a home
   directory, any other expansion for anything, and a pattern must start with literal text.
4. **Refusals inside scripts.** Shell option clusters consume their values (`bash -cO extglob
   SCRIPT`); ssh's options after the host are skipped as OpenSSH skips them (`ssh host -p 22
   CMD`, `ssh host -- CMD`); `trap --`; `>&` to a file is a write; a pipe's output reaches every
   command of a subshell or block (`curl … | (sh)`); `xargs sh -c` without a script, and `bash
   /dev/stdin` with a stdin script; text with `$(...)` in an array subscript; `${x@P}`, `mapfile
   -C`, `enable -f` (refused), `hash -p` (high); variables that make the shell or the loader run
   code, and exported assignments of names the exec env blocklist refuses (new refuse code
   `dynamic.env-change`; locale, `TZ`, `TERM` and a pager of `cat` pass); a file the command
   wrote and then runs or sources (`dynamic.write-exec`).
5. **zsh is refused** rather than half-read: its glob qualifiers (`*(e:…:)`), parameter flags
   (`${(e)x}`) and precommand modifiers run code the bash parser does not model, and the
   parser's zsh mode is experimental. A `zsh -c` request gets `script.unsupported-shell`.
6. **Every classifier wrapper is looked through.** cmdcheck's wrapper table now covers pkexec,
   run0, setpriv, `capsh --`, sg, `tmux new`, screen, parallel, bwrap, firejail, proot, chpst,
   `machinectl shell`, systemd-nspawn and perf, plus rsh, mosh and sshpass. Rather than
   generating the table from `classify.json` (option grammars are per program, which the JSON
   does not hold), a test requires every name in `classify.json`'s `wrappers` to have an entry
   or a case of its own, so the two cannot drift silently. Command-valued options and settings
   (`ProxyCommand=`, `--rsh=`, `--to-command=`, `core.pager=`) are read as scripts.
7. **The exec helper runs the analysis too.** For an ordinary-tier ticket it analyses the
   command as asked and as it resolves, with the approved env and stdin, and refuses (126)
   anything high or refused. This closes the gap where a compromised (or older) broker leaves
   a finding out: the page can check signed findings only for well-formedness. A helper newer
   than the broker can refuse a ticket the broker issued as ordinary; that fails safe.
8. **Cheaper items done:** more credential paths (any `~/.ssh` key, `.env`, Kubernetes,
   k3s, WireGuard, Tailscale, shell histories, `file://`, the cloud metadata address, new code
   `credential.cloud-metadata`), firewall and network changes (`-j DROP` rules without a source
   or on port 22, `ufw deny 22`, `ip route del|replace default`, `tailscale down`, `wg-quick
   down`), `systemctl stop '*'`, `pkill -f` patterns, `kill -s 9 -1`, permission changes on
   account, sudo and credential files (new code `destructive.permissions`, only when chmod
   loosens access), `find -L / -delete`, `find / -exec rm`, `rsync --delete` into `/`,
   `sudoedit`, `rm -r ~/.ssh` and `/var/lib/*`, sed's `e` command, awk's `system()`.
9. **Limits.** Notes of one code count at most three times, so `rm -r a1 … a33` is a few notes,
   not a refusal. A stdin script may be the full 64 KiB stdin carries (it was 16 KiB; the node
   limit is 60000, the worst case measured under 200 ms).
10. **A pending card the broker now refuses** (asked before an upgrade) says so and offers only
    Deny (`PendingExec.analysis_refused`).

**Deliberately not done.** Arithmetic on variables whose values the script does not set (`((
a[$x] ))`): only an attacker who controls the environment could inject there, and the exec
env is the owner's. Homoglyphs in arguments (`systemctl stop sѕhd`): they fail to name
anything, and the page already warns about non-ASCII text. Interactive-only features (`bind
-x`, `complete -C`, `fc -s`), which a non-interactive exec never triggers. Container and
Kubernetes deletions (`docker volume rm`, `kubectl delete ns`): those programs are high tier
through the classifier already.
