# Command-bound SSH: `aqmas exec` and command templates

**Since 0.12.0.** Wire contract: [API.md](API.md#exec-command-bound-ssh).
Decision records: `docs/decisions/261130-124500-0[1-6]-exec-*.md` (the design) and
`261130-125300-0[1-2]-exec-*.md` (the owner's answers, the helper).

`aqmas ssh web-1 -- systemctl status nginx` asks for an ordinary SSH certificate and runs the
command on the client side: aqmasd never sees the command, and the certificate is a full login
(a shell, a pty, port forwarding) for its whole TTL, cached and reused. The owner approves "a
shell on web-1 for 30 minutes" when the agent wanted one command.

The **exec** kind binds the command instead. The request carries the exact target, login user
and argv (plus optional working directory, environment and stdin); the owner approves exactly
that; the certificate can run only that, once. Its forced command starts the **target's own
aqmas** as the exec helper, with a ticket the SSH CA signed; the helper checks the ticket and
runs the argv without a shell. Routine commands are matched against owner-defined **command
templates** (`systemctl status {unit}` with `unit` from a list) and need no tap: fewer taps
for low risk, a red card every time for high risk.

The card shows the real command, and the shadow LLM vetters ([LLM-VETTING.md](LLM-VETTING.md),
when configured) get the exact command as the owner signs it, with what runs being what was
judged.

## 1. Use

```sh
aqmas exec web-1 --why "the nginx reload failed at 02:10" -- systemctl status --no-pager nginx.service
aqmas exec alice@web-1 --why "..." -- journalctl -u nginx.service --since=-2h --no-pager
aqmas exec web-1 --user deploy --cwd /srv/app --why "..." -- git log -5 --oneline
aqmas exec web-1 --env SYSTEMD_COLORS=0 --why "..." -- systemctl list-units --failed
aqmas exec web-1 --stdin backup.cron --why "install the backup schedule" -- crontab -
aqmas exec web-1 --check -- systemctl status --no-pager nginx.service   # asks nothing
```

* `TARGET` is a target from `aqmas targets` (`[USER@]NAME`); `--user` is the same as `USER@`.
* Everything after `--` is the argv, word by word as the agent's shell split it. There is no
  remote shell: no pipes, redirections, globs or variables. A shell is `-- sh -c '...'`, which
  is high tier (§5).
* `--cwd DIR` (absolute), `--env NAME=VALUE` (repeatable) and `--stdin FILE|-` (at most 64 KiB)
  are shown on the card and signed. Their values are stored and logged: never a secret. Any
  `--env` other than `NO_COLOR`, `SYSTEMD_COLORS`, `COLUMNS`, `LINES` makes the request high
  tier (§5).
* `--why` is required. There is no `--ttl`: the certificate lives one minute (§3).
* `--check` prints the flags, the tier, the static analysis (§5.1) and, when the organisation
  lets hosts list what they may ask for, the template that would match. It sends no request;
  it exits 2 for a command the analysis refuses.
* Exit status: the command's (128+signal when it was killed). **127** only when the program
  (or the helper itself) is not found on the target; **126** when the target's aqmas refused
  (ticket, target, replay, stdin, missing directory, a program of a higher tier than approved,
  a high finding of the command analysis on an ordinary ticket, §5.1)
  or the program could not be executed (permission denied, exec format error); **255** is
  ssh's own. Before the command runs: aqmas's 2 (also: the analysis refused the command,
  §5.1), 3, 4, 5, 130.

MCP: **`aqmas_exec`** (`target, why, command[]`, optional `cwd, env[], stdin, timeout_seconds,
approval_timeout_seconds`) returns `{exit_code, stdout, stderr, truncated?, timed_out?, note,
ref, decided_by, phase}`. It is the successor of `aqmas_ssh_exec`, which 0.12.0 keeps,
**deprecated**, for targets without the helper: it refuses a target that offers exec, so MCP
agents get no login certificate wherever the helper exists, and it will be removed once the
targets have the helper (owner, 2026-11-30, `decisions/261130-150000-01-mcp-ssh-exec-deprecated.md`).
`aqmas ssh HOST -- CMD` on the CLI stays a login.

Exec exists only on a broker cut over to organisations (canonical v2), and only for targets
whose configuration names the helper (`exec_helper`, §6); others are refused with "exec is not
available for target ...". `aqmas ssh` is unchanged. A request whose ticket would be larger
than 24 KiB (a very long argv with large env values) is refused when it is made.

## 2. The exec helper on the target

The certificate's `force-command` critical option is

    exec HELPER exec-helper --target NAME [--ca CAFILE] [--state DIR] [--user-owned] TICKET

* **Nothing in it needs quoting.** `HELPER`, `CAFILE`, `DIR` come from the target's
  configuration and are restricted to `[A-Za-z0-9._/+-]`, `NAME` is the target's name,
  `TICKET` is base64url `.` base64url. sshd runs the forced command with the login shell
  (`shell -c ...`); every shell reads these words literally. The shell only starts the helper.
* **The ticket** is compact JSON `{v, grant, target, user, tier, argv, cwd, env, stdin_bytes,
  stdin_sha256, not_after, nonce}`, signed by the **SSH user CA** (Ed25519) over
  `"aqmas-exec-ticket-v1\0" || payload`. Every target already trusts that key (the host
  installer writes `/etc/ssh/aqmas_user_ca.pub`), enrolled in aqmas or not. The prefix keeps a
  ticket signature from being valid as any SSH signature (certificate, user authentication,
  SSHSIG). The ticket is also inside the CA-signed certificate.
* **The helper** (`aqmas exec-helper`, no configuration or enrolment needed) checks, in order,
  before anything runs:
  1. unless `--user-owned`: its own executable and every directory above it are root-owned and
     not group- or other-writable (§6, §9);
  2. the ticket's signature against the CA file; its `target` is `--target`; its `user` is the
     account it runs as; `not_after` (plus one minute of skew) is not past;
  3. when the ticket carries stdin: the bytes on stdin are exactly `stdin_bytes` long (one
     more byte is refused) with that SHA-256;
  4. the working directory exists; the program is found: a name with a `/` relative to the
     working directory, a bare name only in the **absolute** directories of `PATH` (empty, `.`
     and relative entries are skipped);
  5. **the tier of what actually runs**: the program after the PATH lookup and every symlink is
     classified again (§5); a ticket approved as ordinary whose program classifies higher (a
     `status` that links to a shell, a `PATH` entry pointing at busybox) is refused, and so is
     an ordinary ticket whose command the static analysis (§5.1) finds high or refuses. The
     command as asked is classified by the helper's own lists when it reads the ticket; the
     resolved file is classified by its name only (the rule of §5 for a first word the lists
     do not know is not applied to it: `ls` may resolve to a multi-call binary of another
     name);
  6. the nonce is unused (single use: an `O_EXCL` file per nonce hash in the state directory,
     default `~/.local/state/aqmas/exec`, kept a day).

  Then it runs the program as a child with exactly the argv, in the working directory (default:
  home), with **an allowlisted environment**: `HOME`, `USER`, `LOGNAME`, `PATH`, `SHELL`,
  `SSH_CONNECTION`, `SSH_CLIENT` from its own environment, plus the ticket's `env`; everything
  else sshd or the startup files passed (`LANG`, `LC_*`, `SSH_ORIGINAL_COMMAND`, ...) is
  dropped. stdin is the verified bytes or `/dev/null`; stdout and stderr go straight to the
  connection; the exit status is the program's. A refusal is exit 126 with one line on stderr.
* **What the client still controls**: which command it sends (ignored: sshd runs the forced
  command for a command, a shell or a subsystem request) and stdin (ignored unless approved).
  It cannot get a pty, forward ports, agents or X11 (no extensions in the certificate).
* **What still runs before the helper**: the target account's shell startup files
  (`~/.zshenv`, `~/.bashrc` where bash reads it for sshd sessions) and `/etc/ssh/sshrc`, as for
  any SSH command. They belong to the account (§9).

No shell-encoding fallback: a target without the helper is refused rather than given a weaker
"replayable within a minute" mode (`261130-125300-02-exec-helper.md`).

## 3. Certificate, delivery, replay

* One fresh Ed25519 key per request, generated by the CLI and kept with the certificate in a
  private directory under the cache, deleted when ssh exits. Nothing is cached.
* Validity: one minute before to 60 seconds after the decision (fixed, signed as
  `ttl_seconds` 60). sshd checks a certificate only at login; the command may run longer.
* Critical options exactly `source-address` (the requesting address) and `force-command`; no
  extension. Key id `aqmas:<grant>:<host>:<target>:exec`.
* **Handed out once**: the first status poll after the decision, from the requesting address,
  within two minutes, carries the certificate; later polls carry the grant without it; not
  collected in time, the grant is revoked.
* **Single use** is enforced by the helper: a second login with the same certificate within
  its minute, or a second session channel on one connection, gets "already used" (126), also
  when they race (one exclusive file create wins).
* The CLI refuses a certificate that is not exactly this: signed by the server's SSH CA, for
  its key, one principal `user@target`, at most five minutes, no extension, the two options,
  `--target` the target, and a ticket (verified with the CA key) whose argv, cwd, env, stdin
  digest, user, target and grant are what it asked for.

## 4. The card and what is signed

The card shows, from the signed fields: organisation and target, login user, requesting host
and address, Ref; the command one word per box (each isolated, empty words as `''`, a long
word such as a `sh -c` script wrapped inside its box, every character shown), `cwd`, `env`,
stdin (text, or size and SHA-256; the page checks the digest of the bytes it shows; on the card
the text is in a box that scrolls and a line under it gives the number of lines when there is
more than the box shows, and on the confirmation all of it is on the page, so the passkey
button comes after its last line); the
findings of the static analysis (§5.1), grouped by severity, each in the page's words with the
exact text it points at (and the words they point into marked); the flags of §5 in words; a
matching template ("matches template NAME", and why it did not decide);
"Output goes to HOST. The certificate is valid for one minute and the target's aqmas runs this
command once."; the reason, marked unverified; and, for the ordinary tier, "Don't ask again for
exactly this command" (1, 6 or 24 hours, and the host class's limit when it is longer, within
that limit: `[ttl] max_standing_hours`, or `owner_max_standing_hours` on an owner device; before
0.24.0, 1, 4 or 8 hours).

Signed: canonical v2, kind `exec`: the SSH key set and scope binding (with `cert_profile`
`source-address;force-command`) plus `argv`, `cwd`, `env`, `stdin_bytes`, `stdin_sha256`,
`exec_flags`, `exec_analysis` (the findings, since 0.18.0), `exec_helper`, `template`,
`template_revision` (API.md). Standing and grant
objects of kind `exec` carry the command too, so a revoke card names it.

## 5. Risk tiers

Flags are derived by code from the target, the login user, the argv, the env names and whether
there is stdin; the broker signs them, the page recomputes them, and the helper recomputes them
again from the program that actually runs. A program name (the lower-cased base name of a word)
counts only in a **command position**:

* `argv[0]`;
* every word after a wrapper (env, nice, timeout, nohup, stdbuf, setsid, chroot, sudo, doas,
  xargs, strace, ssh, ...), which is itself high tier;
* the value of an option that takes a command (`--to-command=`, `--rsh`, `-exec`, `-execdir`,
  `-ok`, `--use-compress-program`, `--pager`, `--editor`, ...), as `--opt=value` or as the next
  word, and of a setting whose value is a command (`ProxyCommand=`, also `-oProxyCommand=`;
  git's `core.pager=`, `core.sshCommand=`, `core.fsmonitor=`, `alias.*=`, ...). Such an option
  or setting is `indirect` by itself; of its value, the first field and any field with a slash
  are classified;
* any word containing a slash (`/bin/bash` as an argument);
* **every word after a first word the lists do not know** (after 0.27.0), and the value of an
  option written `-name=value` there. The lists know a program when it is flagged by its own
  name (the table below) or is in `plain`: programs that take plain arguments and run none of
  them (`ls`, `cat`, `grep`, `systemctl`, `journalctl`, `ps`, `cp`, `rm`, `curl`, ...). Any
  other first word may be a wrapper the lists do not name, and what follows it the command it
  runs: `frobnicate sh -c ...` is `interpreter`, `frobnicate sudo id` is `privilege`,
  `frobnicate --interp=python3` is `interpreter`. The first word itself gets no flag:
  `frobnicate status nginx` and `nginx -t` are ordinary.

A plain argument of a program in `plain` that equals a program name does not count:
`systemctl status info`, `journalctl -u time` and `ls bash` are ordinary. The lists are data,
`internal/execspec/classify.json` (the page's `web/src/execclassify.json` is a byte-identical
copy, checked by a test; `test/vectors/execflags.json` holds commands and their flags, which
the Go and the page's classifier must both give):

| Flag | When |
|---|---|
| `interpreter` | a shell (sh, bash, dash, zsh, ksh, ash, rbash, yash, fish, csh, tcsh, elvish, nu, xonsh, busybox, toybox, ...), a script interpreter (python, pypy, perl, ruby, node, php, lua, awk, sed, java, ... with version suffixes), an editor or pager that can run commands (ed, ex, vi, vim, nvim, emacs, nano, less, more, man, zless, ...), a database shell (sqlite3, psql, mysql, ...), make, gdb, ftp, or the dynamic loader; also under the names distributions install other builds and versions by (`vim.tiny`, `emacs-nox`, `emacs-29.1`, `bash-static`, `zsh-5.9`, `busybox.static`, `python3.11-dbg`, `perl5.36-x86_64-linux-gnu`) |
| `privilege` | sudo, su, doas, pkexec, run0, runuser, setpriv, chroot, nsenter, unshare, systemd-run, mount, modprobe, ... |
| `indirect` | a program that runs another program or code it is given: env, nice, nohup, timeout, stdbuf, setsid, setarch (and `linux32`, `linux64`, `x86_64`, ...), prlimit, runcon, logsave, systemd-inhibit, systemd-cat, dbus-run-session, chronic, fakeroot, xargs, parallel, split, ssh, rsync, git, docker, podman, kubectl, tar, zip, crontab, at, strace, package managers, gpg, openssl, ...; `find` with `-exec`, `-execdir`, `-ok`, `-delete`, `-fprint*`; an option that takes a command (`sort --compress-program`, `install --strip-program`, `wget --use-askpass`, ...) |
| `stdin-write` | stdin, and a program that writes it somewhere (tee, dd, cp, install, patch, crontab, at, systemd-run, ...) or a word naming `/dev/stdin` |
| `env` | any env variable except `NO_COLOR`, `SYSTEMD_COLORS`, `COLUMNS`, `LINES` |
| `root` | login user `root` |
| `high-risk-target` | the target has `high_risk = true` |
| `analysis` | the static analysis (§5.1) has a finding of severity high; added by the broker, signed with the findings |

**Every flag puts the request in the high tier.** A word with a slash that happens to end in a
program name (`/var/log/time`), and an argument that equals one after a program that is in no
list (`frobnicate restart node`), are the remaining false positives: they cost a tap, never
safety. A program is added to `plain` only when none of its arguments or options can name a
program or code that it runs (which is why `sort`, `ip`, `wget`, `install` and `nginx` are not
in it).

| Tier | Requests | Decided by |
|---|---|---|
| auto | an `auto` template matches (§7); no flag; no env, no stdin | the broker, without a tap, while the SSH CA is open; audited `exec_auto_approve` |
| ordinary | no flag | one tap; batches and approval windows (only without stdin: stdin is shown, and its digest checked, on an individual card only; the broker and the page refuse such a request in a batch or window); "don't ask again for exactly this command"; an SSH standing rule for the same host, address, target and user covers it |
| high | any flag | a red card and an individual tap, every time: never by template, window, batch or rule (owner, 2026-11-30) |

Environment names that change how programs, loaders, shells, pagers, editors, proxies or tools
behave are refused outright (`PATH`, `LD_*`, `LESSOPEN`, `PAGER`, `EDITOR`, `*_PROXY`,
`GIT_*`, `PYTHON*`, `KUBECONFIG`, `GLIBC_TUNABLES`, names ending in `PATH`, `_OPTS`, `RC`,
`_HOME`, `_CONFIG`, ...: the lists in `classify.json`).

### 5.1 Static command analysis

**Since 0.18.0** (owner, 2026-12-06: raise the risk and warn, refuse the unreadable;
`decisions/261206-140527-01-command-analysis.md`). Commands agents propose should be plain:
easy to read for the owner on a phone and for a static check. `internal/cmdcheck` reads every
exec request when it is made, and again wherever the broker builds the card or the signed text:

* **What it reads.** The argv as the helper runs it (no shell). Options are parsed getopt
  style per program (clusters such as `curl -sSLo FILE`, attached values such as `-o/path` or
  `-T/etc/passwd`, options after operands). Every program `classify.json` lists as a wrapper is
  looked through (a test checks it): `sudo`, `doas`, `pkexec`, `run0`, `setpriv`, `capsh --`,
  `sg`, `env`, `nice`, `timeout`, `nohup`, `setsid`, `runuser`, `chroot`, `nsenter`,
  `unshare`, `systemd-run`, `systemd-nspawn`, `machinectl shell`, `bwrap`, `firejail`, `proot`,
  `chpst`, `strace`, `perf`, `xargs`, `parallel`, `find -exec`, `tmux new`, `screen`,
  `busybox`, `setarch` and its links, `prlimit`, `runcon`, `logsave`, `systemd-inhibit`,
  `systemd-cat`, `dbus-run-session`, `chronic`, `faketime`, `xvfb-run`, ...; also
  `docker`/`podman exec|run`, `kubectl exec`, `rsh`, `mosh`, `sshpass`. **After a first word
  the lists do not know** (§5), in the argv itself, the first later word that names a listed
  program is read as the command that word runs: `frobnicate sh -c SCRIPT` has its script
  parsed (and refused when it is unreadable), `frobnicate sudo rm -rf /` is found. Inside a
  script, only the wrappers above are looked through.
  Every shell script in it is parsed with `mvdan.cc/sh/v3/syntax` (bash, POSIX sh, mksh):
  `sh|bash|dash|ksh -c SCRIPT` (also `bash -lc`, `bash -cO extglob`, `busybox sh -c`), `su -c`,
  `flock -c`, `script -c`, `sg`, `split --filter`, `watch`'s and `tmux`'s commands, ssh's remote command (the
  words after the host, joined as the remote shell joins them; OpenSSH's options after the
  host are skipped as ssh skips them), command-valued options and settings (`ProxyCommand=`,
  `--rsh=`, `--to-command=`, `core.pager=`, `alias.x=`), a script a shell reads on stdin
  (`sh`, `bash -s`, `bash /dev/stdin`, `ssh HOST` with stdin), a here-document or here-string
  fed to a shell, and scripts inside those scripts (at most three deep). Inside a script every
  simple command goes through the same rules as an argv, and a pipe's output reaches every
  command of a subshell or block it feeds. A word with a glob, a brace expansion or an
  expansion is matched as a pattern against the credential and system files the rules know
  (`cat /etc/shad*`, `cat ~/.ssh/*`, `cat /proc/$$/environ`, `> /etc/pass*`). **A path is
  read where the command runs** (after 0.27.0): a relative path is joined to the request's
  `cwd`, or to the login user's home when it has none (the helper's working directory, §2), so
  `.ssh/id_ed25519`, `.bashrc`, `.local/state/aqmas/exec` and `../../etc/shadow` are judged as
  `~/.ssh/id_ed25519`, `~/.bashrc`, `~/.local/state/aqmas/exec` and `/etc/shadow` are, and
  `id_ed25519` under `--cwd /home/alice/.ssh` as that key; the names `/proc` gives to the root
  and to the working directory (`/proc/self/root`, `/proc/PID/root`, `/proc/self/cwd`, also per
  thread and per task) are replaced by what they name, walking the path left to right; under a
  `cwd` the rules cannot tell from a home directory, a relative dot path (`.bashrc`,
  `.config/systemd/user/x.service`) is also read as in one. A path that climbs out of the home
  is read as for a home directly under `/home`. A wildcard at the start of a name in a relative
  pattern matches no dot file, as in the shell (`rm *` in the home is not `rm ~/.bashrc`). What
  a spelling was before, it still is: a path is judged as it resolves and as it is written, and
  either is enough. Text only: a symbolic link on the target and a `cd` inside a script are not
  followed (§9). Interpreter code
  (`python -c`, `perl -e`, `node -e`, awk programs, ...) is not read, only reported (and an
  awk program with `system()`, a sed script with `e`, a `vim -c '!..'`, `sqlite3 .shell` are
  high). zsh, fish, csh and PowerShell scripts are refused: zsh's glob qualifiers, parameter
  flags and precommand modifiers run code in ways the bash parser does not model.
* **Findings** have a code, a severity and a place: the argv word (or stdin) and the byte range
  in it. The codes and their words are data, `internal/cmdcheck/codes.json` (the page's
  `web/src/cmdcheckcodes.json` is a byte-identical copy, checked by a test). Classes:
  * *dynamic and unreadable*: `eval`; `source`/`.`; command and process substitution; a
    program name that is a variable, a substitution or arithmetic (`$CMD`, `$(echo rm)`,
    `/usr/bin/$x`); a script given to a shell that is computed (`bash -c "$S"`); `$IFS`;
    `${!name}`; a program name spliced from quotes or backslashes (`r''m`, `\rm`); ANSI-C
    quotes with hex, octal or unicode escapes; decoded or generated text run as code
    (`base64 -d | sh`, `xxd -r | bash`, `printf '\x..' | sh`, `python -c "exec(b64decode(..))"`);
    downloads run as code (`curl ... | sh`, `bash <(curl ...)`, `bash -c "$(curl ...)"`,
    `source <(curl ...)`); a shell or interpreter reading code from a pipe; here-documents fed
    to interpreters; functions and aliases defined and then called; `trap`; `PATH=` changes and
    `hash -p`; `env -S`; long encoded blobs; long lines, long pipelines, long scripts, deep
    nesting; refused: a program name that is a glob or a brace expansion (`{rm,-rf,/}`,
    `/???/?m`) or has characters outside printable ASCII (homoglyphs, invisible characters); a
    file the same command wrote and then runs or sources; text with `$(...)` inside an array
    subscript (`'a[$(id)]'`, run when bash reads it as a number); `${x@P}` and `mapfile -C`;
    `enable -f`; a variable that makes the shell or the loader run code (`LD_PRELOAD`,
    `BASH_ENV`, `ENV`, `PS4`, `PROMPT_COMMAND`, ...), and any exported or prefix assignment
    (also `env NAME=...`) of a name the exec request itself may not set (the env blocklist;
    the locale, `TZ`, `TERM` and a pager of `cat` pass);
  * *destructive*: `rm -r` at `/`, a home directory, `.`, a wildcard, a top-level or system
    directory, or a path computed at run time (also through `xargs` and `find -exec`);
    `--no-preserve-root`; `mkfs*`, `mkswap`; `dd of=/dev/...`; `wipefs`, `shred`, `blkdiscard`;
    partition tools; removing, truncating or overwriting system files; recursive
    `chmod`/`chown`/`chgrp` at `/` or a system directory; loosening the mode or changing the
    owner or attributes of an account, sudo, SSH or credential file; `find -delete` (or `find
    -exec rm`) at `/` or a top-level directory; `rsync --delete` into `/` or a system directory;
    unpacking an archive (`tar -x -C`, `unzip -d`) into `/`, a home directory, `~/.ssh` or a
    system directory; `git clean -f`, `git reset --hard`, `git push --force` (warnings); writes
    under `/etc` (a warning). Write targets include `-o`/`--output-dir` of curl, `-O`/`-P` of
    wget, the destination directory of `cp`/`mv`/`install`/`ln` (with each source's name),
    `>&` redirections, and `sudoedit`;
  * *persistence and privilege*: crontab changes (not `crontab -l`), `at`/`batch`, `systemctl
    enable|link|edit|...`, unit files, `authorized_keys` and `ssh-copy-id`, sshd's
    configuration, anything in `~/.ssh` (`rc`, `environment`, `config`, keys), sudoers,
    profile and rc files (`/etc/profile.d`, `~/.bashrc`, `~/.bash_aliases`, `~/.gitconfig`,
    `.git/hooks/`, `~/.config/autostart/`, `~/bin`, `/etc/ld.so.preload`, ...), `git config` of
    a command-valued key, `loginctl enable-linger`, setuid and setgid modes, account tools (`useradd`, `usermod`,
    `passwd`, ...) and files (`/etc/passwd`, `/etc/group`, PAM), aqmas's own helper, CA file and
    replay state (§9), containers given the host (`--privileged`, `-v /:/host`, `--pid=host`);
  * *credential access*: any key file in `~/.ssh` (also archiving `~/.ssh`), `/etc/shadow`,
    aqmas's data (`/var/lib/aqmas`, `/etc/aqmas`, `~/.config/aqmas`, the exec state), cloud,
    registry, git, database, Kubernetes (`/etc/kubernetes/*.conf`, `k3s.yaml`), WireGuard,
    Tailscale and GnuPG credential files, `.env` files, shell histories, TLS private keys,
    `/proc/*/environ`, `file://` URLs of these, the cloud metadata service (`169.254.169.254`,
    also written as one number, in hexadecimal or octal, as the resolver takes it),
    files uploaded or given as configuration (`curl -d @FILE`, `--data-urlencode NAME@FILE`,
    `--url-query @FILE`, `--variable NAME@FILE`, `-K FILE`), environment dumps
    (`env` and `printenv` alone, `set` alone, `export -p`, `declare -p`, `systemctl
    show-environment`), `ps e`, `gpg --export-secret-keys`; listing such a place (`ls`, `stat`,
    ...) is a warning;
  * *network egress*: `curl`, `wget`, `nc`, `socat`, `telnet`, `ssh`, `scp`, `sftp`, `rsync`:
    to localhost or a local network (a private address, a name without a dot, `.local`,
    `.lan`, `.internal`, `.home.arpa`, ...) a note, to any other host a warning, to a host
    computed at run time high; curl's proxy (`-x`, `--socks5`, ...) is a host of its own;
    uploads (`curl -T`, `-d @file`, `-F f=@file`, `wget --post-file`), `/dev/tcp` and
    `/dev/udp`, `nc -e` and `socat EXEC:` high; `curl --unix-socket` to a container runtime's
    socket (`docker.sock`, `containerd.sock`, `podman.sock`, `crio.sock`) or snapd's is high,
    as a container given the host is;
  * *service disruption*: reboot, poweroff, shutdown, `systemctl isolate|rescue|...`,
    `systemctl start|restart` of a shutdown, sleep or rescue unit (`poweroff.target`,
    `reboot.target`, `systemd-halt.service`, ..., or a unit pattern that matches one, `'*'`
    included), `/proc/sysrq-trigger`; `systemctl
    daemon-reexec` (a warning); `systemctl set-environment|import-environment` of a name the
    exec request itself may not set (refused, as after `env`); `systemctl -H HOST` is network
    egress to that host; `systemctl stop|disable|mask|kill` (and `service ... stop`) of a unit
    the host needs to stay reachable (sshd, aqmasd, networking, NetworkManager, resolved, dbus,
    docker, tailscaled, cloudflared, the firewall, ...) high, of another unit a note; restarting
    such a unit a warning (a unit pattern that matches one, such as `'ssh*'`, counts as such a
    unit);
    `iptables -F|-X|-P`, a `DROP`/`REJECT` rule without a source or on port 22, `nft flush` or
    a drop rule, `iptables-restore`, `ufw disable|reset|default deny|deny 22`; interfaces,
    addresses or routes taken down (`ip route del|replace default`, `tailscale down`, `wg-quick
    down`); `kill -1`, `kill 1`, `killall`/`pkill` of such a process (also `pkill -f` patterns
    that match one, or everything; others a warning).
* **Severities.** `info` and `warn` are shown on the card. **`high`** is shown and adds the
  flag `analysis`: the high tier, so no template, rule, window or batch approves it, there is
  no "don't ask again" for it, and the ticket's tier is high. **`refuse`** turns the request
  away before the owner is asked: 400 `command_unreadable` with a one-line message naming each
  refused part and what to do (plain argv, no eval or command substitution, literal names and
  paths, one step per request; AGENTS.md "Writing commands that pass"). The CLI and the MCP
  tool run the same analysis first and refuse with exit 2. A refusal is audited
  (`exec_refused`); after 60 refusals of one host in an hour the broker answers 429
  `rate_limited` to a further refused command, and does not audit it.
* **Refused** (never shown to the owner): `eval`; a computed, spliced, escaped, globbed or
  non-ASCII program name; a computed script, sourced file or decoded/downloaded code run by a
  shell or interpreter (also `xargs sh -c` without a script); a file the command wrote and then
  runs; `$IFS`; subscript injection, `${x@P}`, `mapfile -C`, `enable -f`; variables that make
  the shell or loader run code; a script that does not parse, or is for zsh, fish, csh,
  PowerShell, ...; binary stdin fed to a shell; limits: a script over 64 KiB (all that stdin
  carries), over 60000 syntax nodes in all, a line over 512 bytes, nesting over 10, scripts
  more than three deep, more than 16 wrapper programs in front of one command (`env env ...`;
  after 0.27.0, where the analysis used to stop there without a finding), more than 32
  findings (notes of one kind count at most three times).
* **Only up.** The analysis adds findings and at most one flag; it never removes a flag or
  lowers a tier, and it approves nothing. The classifier above is unchanged and still decides
  the other flags.
* **On the target too.** The exec helper runs the same analysis on an ordinary-tier ticket,
  on the command as asked and as it resolves (after the PATH lookup and symlinks, with the
  approved env and stdin), and refuses it (126) when anything is high or refused: an ordinary
  ticket from a broker that left a finding out, or from an older broker, does not run. A
  high-tier ticket is not checked again (the owner tapped for it).
* **After an upgrade.** A pending request whose command this broker's analysis refuses (it was
  asked before the upgrade) can only be denied; its card says so and offers no approval.
* **Signed.** The findings are part of the card and of the owner's signed text
  (`exec_analysis`, API.md), and the broker derives them again from the stored command when it
  applies the decision. The page cannot run the analysis: it checks that the signed findings
  fit the command (known codes with their own severity, spans inside their word), shows them
  in its own words, and accepts signed flags that hold every flag it derives itself plus
  `analysis` exactly when a signed finding is high (more than it derives, never fewer).
* **False positives** cost a tap or a rewrite, never safety; the benign corpus in
  `internal/cmdcheck/cmdcheck_test.go` (status, logs, listings, `docker ps`, `git log`, `apt
  list`, health checks to localhost, plain `sh -c` pipelines, ...) stays at notes. **False
  negatives** remain: a program the rules do not name, interpreter code, a script file on the
  target, and anything a program does with its arguments that the rules do not model. The
  analysis makes the card easier to judge; the owner still judges it (§9).

## 6. What a target needs

* OpenSSH sshd trusting the aqmas user CA (`deploy/hosts/install-host-trust.sh`, unchanged).
  No `ForceCommand` for the login user in `sshd_config` (it would win over the certificate's)
  and no options on the principals line (a different `command=` there makes the login fail).
  `PermitTunnel no` (the default).
* **The aqmas CLI installed root-owned**, for example `/usr/local/bin/aqmas` (root:root 0755,
  in directories only root can write): `sudo install -o root -g root -m 0755 aqmas
  /usr/local/bin/aqmas`, kept current with `sudo aqmas upgrade`. Enrolment is not needed. A
  target that is also enrolled can keep it current by itself with `sudo aqmas autoupgrade
  enable` ([UPDATES.md](UPDATES.md) "Automatic fleet upgrades"); upgrading needs an enrolment.
* In aqmasd's configuration, per target:

  ```toml
  [[targets]]
  name = "web-1"
  # ...
  exec_helper    = "/usr/local/bin/aqmas"
  exec_ca_file   = "/etc/ssh/aqmas_user_ca.pub"  # optional (this is the default)
  exec_state_dir = ".local/state/aqmas/exec"     # optional (this is the default)
  # exec_helper_user_owned = true                # only to accept a helper the account can replace
  ```

  `exec_helper` must be absolute. A helper in the login user's home (the Help page's
  `~/.local/bin/aqmas`, as `.local/bin/aqmas`) or any binary the account owns needs
  `exec_helper_user_owned = true`, which the owner sets knowing §9; without it the helper
  refuses to run from a location it does not find root-owned and protected.
  The keys are left out of the configuration fingerprint while unset, so existing pins stay
  valid; setting one on a cut-over broker is a configuration change: after the restart the
  target (SSH included) is held until the owner reviews it in **Settings → Configuration**,
  where the review lists `exec_helper` (and `exec_ca_file`, `exec_state_dir`,
  `exec_helper_user_owned` when set) going from unset to the new value
  ([SETUP.md](SETUP.md#changing-the-configuration)). Not allowed on a target with a `principal`
  override (Forgejo) or with `source_address = false` (exec certificates are always bound to
  the requesting address).
* `/usr/local/bin/aqmasd` is reserved: it is the helper of the bastion's own root target
  (`[bastion] exec`, BASTION-ACCESS.md), and no configured target may name it, so a signed
  `exec_helper` of that path tells the card the command runs as root on aqmas itself.
* On a system where common programs are links to busybox or toybox, every exec is high tier:
  the helper classifies what the links resolve to.

## 7. Command templates

**Where.** In the catalogue, per organisation, at a template revision; edited on the approval
page (Settings, "Command templates" on each organisation's card); every change is one passkey-signed action
`exec_templates:replace` whose plan holds the whole old and new list. It opens no bucket and is
never window- or batch-eligible. Not in the configuration file (`261130-124500-03`).

**A configuration re-pin removes targets from templates.** When a reviewed configuration
change removes a target or changes any key of its own `[[targets]]` entry (address, port,
users, principal, host key, `high_risk`, `max_ttl_seconds`, `source_address`, the `exec_*`
keys, ...), the re-pin removes its set from every template, as a new template revision; a
template left without a target is deleted. The signed review lists those sets
(`command_templates`). A `[ttl]`-only change keeps the templates: it revises every set, but an
exec certificate lives a fixed minute whatever `[ttl]` says (lead decision,
`decisions/261130-153000-01-templates-ttl-repin.md`).
A template the owner signed for the old definition of a target therefore never approves on
the new one, nor on a set restored later with the same ID; add the target back with a signed
template change if it still applies (`decisions/261130-150000-02-release-review-fixes.md`).

**Syntax** (JSON, field order fixed; the page has a form):

```json
{"id": "<32 hex>", "name": "unit-status",
 "targets": ["<set id of personal/fleet/web-1>"], "users": ["alice"],
 "argv": ["systemctl", "status", "--no-pager", "--lines={lines}", "{unit}"],
 "params": [{"name": "lines", "type": "int", "min": 1, "max": 500},
            {"name": "unit", "type": "enum", "values": ["nginx.service", "postgresql.service"]}],
 "cwd": "", "approval": "auto", "max_per_hour": 60, "note": "routine service checks"}
```

* A word holds at most one `{name}` with literal text around it; `{{` `}}` are literal braces;
  `argv[0]` holds none; each parameter is used exactly once; fixed number of words.
* Types: `enum` (listed values), `int` (canonical decimal, `min`..`max`), `name`
  (`[A-Za-z0-9][A-Za-z0-9._@:+-]*`, `max_len`), `path` (clean absolute path under one of
  `prefixes`, `max_len`; text only: a symlink below a prefix can point anywhere). No type
  accepts a value starting with `-`.
* `targets` are explicit SSH target sets of the organisation that have the helper; `users` are
  login users of every listed target, never `root`. `approval`: `auto` or `tap` (a labelled
  card). An `auto` template cannot name a high-risk target, and none of its literal words or
  enum values may carry a flag of §5 (a shell, a privilege tool, `nice`, `git`, ...; after a
  program that is in no list, any word or enum value that names one). `max_per_hour` 1-600 (default 60).
  A template stored before an upgrade that lengthened the lists keeps working for what is
  still ordinary and approves nothing the lists flag now (a flagged request never reaches
  template matching); the list can still be changed, and the next change must make such a
  template a tap template or remove it.
  The static analysis (§5.1) is not part of the template check (the page cannot run it): a
  request whose own analysis has a high finding is high tier and never matched, so an auto
  template `systemctl stop {unit}` approves `nginx.service` and asks the owner for
  `sshd.service`.

**Matching**, in the request's transaction, ordinary tier only, no env, no stdin: same number of
words; literal words equal byte for byte; placeholder words have the literal prefix and suffix
around a valid value; `cwd` equal. Nothing is normalised (`--lines 50` does not match
`--lines={lines}`). An `auto` match approves when the SSH CA is open, the host is under 120
template approvals an hour, and one of the matching `auto` templates (tried in id order) is
under its own hourly cap; otherwise the card names the template and says why. The decision
records the template id and revision.

**Buckets.** On a sealed store an `auto` approval needs the SSH CA open: an **exec** approval
that opens the CA while the organisation has auto templates adds an "exec templates" hold until
restart, Close all or the next template change. An SSH (login) approval opens the CA for its
instant only and does not re-arm templates.

**Listing.** With "Hosts may list what they can ask for" on, `aqmas targets` and
`aqmas_list_targets` show `exec: true` and each target's templates.

## 8. With the other approval paths

| Path | Exec |
|---|---|
| SSH standing rule (login) | covers ordinary-tier exec for the same host, address, target and user |
| "Don't ask again for exactly this command" | a standing rule of kind `exec` for the same host, address, target, user, argv, cwd, env and stdin; never on the high tier |
| Exec approval → login | never |
| Cached certificates | not used, not written |
| Approval windows, batches | ordinary tier, without stdin, only |
| Policy replace, admission removal, host revoke, set revision bump | end exec requests, grants and rules like SSH ones |
| Bastion | not a target |

## 9. What it does not protect against

The requesting host sees the command's output: a command that reads a secret discloses it. A
program can do anything its arguments allow (`rm -rf ~/data` is a well-formed ordinary argv);
the card, the flags and the template types are how the owner judges that. A compromised host
can still ask; it cannot run anything the owner (or a template) did not approve, and not twice.

**An approved write to the account's home is an amplifier.** The target account's startup
files (`~/.bashrc`, `~/.zshenv`, ...) run before the helper for every later exec and login, and
a helper in the home (`exec_helper_user_owned`) can be replaced like any of the account's
files. So an approved command that writes there, such as `tee ~/.bashrc` with stdin (high tier,
`stdin-write`) or `cp /tmp/x ~/.local/bin/aqmas`, turns into arbitrary code on the next exec.
Read such cards as "this account's next commands"; install the helper root-owned (§6) so that at
least the helper cannot be replaced.

**The replay cache is the account's own.** The helper runs as the login user, so whatever it can
write that account can also delete. An approved command that deletes
`~/.local/state/aqmas/exec` (or the directory `exec_state_dir` names) within the certificate's
minute would let that same certificate run its same command again until the minute ends. This
needs both an approved deletion and a second login within 60 s, and only repeats an approved
command.

**Classification has false negatives too.** The lists name programs. A program they do not
name that runs a listed one (`frobnicate sh -c ...`) is high tier by what follows it (§5); it
is ordinary tier when it runs code it is given some other way: a site-specific tool that takes
a script name or its own language, a renamed interpreter that is not a symlink, a wrapper in
no list before a program that is not flagged (`frobnicate rm -rf x` is read as `frobnicate`'s
arguments, without `rm`'s rules), a command in a `NAME=value` word. A program in `plain` is
trusted to run none of its arguments. Templates should name the programs they intend.

**The path rules read text.** They resolve a relative path against the working directory and
replace the `/proc` names of the root and of that directory (§5.1), and no more: a symbolic
link on the target that points at a credential or startup file, a home directory outside
`/home` and `/root` named by its absolute path (`/var/lib/postgresql/.bashrc`), and a relative
path after a `cd` inside a script are judged by their spelling only.

## 10. Tests

* `internal/cmdcheck`: the benign corpus (nothing above a note), the dangerous corpus (every
  class, through wrappers, ssh, `su -c`, `watch`, containers, `xargs`, `find -exec`, stdin
  scripts), the exact spans in scripts and on stdin, the limits, determinism, the canonical
  encoding and its checks, the page's copy of the codes, and a fuzz target (no panic, spans
  always inside the command, findings that decode); `review_test.go`: every bypass an
  independent review confirmed, ordinary commands those fixes must leave alone, every
  `classify.json` wrapper looked through, wrappers in no list looked through in the argv
  (a script behind one read and refused), and paths read against the working directory
  (relative spellings in the home and under a `cwd`, the `/proc` names, what stays ordinary).
* `internal/execspec`: rules, the classifier on a bypass list (env, nice, timeout, nohup,
  stdbuf, chroot, setsid, doas, docker/podman/kubectl, find -exec, xargs, ssh, git -c, awk, sed,
  tar --to-command, rsync -e, crontab, at, systemd-run, upper case, versioned names, the
  loader, option values, command-line values) and its false positives (`systemctl status
  info`, `journalctl -u time`, `ls bash` stay ordinary), a first word in no list before a
  shell, an interpreter, a privilege tool or a wrapper, every listed wrapper flagged by its
  own name, no `plain` program flagged, the resolved program's flags, env names, ticket
  signing, tier and size, forced command, templates (whole-argv classification, a stored list
  that carries a flag by today's lists), the web copy of the lists, and the shared vectors
  (`test/vectors/execflags.json`, which `web/test` checks against the page's classifier).
* `internal/client`: the helper (single use, concurrent replay, refusals incl. wrong target
  and extra stdin bytes, ownership check, environment allowlist, resolved-program tier,
  `PATH` without `.`, the analysis re-run on an ordinary ticket, exit codes 126/127) and the
  CLI's certificate check.
* `internal/server`: the analysis (refused 400 `command_unreadable`, audited, never pending;
  a high finding high tier, on the card, signed, the ticket high, an auto template not
  applied, a note-only command still templated), create, card, signed text, one-time delivery, late collection, refusals
  (incl. a ticket too large), high tier (never standing; refused by the batch/window decision
  path), standing rules, templates (caps, notes, high-risk and shell refusals), the sealed
  re-arm path (exec re-arms, SSH does not, Close all ends it), canonical vectors, the view
  upgrade.
* `web/test`: canonical exec checks (the signed findings and the flag rule: more than derived,
  never fewer), the classifier mirror, the card (findings grouped, pointing at their text, the
  words marked, the script wrapped), the confirmation from the signed text, the template plan
  encoding and editor.
* `test/interop/exec.sh` (real sshd, real binaries, the page's own code): owner-approved exec
  with literal words, env, cwd; stdin; a link to a shell refused as ordinary; a certificate
  taken by hand (forced command whatever the client asks, no forwarding, stdin ignored, replay
  refused); refusal without a helper and 127 with a missing one; templates (listed, exact match
  without a tap from the CLI and MCP, audited, anything else asks).
