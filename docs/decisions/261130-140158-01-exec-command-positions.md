Superseded in part by `261224-205121-01-exec-unknown-first-word.md` (after a first word that
is in no list, every later word is a command position).

# Exec classification: program names count only in command positions

- Date: 2026-11-30
- Decided by: the lead, for the owner's "fewer taps for lower risk"; built by a contributor
  (AI agent)
- Status: built on `ws/exec-kind`
- Supersedes in part: `261130-135137-01-exec-review-hardening.md` (item 1: "every word is
  classified")

Matching every argv word against program names over-triggered: `systemctl status info`,
`journalctl -u time` and `ls bash` became high tier. A program name now counts only in a
**command position**:

* `argv[0]`;
* every word after a **wrapper** (env, nice, timeout, nohup, stdbuf, setsid, chroot, sudo, doas,
  xargs, strace, ssh, ...; the `wrappers` list). The wrappers themselves stay high tier, so
  this only adds flags;
* the value of an **option that takes a command** (`--to-command=`, `--rsh`, `-exec`,
  `-execdir`, `-ok`, `--use-compress-program`, `--pager`, `--editor`, ...; `command_options`),
  as `--opt=value` or as the next word, and of a **setting whose value is a command**
  (`ProxyCommand=` also as `-oProxyCommand=`, `core.pager=`, `core.sshCommand=`,
  `core.fsmonitor=`, `alias.*=`, `credential.helper=`, ...; `command_settings`). Such an
  option or setting makes the request `indirect` by itself, whatever its value; of the value,
  the first field and any field with a slash are classified;
* any word **with a slash** (a path that may be a program: `/bin/bash` as an argument).

A plain argument that merely equals a program name does not count. git, tar, rsync, find with
`-exec`/`-delete`, docker and the other programs in the lists stay high tier by their own name
in `argv[0]`. The env-name and stdin-write rules are unchanged. Templates classify each argv
they can produce: all placeholders empty, and each enum value in its position; the helper
classifies the resolved program as `argv[0]`.

Accepted false negatives: an unlisted program that runs code from a plain argument (a site
tool taking a script name) is ordinary; the card shows the words.
