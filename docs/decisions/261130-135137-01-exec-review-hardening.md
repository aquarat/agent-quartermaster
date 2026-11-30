Superseded in part by `261130-140158-01-exec-command-positions.md` (program names count only in
command positions, not in every word).

# Exec hardening after the independent review

- Date: 2026-11-30
- Decided by: a contributor (AI agent), on the lead's list from an independent review of
  `ws/exec-kind` (which found no way to run anything other than an approved command once, but
  several ways the tier could be understated)
- Status: built on `ws/exec-kind`
- Supersedes in part: `261130-124500-05-exec-risk-tiers.md` (`indirect` is now high tier, and
  new flags), `261130-125300-02-exec-helper.md` (forced command, environment, ownership)

1. **Classification.** Every word of argv is classified, not only `argv[0]`: its lower-cased
   base name, the value after each `=` (`--to-command=sh`), and the space-separated fields of a
   word that is itself a command line (`ProxyCommand=nc ...`). **Every flag is high tier**,
   `indirect` included. The lists (shells and interpreters including editors, pagers and
   database shells, with version suffixes and the dynamic loader; privilege tools; programs that
   run other programs or code; `find` only with `-exec`/`-delete`/...; stdin writers) live in
   `internal/execspec/classify.json`, embedded by the broker and copied byte for byte to
   `web/src/execclassify.json` (a Go test compares them). Two new flags: `env` (any variable but
   `NO_COLOR`, `SYSTEMD_COLORS`, `COLUMNS`, `LINES`) and `stdin-write` (stdin to `tee`, `dd`,
   `cp`, `crontab`, `at`, `systemd-run`, ..., or a word naming `/dev/stdin`). Templates classify
   every literal word and enum value; an `auto` template must have no flag.
2. **The tier is in the ticket, and the helper recomputes it** from the program that actually
   runs: after the PATH lookup and every symlink (`status` → `busybox`). An ordinary ticket
   whose program classifies higher is refused (126). On a system where common programs are
   links to busybox, every exec is therefore high tier.
3. **Environment names**: a much larger deny list (exact names, prefixes, suffixes such as
   `PATH`, `_OPTS`, `RC`, `_HOME`, `_CONFIG`, `PROXY`, and substrings such as `PRELOAD`,
   `PAGER`, `EDITOR`, `HOOK`); any env except the four harmless names makes the request high
   tier (an individual tap; no batch, window or rule).
4. **The child's environment** is an allowlist of the helper's own (`HOME`, `USER`, `LOGNAME`,
   `PATH`, `SHELL`, `SSH_CONNECTION`, `SSH_CLIENT`) plus the ticket's env; everything sshd or
   the startup files passed (`LANG`, `LC_*`, ...) is dropped.
5. **Helper location.** `exec_helper` must be absolute unless the owner sets
   `exec_helper_user_owned = true`; without that setting the forced command omits
   `--user-owned`, and the helper refuses to run unless its executable and every directory above
   it are root-owned and not group- or other-writable. Recommended: `/usr/local/bin/aqmas`.
   The replay cache stays in the account's home: nothing the account cannot delete is
   available to a helper running as that account. The residual (an approved command that deletes
   it could let the same certificate run again within its minute) is documented.
6. **Other fixes**: the forced command carries `--target` and the helper checks it against the
   ticket; the ticket's worst-case size is checked when the request is made; `PATH` lookup
   ignores empty, `.` and relative entries and a relative `argv[0]` resolves against the working
   directory; exit 127 only for "not found", 126 for permission denied, exec format errors and
   refusals; audit and notification text is cut on character boundaries; every matching `auto`
   template is tried under its own cap; only an **exec** approval re-arms the templates' bucket
   hold (an SSH approval opens the CA for its instant only); the high-tier check on "don't ask
   again" runs before any standing limit is evaluated.
