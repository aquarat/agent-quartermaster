# Command-bound SSH: `aqmas exec` and command templates

**Design · 2026-11-30 · not built.** Wire contract: [API.md](API.md#exec-command-bound-ssh-design-not-built).
Decision records: `docs/decisions/261130-124500-0[1-6]-exec-*.md`. Open questions for the owner
are at the end.

Today `aqmas ssh web-1 -- systemctl status nginx` and the MCP tool `aqmas_ssh_exec` ask for an
ordinary SSH certificate and run the command on the client side. aqmasd never sees the command,
and the certificate is a full login (a shell, a pty, port forwarding) for its whole TTL; the CLI
caches it and reuses it. The owner approves "a shell on web-1 for 30 minutes" when the agent
wanted one command.

The **exec** kind binds the command instead. The request carries the exact target, login user
and argv; the owner approves exactly that; the certificate can run only that command: its
`force-command` critical option is the command, it has no extensions (no pty, no port, agent or
X11 forwarding, no `~/.ssh/rc`), it is valid for one minute, bound to the requesting host's
address, handed out once and never cached. Routine commands are matched against owner-defined
**command templates** (`systemctl status {unit}` with `unit` from a list), which approve
without a tap: fewer taps for low risk, a red card for high risk.

This is useful on its own (the card shows the real command) and it is the precondition the LLM
vetting study (`docs/research/LLM-VETTING.md`, branch `ws/llm-vetting-study`) names for any
later model vetting of SSH commands: the request carries everything a vetter needs, and what
runs is what was judged.

## 1. Shape

```sh
aqmas exec web-1 --why "the nginx reload failed at 02:10" -- systemctl status --no-pager nginx.service
aqmas exec alice@web-1 --why "..." -- journalctl -u nginx.service --since=-2h --no-pager
aqmas exec web-1 --user deploy --cwd /srv/app --why "..." -- git log -5 --oneline
aqmas exec web-1 --env SYSTEMD_COLORS=0 --why "..." -- systemctl list-units --failed
aqmas exec web-1 --check -- systemctl status nginx.service     # what would be asked; asks nothing
```

* `TARGET` is a target name from `aqmas targets` (`[USER@]NAME`, like `aqmas ssh`); `--user`
  is the same as `USER@`. The login user must be one of the target's users.
* Everything after `--` is the argv, word by word, as the agent's own shell split it. aqmas
  does not split or join it again; there is no remote shell syntax (no pipes, redirections,
  globs or variables). For shell syntax the agent asks for `sh -c '...'`, which is a red card
  (§6).
* `--cwd DIR` (absolute) runs the command in that directory; `--env NAME=VALUE` (repeatable)
  sets a variable. Both are on the card and signed. Values are public: never a secret.
* `--why` is required, as everywhere; `--ttl` does not exist (the certificate's lifetime is
  fixed, §4). `--timeout D` stops waiting for the command locally (§3).
* `--check` prints the force-command string, the flags of §6 and, when the organisation lets
  hosts list what they can ask for, which listed template would match. It sends no request.

MCP: a new tool `aqmas_exec` with `target, why, command[]` (argv) and optional `user, cwd,
env[], timeout_seconds, approval_timeout_seconds`; it returns `{exit_code, stdout, stderr,
truncated?, timed_out?, note, ref, decided_by}` like `aqmas_run`. What happens to the old
`aqmas_ssh_exec` (a string run by the login shell under a cached full login) is an owner
question (§12); the recommendation is to drop it from the MCP server so that MCP agents never
receive a login certificate.

Wire: `POST /v2/personal/requests` with `kind: "exec"` and an `exec` object `{target_host,
login_user, public_key, argv[], cwd, env[]}`; the status poll returns the certificate once
(API.md). Exec exists only on a broker that has cut over to organisations (canonical v2), and
only for targets served by OpenSSH: a target with a `principal` override (Forgejo) or, once
`ws/target-source-address` lands, `source_address = false` is refused with `bad_request`
("exec is not available for this target").

## 2. From argv to `force-command`

### What OpenSSH does with it

sshd honours a `force-command` critical option in a user certificate (OpenSSH 5.4 and later).
For every session channel it replaces whatever the client asked to run (a command, a shell or
a subsystem such as sftp) by that string, puts the client's request in the environment as
`SSH_ORIGINAL_COMMAND`, and runs it the same way as any remote command: `execve(pw_shell,
[shell, "-c", force_command])`, the target account's **login shell** with `-c`. Two things
follow: the string is parsed by a shell aqmasd does not know, and the client still chooses
what goes into `SSH_ORIGINAL_COMMAND` and what goes to stdin.

A `ForceCommand` in the target's `sshd_config` that applies to the login user overrides the
certificate's (sshd's configuration wins). A principals-file line with its own `command="..."`
option makes the login fail unless the two are identical. Neither is set by aqmas's host
installer (§9).

### The encoding (`posix-quote-v1`)

aqmasd, the page and the CLI each compute the string from the argv, independently, with this
grammar, and refuse when they disagree:

```
force_command = [ "cd " Q(cwd) " && " ]
                "exec /usr/bin/env -u SSH_ORIGINAL_COMMAND"
                { " " Q(NAME "=" value) }          ; env, sorted by NAME
                " --"
                { " " Q(argv[i]) }                 ; i = 0 .. n-1
                " </dev/null"
Q(w)          = "'" w "'"
```

Example: argv `systemctl status --no-pager nginx.service` becomes

    exec /usr/bin/env -u SSH_ORIGINAL_COMMAND -- 'systemctl' 'status' '--no-pager' 'nginx.service' </dev/null

Rules on the input, checked by the broker (400 naming the word and the rule), the CLI (before
sending) and the page (before signing):

| Item | Rule |
|---|---|
| a word (argv, env value) | bytes 0x20-0x7E except `'` (0x27), `\` (0x5C) and `!` (0x21); at most 1024 bytes; may be empty except `argv[0]` |
| `argv[0]` | 1-255 bytes of `[A-Za-z0-9._+/-]`, not starting with `-` |
| argv | 1-64 words |
| `cwd` | empty, or an absolute path of `[A-Za-z0-9._@+/-]` without empty, `.` or `..` components and without a trailing `/` (except `/` itself) |
| env | at most 16 entries; `NAME` matches `[A-Z][A-Z0-9_]{0,63}`, is unique, and is not `PATH`, `HOME`, `IFS`, `ENV`, `CDPATH`, `SHELL`, `USER`, `LOGNAME`, `TMPDIR` nor starts with a prefix that the env-set name rules refuse (`LD_`, `DYLD_`, `BASH`, `SSH_`, `LC_`, `PYTHON`, ...: `envset.SafeName`'s deny list) |
| the whole string | at most 4096 bytes |

Why each part:

* **Single quotes around every word.** Inside single quotes every byte is literal in the POSIX
  shells (sh, dash, bash, ksh, zsh). The three refused bytes are the only ones that are not
  literal somewhere else: `'` ends the quote everywhere, `\` escapes inside single quotes in
  fish, `!` can trigger history expansion in csh and tcsh. Control characters (newline above
  all) are refused because csh does not allow them inside quotes and they make the card lie.
  With these refused there is no byte sequence in a word that leaves its quotes, in any of
  these shells. Non-ASCII is refused so that the card cannot show look-alike or bidi text;
  the restriction can be relaxed later behind the same checks.
* **`exec`**: the shell replaces itself, so nothing runs after the command and its exit status
  is the command's.
* **`/usr/bin/env` by absolute path**, an external program: the target's shell functions,
  aliases and builtins named like `argv[0]` are bypassed (env calls `execvp`). `argv[0]` is
  still looked up in `PATH` as the login shell set it; use an absolute `argv[0]` where that
  matters (templates can require it).
* **`-u SSH_ORIGINAL_COMMAND`**: the client writes that variable, and some programs read it
  (rrsync, gitolite, aqmasd's own `inspect`). Unset, the approved argv is the only input the
  client controls, besides stdin.
* **`--` and the `argv[0]` rule**: env must not read `argv[0]` as an option (`-i`, `-S`) or as an
  assignment (`NAME=...`, which GNU env accepts even after `--`). An env that does not know `--`
  fails rather than runs something else.
* **`</dev/null`**: stdin is closed on the target, whatever the client sends (§3).
* **`cd DIR &&`**: the command does not run if the directory does not exist.
* The string never equals `internal-sftp`, which sshd would treat specially.

Needed on the target: a login shell from the families above (fish 3.0 or later, for `&&`),
and `/usr/bin/env` with `-u` (GNU coreutils, BSD and macOS, busybox). A restricted shell
(`rbash`, `git-shell`, `nologin`) refuses the string: the command fails, nothing else runs.
The interop test runs the vectors through every shell installed on the test machine (§11).

**What the target's shell still does first.** It reads its startup files as for any SSH
command (`~/.zshenv` always; `~/.bashrc` on distributions whose bash sources it for sshd
sessions), and `/etc/ssh/sshrc` runs if present (`~/.ssh/rc` does not: no `permit-user-rc`).
These belong to the target account, which the owner trusts; they can print noise or change
`PATH`. Client-sent environment variables reach the command only where sshd's `AcceptEnv`
allows them (`LANG`, `LC_*` on most distributions); the CLI sends none.

**What the encoding does not do.** It guarantees that the program gets exactly the approved
argv. It cannot make the program harmless: `find / -delete`, `git -c core.sshCommand=...`,
`tar --to-command=...`, `systemctl stop sshd` are all well-formed argv. That is what the owner
reads on the card, what templates restrict (parameters never start with `-`, §7), and what a
vetter would judge later.

### Considered and not chosen for v1: a helper on each target

A small program installed on every target (`force-command=/usr/local/libexec/aqmas-exec
<base64url argv>`) would run the argv with no shell at all, take any byte, enforce single
use (with `ExposeAuthInfo yes` it can read the certificate serial and keep a ledger) and
check a digest of stdin. It needs an install and updates on every host and is
security-critical code there. v1 needs nothing new on hosts; the helper is the way to single
use and to stdin data later (§4, §12).

## 3. stdin, output, exit status

* **stdin**: none. The forced command reads `/dev/null`, so a compromised client cannot feed a
  program (`sh -s`, `python -`, `crontab -`, `tee FILE`) data the owner never saw. The CLI
  passes `-n`. Commands that need data on stdin are out of scope for v1 (they would need the
  helper to bind a digest of the bytes).
* **Output** goes straight from the target to the requesting host over the SSH connection, as
  today; aqmasd never sees it. Whatever the command prints is disclosed to the requesting host:
  `cat /srv/app/.env` is a request for the file's contents, and the card says "output goes to
  HOST". stdout and stderr stay separate (no pty).
* **Exit status**: the remote command's. 255 is ssh's own (connection, login refused, or the
  remote program killed by a signal); 127 usually means `argv[0]` was not found on the target.
  Before the command runs, the CLI exits with aqmas's codes (2 usage, 3 denied, 4 expired, 5
  server unreachable, 130 cancelled), so a remote 3 and a denial look alike to a script; the
  MCP result says which (`phase: "approval" | "command"`).
* **Timeout**: `--timeout` stops the local ssh. Without a pty the remote program gets no
  SIGHUP; it is stopped only when it next writes to the closed channel or exits by itself.
  The guide says so.

## 4. Lifetime, single use and replay

* **One fresh Ed25519 key per request**, generated by the CLI, private half never leaves the
  process's temporary directory (0700 under `$XDG_RUNTIME_DIR/aqmas/exec-<id>/`, removed when
  ssh exits).
* **Validity**: `approved_at - 1 min` .. `approved_at + 60 s` (the existing clock-skew
  margin). A certificate only has to be valid when the login happens; the command may run for
  hours. The 60 s is fixed (`exec_cert_seconds`, not an owner or agent choice) and signed as
  `ttl_seconds`.
* **Delivered once**: the first status poll after the decision, from the requesting address,
  within two minutes, gets the certificate (`exec_delivered_at` recorded in the same
  transaction, as for a bastion root certificate). Later polls get the grant without it. Not
  collected in time: the grant is revoked ("not collected in time").
* **Never cached**: `aqmas exec` neither reuses a cached login certificate nor writes one. An
  agent that holds a login certificate can still use `aqmas ssh`; exec exists to bind and
  record the command.
* **Replay, honestly**: OpenSSH has no single-use certificates. Within those 60 s the holder of
  key and certificate (the requesting host) can log in again, and one connection can open
  several session channels (`MaxSessions`, 10 by default); each runs **the same** forced
  command with stdin closed, from the same address. So "once" means "this command, a few times
  at most, within a minute". For `status` that does not matter; for `systemctl restart` it
  can. Real single use needs host-side state (the helper above). The card says "valid for one
  minute".

## 5. The card and what is signed

The card (kind `exec`) shows, from the signed fields only:

* organisation, target and its address, **login user**, requesting host and address, Ref;
* **the command**, one word per box (monospace, each word isolated, empty words shown as `''`),
  `cwd` and `env` lines when present, and under a fold the exact force-command string;
* the flags of §6 in fixed words ("runs a shell or interpreter: it can do anything", "uses
  sudo", "as root", "high-risk target", "runs another program it names");
* "matches template NAME (needs a tap)" for a `tap` template (§7);
* "Output goes to HOST. The certificate is valid for one minute and runs only this command; the
  host could run it again within that minute.";
* the reason, marked unverified; `similar_recent` (the same argv from this host in 7 days);
* choices: Approve / Deny, and for the ordinary tier "don't ask again for exactly this
  command" with the SSH standing durations the policy offers.

Signed: canonical v2, object `request`, kind `exec`. The SSH key set and scope keys as for kind
`ssh` (target, address, port, principal, login user, key fingerprint, SSH CA, host key,
`cert_profile` = `source-address;force-command`, durations, organisation binding) plus
`argv`, `cwd`, `env`, `force_command`, `exec_flags`, `template`, `template_revision`. `Build`
refuses a text whose `force_command` is not the encoding of its `argv`, `cwd` and `env`, whose
`exec_flags` is not what §6 derives, or which offers standing on the high tier; the page
recomputes both before it asks for the passkey; the CLI recomputes the encoding and refuses a
certificate whose `force-command` differs, that carries any extension, another principal, no
`source-address`, or a validity longer than five minutes. Exact keys and encodings: API.md.

## 6. Risk tiers

Derived deterministically by the broker (and recomputed by the page) from the target, the login
user and `argv[0]`'s base name:

| Flag | When |
|---|---|
| `root` | login user `root` |
| `high-risk-target` | the target has `high_risk = true` |
| `interpreter` | `argv[0]` is a shell or interpreter: `sh bash dash zsh ksh mksh fish csh tcsh busybox python python2 python3 perl ruby node nodejs bun deno php lua awk gawk mawk sed expect tclsh osascript` (and versioned names such as `python3.12`) |
| `privilege` | `argv[0]` is `sudo su doas pkexec runuser setpriv capsh chroot nsenter unshare machinectl systemd-run` |
| `indirect` | `argv[0]` runs another program it is given: `env xargs nice nohup timeout setsid stdbuf flock watch time ionice taskset ssh scp rsync docker podman kubectl find` |

| Tier | Requests | Decided by |
|---|---|---|
| **auto** | matches an `auto` template (§7); none of `root`, `high-risk-target`, `interpreter`, `privilege`; no `env` | the broker, no tap, while the SSH CA is open; audited |
| **ordinary** | everything else without `root`, `high-risk-target`, `interpreter`, `privilege` | one tap; eligible for batches and approval windows; "don't ask again for exactly this command"; covered by an SSH standing rule (§8) |
| **high** | any of `root`, `high-risk-target`, `interpreter`, `privilege` | a red card and an individual tap, every time: no template, window, batch, standing rule or "don't ask again" |

`indirect` stays ordinary but is shown, because the program it starts is an argument the owner
should read. The lists are code, versioned, and only ever extended. Whether `privilege`
(`sudo systemctl restart nginx`) belongs to the high tier is an owner question (§12).

## 7. Command templates

### Where they live

In the **catalogue**, per organisation, edited on the approval page (the target's page in the
Vault and a Templates list under the organisation), each change one passkey-signed action
(`exec_templates:replace`, canonical v2, like `org_policy:replace`): the page shows the old and
new list, rendered word by word with each parameter's constraints, and the signature covers
both. Not in the configuration file: on a cut-over broker every configuration change needs the
re-pin review (`261130-103833-03-config-change-review.md`), templates are owner policy that
changes often, and they belong next to the organisation's other approval rules (policy auto,
standing limits). Not encrypted: they are policy, not secrets; their integrity is that of the
other signed catalogue rows (changed only through signed actions, audited, revision-checked at
use). A template edit opens no bucket and is never window- or batch-eligible.

### Syntax

A template, as stored and signed (JSON, fixed field order; the page has a form for it):

```json
{"id": "<32 hex>", "name": "unit-status",
 "targets": ["<set id of personal/fleet/web-1>", "<set id of personal/fleet/web-2>"],
 "users": ["alice"],
 "argv": ["systemctl", "status", "--no-pager", "--lines={lines}", "{unit}"],
 "params": [{"name": "lines", "type": "int", "min": 1, "max": 500},
            {"name": "unit", "type": "enum", "values": ["nginx.service", "postgresql.service"]}],
 "cwd": "", "approval": "auto", "max_per_hour": 60, "note": "routine service checks"}
```

* `argv` words obey §2's rules; a word may contain **one** placeholder `{name}`, with literal
  text before and after it (`--since=-{hours}h`); `{{` and `}}` are literal braces. `argv[0]`
  has no placeholder. Each parameter appears exactly once. Fixed arity: no optional or
  repeated words (write two templates).
* `targets` are explicit target sets of the same organisation, never "all": a new target gets
  no template silently. `users` are login users; `root` is refused.
* `cwd` is literal (`""` = none). A request with `env` never matches a template in v1.
* `approval`: `auto` (no tap, §7 below) or `tap` (still a card, labelled with the template:
  useful for known-but-consequential commands and, later, as a signal for a vetter).
* `max_per_hour`: per requesting host, 1-600, default 60.
* A template whose `argv[0]` base name is in the `interpreter` or `privilege` list can only be
  `tap`; one on a `high_risk` target cannot be saved as `auto` (the page refuses, the broker
  refuses at signing and ignores it at match time if the target became high-risk later).

Parameter types (no free regular expressions in v1):

| type | value | constraints |
|---|---|---|
| `enum` | exactly one of `values` | 1-64 values, each a valid word |
| `int` | canonical decimal (`0` or no leading zero, no sign) | `min`..`max`, 0 ≤ min ≤ max ≤ 10^9 |
| `name` | `[A-Za-z0-9][A-Za-z0-9._@:+-]*` | `max_len` 1-255 (default 64); never starts with `-` or `.`, no `/`, no `=` |
| `path` | absolute path of `[A-Za-z0-9._@+-]` components, no empty, `.` or `..` component | starts with one of `prefixes` (each absolute, ending in `/`); `max_len` ≤ 1024 |

No type accepts a value that starts with `-`, so a parameter cannot become an option. `path`
checks text, not the filesystem: a symlink below a prefix can point anywhere, and the note on
the template editor says so.

### Matching

Inside the request-creating transaction, after admission, binding and target checks, and only
for a request that is in neither the high tier nor carries `env`:

1. Candidates: the organisation's templates at its current template revision whose `targets`
   contain the request's target set and whose `users` contain the login user.
2. A template matches when `len(argv)` is equal and for every word `i`: a literal template word
   equals the request word byte for byte; a word with a placeholder has the request word start
   with its prefix and end with its suffix (non-overlapping), and the middle is a valid value
   of the parameter's type. `cwd` must be equal.
3. Nothing is normalised: `--lines 50` does not match `--lines={lines}`. Agents shape their
   command to the template (the catalogue lists templates when listing is on, and `aqmas exec
   --check` says which one matches).
4. If any matching template is `auto`, and the SSH CA is open (below), and the host is under the
   template's `max_per_hour` and under the host-wide cap (120 template approvals per hour), the
   request is approved; the decision names the auto template with the smallest id among those
   that match. Otherwise, if any template matches, the card names the one with the smallest id
   ("matches template X; over its hourly limit" when that was the reason). Otherwise an
   ordinary card.

The match is a pure function of (request, template list, target configuration) and is
re-evaluated in the same transaction that issues the certificate; the template id and
revision go into the request row, the grant and the audit.

### Buckets

An `auto` approval signs a certificate, so it needs the SSH CA bucket open, as standing rules
do (BUCKETS.md §5). It is held by an **exec-templates hold** (until restart, Close all, or the
next template replace), added only by a tap whose card says "re-arms exec templates" (any
approval that opens the SSH CA while auto templates exist, and Reopen), never by an
auto-approval itself. With the CA closed, a matching request becomes an ordinary card that
says "matches template X; approving re-arms templates until restart". On an unsealed store
the CA is always available.

### Audit and visibility

* `exec_templates_replace` (owner): organisation, old and new revision, SHA-256 of the signed
  plan.
* `exec_auto_approve` (system): request, grant, `template=<id>@<revision>`, host, address,
  target, user, argv (JSON, bounded), key fingerprint. No push (like other silent approvals);
  Activity can filter on it, and the Templates list shows uses per template in the last 24
  hours.
* `GET /v2/catalogue` lists, per target, the templates that apply to it (name, argv pattern,
  parameters, approval) when the organisation lets hosts list what they can ask for. With
  listing off, templates are not listed; the guide tells agents to keep commands in their
  plainest form.

## 8. With the existing approval paths

| Path | Exec |
|---|---|
| SSH standing rule ("approve similar requests for N hours", login certificates) | **covers** exec requests for the same host, address, target and login user, ordinary tier only: an exec certificate is strictly narrower than the login the rule already allows. The decision and audit name the rule; the argv is recorded. `policy.Matches` gets an explicit `exec ⊂ ssh` case. |
| "Don't ask again for exactly this command" (new, on an exec card) | a standing rule of kind `exec` that matches the same host, address, target, login user, argv, `cwd` and `env`; durations as for SSH standing; never on the high tier; standing hold on the SSH CA as today |
| Exec standing → login? | never: an exec approval never yields a login certificate |
| Cached certificates | not used, not written (§4) |
| Approval windows | ordinary-tier exec requests to the window's eligible SSH sets; the window's click approves exactly the signed argv |
| Batches | ordinary tier only |
| Policy replace, admission removal, host revoke, target set revision bump (config re-pin) | end exec standing rules and pending exec requests like SSH ones; templates referring to an archived set ignore it |
| Bastion | not a target; exec is refused for it (the bastion has inspect and Setup tasks) |
| Pending limit | the shared five per host |

## 9. What hosts need

Nothing new on a host that already trusts the aqmas CA through `deploy/hosts/install-host-trust.sh`:

* OpenSSH sshd (any supported version honours `force-command` and `source-address` in
  certificates). Not Forgejo's built-in server (refused, §1).
* No `ForceCommand` for the login user in `sshd_config` and no options on the principals line
  (the installer writes a bare `alice@<name>`). Proposed: the installer's check prints `sshd -T
  -C user=U` and warns when `forcecommand` is set.
* `PermitTunnel no` (the default): tunnel forwarding is governed by sshd, not by the
  certificate's extensions.
* A POSIX-family, fish (3.0+) or tcsh login shell and `/usr/bin/env` with `-u`.

## 10. What a vetter will get

The LLM consortium (separate work) needs facts the broker derived and the requester's text
apart. An exec request provides, as structured fields: organisation, target set id and name,
target address, `high_risk`, login user, `argv` (exact words), `cwd`, `env` (names and values),
`exec_flags`, template match result (none, `tap` template, `auto` over limit), `similar_recent`
and first-time novelty (first exec of this `argv[0]` on this target from this host); and,
separately and marked untrusted, the reason and requester fields. Nothing in this design
depends on a vetter; a later fast path would sit after the template step and before the card.

## 11. Tests

* **Encoding** (`internal/execcmd`, shared by server and CLI; vectors exported for the page):
  table tests and a fuzz test over the allowed alphabet that runs the encoded string with
  `/bin/sh -c` and every other shell found (`bash dash zsh ksh fish tcsh`, skipped when absent)
  against a probe program that prints its argv NUL-separated and its `SSH_ORIGINAL_COMMAND`,
  and compares byte for byte. Refusals: each excluded byte, control characters, non-ASCII,
  `argv[0]` starting with `-` or containing `=`, empty argv, limits, bad `cwd`, refused env
  names.
* **Canonical**: Go and TS vectors for kind `exec` (request, standing, grant); negative vectors:
  `force_command` not matching `argv`, a changed word, a missing or extra key, `exec_flags`
  dropped, standing on the high tier, `cert_profile` other than `source-address;force-command`.
* **Templates**: matcher table tests (prefix/suffix overlap, `{{`, each type's edges, `-`
  values, equal arity, `cwd`), a property test that every match validates every word, save-time
  refusals (`auto` on interpreter/privilege/high-risk, `root`, placeholder in `argv[0]`, a
  parameter used twice), the signed replace with a stale revision.
* **Server**: create → auto with the CA open; CA closed → card that re-arms; hourly caps; high
  tier never silent (template, standing, window, batch); SSH standing covers ordinary exec and
  not high; exec "don't ask again" matches only the exact argv; delivery once, second poll
  without certificate, uncollected grant revoked; another address refused; certificate
  options exactly as specified.
* **CLI and MCP**: certificate checks (force-command equals the local encoding, no extensions,
  principal, `source-address`, validity), no cache written, `-n -T`, exit codes and `phase`.
* **Interop** (`test/interop`, real sshd, real binaries, the page through `owner.ts`): the
  owner approves an exec card and the command runs with words containing spaces, `;`, `$HOME`,
  `*`, `"` and an empty word, all literal; a client that sends another command, asks for
  `sftp`, a pty (`-t`), `-L` forwarding or agent forwarding still gets only the forced command
  or a refusal; `cat` sees empty stdin; `SSH_ORIGINAL_COMMAND` is unset; `cwd` works and a
  missing `cwd` runs nothing; the certificate is refused after its minute; a template
  auto-approval runs without a page action and appears in the audit.
* **Web**: card rendering from canonical fields, the recomputed encoding, the template editor's
  signed plan.

## 12. Open questions for the owner

1. **`aqmas_ssh_exec` (MCP)**: replace it with `aqmas_exec` and drop it, so that MCP agents only
   ever get command-bound certificates? (Recommended.) And should `aqmas ssh HOST -- CMD` on
   the CLI become exec by default? (Recommended: no for now; it takes shell syntax people rely
   on, and interactive shells, `rsync`, `scp` and mosh need login certificates.)
2. **Root and high-risk targets**: exec allowed with a red card and a tap, never by template,
   window, batch or rule (recommended)? Or refuse exec for `root` altogether?
3. **`sudo` and the other `privilege` commands**: high tier (recommended), or ordinary with `tap`
   templates allowed, so that `sudo systemctl restart nginx` could use windows and rules?
4. **Do SSH standing rules cover exec** for the same host, target and user (recommended: yes,
   ordinary tier)?
5. **Replay within the minute** (§4): acceptable for v1, with the target helper (single use,
   stdin by digest) as a later opt-in per target? Or build the helper first?
6. **stdin**: none in v1. Is there a use (writing a file through `tee`, `crontab -`) that should
   come soon? It needs the helper.
7. **`--env`**: keep (public values, signed, never in templates), or drop from v1?
8. **Template parameters**: are `enum`, `int`, `name` and `path` enough, or is a restricted
   regular expression wanted? Are templates per organisation with explicit target lists the
   right granularity?
9. **Caps**: 60 approvals per template per host per hour and 120 per host per hour, then a
   card: right defaults?
10. **Scope**: exec only on cut-over brokers and OpenSSH targets: acceptable?
