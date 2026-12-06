# A static analysis of exec commands: findings on the card, high raises the tier, the unreadable is refused

- Date: 2026-12-06
- Decided by: the owner (raise risk and warn, refuse the unreadable); design by an AI agent
  (`cmd-analysis` workstream)
- Status: built on branch `cmd-analysis`, for 0.18.0
- Builds on: `261130-124500-05-exec-risk-tiers.md` (flags and tiers),
  `261130-140158-01-exec-command-positions.md` (the classifier), `261130-125300-01-exec-owner-answers.md`
  (the high tier is a tap every time)

**The owner's decision.** A static command analysis engine vets every proposed command. Its
findings are signed onto the approval card. They can only raise the risk tier, never lower it.
A very unreadable command is refused, with a message telling the agent to write a plainer one.
The principle: commands agents propose should be less dynamic and easy to read, for a human and
for static analysis.

**The design** (docs/EXEC.md §5.1, API.md "Exec"):

1. **One package, one function.** `internal/cmdcheck`: `Analyze(argv, env []string, stdin []byte)
   Report`, `Report{Findings []Finding, Verdict}`, `Finding{Code, Severity, Word, Start, End,
   Message}`; `Report.Refused()`, `High()`, `Signed()`, `RefusalMessage(argv, stdin)`;
   `Encode`/`Decode` for the signed text; `AnyHigh`; `Words`/`SeverityOf` for the code table.
   It is deterministic and has no state, so the broker derives the analysis again wherever it
   needs it (card, signed text, apply, ticket) instead of storing it, and another command path
   (a bound command as root on the bastion, being built in another workstream) can call it as
   is. The exec path's use of it is in `internal/server/execcheck.go`.
2. **Shell parsing with `mvdan.cc/sh/v3/syntax`** (v3.15.0, BSD-3-Clause, pure Go, the parser of
   shfmt). Only the `syntax` package is linked (it imports the standard library and the
   module's small `fileutil`); `interp` and `expand` are not. Writing a shell parser here would
   be the larger risk: quoting, here-documents, substitutions and arithmetic are exactly where a
   home-made tokenizer and the real shell would disagree. The trade-off: the broker and every
   CLI (the exec helper is the CLI) now carry a third-party parser of untrusted input; it is
   bounded by the limits below and fuzzed (`FuzzAnalyze`). Scripts are parsed as bash (also for
   `sh`, `dash`, `ash`: bash accepts their syntax), mksh for the ksh family, zsh for zsh; a
   script that does not parse is refused, which is in line with "plain or refused".
3. **Severities.** `info` and `warn` are shown. `high` is shown and adds one flag,
   `analysis`: the high tier with every consequence it already had (no template, rule, window
   or batch; no "don't ask again"; a red card; the ticket's tier high). `refuse` ends the
   request before the owner sees it: 400 `command_unreadable`, one line naming each refused
   part and what to do, audited `exec_refused`. Every code has one severity, fixed in
   `codes.json`; context picks the code (a recursive `rm` of `/tmp/build` is a note, of `/etc`
   high), not the severity.
4. **What is refused**, deliberately narrow: what makes a command unreadable to the owner and
   to the check itself. `eval`; a program name computed at run time or spliced from quotes,
   backslashes or escapes; a computed script given to a shell or a computed sourced file;
   decoded, generated or downloaded text run as code (`curl | sh`, `base64 -d | bash`, `bash -c
   "$(curl ...)"`, interpreter code that decodes and executes); `$IFS`; a script that does not
   parse, or is for fish, csh or PowerShell; binary stdin to a shell; the limits (16 KiB per
   script, 4000 syntax nodes, 512-byte lines, nesting 10, three scripts deep, 32 findings).
   Command substitution elsewhere, functions, `source` of a literal file, here-documents to
   interpreters are high, not refused: they are dynamic but still on the card in full.
5. **Signed, as a new key at canonical v2.** `exec_analysis` on exec requests:
   `cmdcheck.Encode`, a compact array of `{code, severity, word, start, end}` (the code stands
   for its words, which both sides hold). No new canonical version: the key set is chosen by
   (object, kind) as for every exec key, and a page or challenge from before the change fails
   closed ("fields this page can't show", "wrong key set"), never open. `canon` checks the
   findings against the command and requires the flags to be exactly the classifier's plus
   `analysis` when (and only when) a finding is high; `applyQ` rebinds and compares, so what is
   applied is what the broker derives now. A request stored by an older broker whose command
   this one refuses can only be denied.
6. **The page cannot run the analysis** (it is Go and parses shell). It checks what it can: the
   findings are well-formed for this command (known codes with their own severity, nothing
   refused, spans inside their word or stdin, canonical order), and the signed flags hold every
   flag it derives itself (never fewer) plus `analysis` exactly when a signed finding is high
   (more is allowed only in that way). It shows each finding in its own words from its copy of
   the table (`web/src/cmdcheckcodes.json`, byte-identical, checked by a Go test), with the
   exact text of the span, grouped by severity, and marks the words they point into. A
   compromised broker can still leave out a finding; it cannot hide a flag the page derives,
   which is the guarantee the page always gave.
7. **Templates.** A request with a high finding is high tier and never reaches template
   matching, so no template approves it. The analysis is not added to template validation:
   the page mirrors that validation and could not, and the request-time check is the one that
   counts. An auto template `systemctl stop {unit}` approves `nginx.service` and asks the owner
   for `sshd.service`.
8. **Clients.** `aqmas exec` (and `aqmas_exec`) runs the same analysis before it asks and refuses
   with exit 2 (as a usage error: fix the command); `--check` prints the findings and the
   verdict; a broker's `command_unreadable` reads the same way. The agent guide has "Writing
   commands that pass". The shadow vetters get the signed findings in `parsed.analysis`.
9. **False positives** were tuned against a corpus of ordinary admin commands (status, logs,
   listings, `docker ps`, `git log`, `apt list`, localhost health checks, short `sh -c`
   pipelines), which must stay at notes; it is a test. Notes on network use stay notes when the
   host is local or private; an external host is a warning, not high. Things deliberately not
   flagged: reading `authorized_keys` and public keys, `systemctl restart` of ordinary units,
   `find -delete` below a system directory, plain `docker exec`.

**What it does not do.** It does not read interpreter code (Python, Perl, awk programs are
reported, not analysed), script files on the target, or what a program does with arguments the
rules do not model. It does not decide anything by itself: it adds information and risk to a
card the owner still reads. Interpreters and shells stay high tier through the classifier as
before.
