# Exec classification: after a first word in no list, every later word is a command position

- Date: 2026-12-24
- Decided by: a contributor (AI agent), on a finding of an independent security review and
  its direction ("the tier is a list; make an unknown first word followed by a known shell or
  interpreter high by default"); within the owner's "fewer taps for lower risk, extra safety
  for higher risk" (2026-11-30)
- Status: built on branch `fix/exec-risk`; awaiting review. The points marked (owner) await
  the owner's confirmation
- Supersedes in part: `261130-140158-01-exec-command-positions.md` (its accepted false
  negative, "an unlisted program that runs code from a plain argument is ordinary", is
  narrowed; its command positions stay)
- Changes: `docs/EXEC.md` §2, §5, §5.1, §7, §9, §10; `docs/AGENTS.md`

**What was wrong.** A program name counted only in a command position, and positions after
the first word existed only behind the wrappers `classify.json` lists. A wrapper the lists did
not name (`setarch`, `prlimit`, `runcon`, `logsave`, `systemd-inhibit`, ...) therefore gave
`WRAPPER sh -c SCRIPT` no flag: the ordinary tier, eligible for a batch, an approval window
and "don't ask again", with the script never read by the analysis (so not refused when it
was unreadable). Naming those wrappers (`261224-205121-02`) closes the reported cases; the
list will still have gaps.

**Decided.**

1. **A new list, `plain`** (owner, for its content): programs that take plain arguments and
   run none of them (`ls`, `cat`, `grep`, `systemctl`, `journalctl`, `ps`, `cp`, `rm`, `curl`,
   ..., about 150). A program is in it only when none of its arguments or options can name a
   program or code it runs; `sort` (`--compress-program`), `ip` (`netns exec`), `wget`
   (`--use-askpass`), `install` (`--strip-program`), `nginx` (`-g`) and `tailscale` (`ssh`) are
   deliberately not.
2. **The lists know a first word** when it is in `plain` or flagged by its own name
   (interpreter, privilege, indirect). **After any other first word every later word is a
   command position**, and so is the value of an option written `-name=value`: the first word
   may be a wrapper the lists do not name. `frobnicate sh -c ...` is `interpreter`,
   `frobnicate sudo id` is `privilege`, `sort --compress-prog=sh` is `interpreter`. The first
   word itself gets no flag: `frobnicate status nginx` stays ordinary. A missing entry in
   `plain` costs a tap when an argument happens to equal a listed program name
   (`frobnicate restart node`); a missing entry in the wrapper list no longer gives a listed
   program the ordinary tier. That is the point: the gap now fails towards the tap.
3. **Considered and not chosen.** Recognising the shape of an invocation (`sh -c`, `python
   -c`, `perl -e`) wherever it stands, without a list: it misses a script file, a shell
   reading stdin, `sudo`, `env`, editors and every interpreter whose code option the shape
   does not know, and it still needs a list to keep `journalctl -u node -e -n 100` ordinary.
   Classifying every word of every command again (`261130-135137-01`, reversed by
   `261130-140158-01` for over-triggering): `plain` is what keeps `systemctl status info`,
   `journalctl -u time` and `ls bash` ordinary.
4. **The page mirrors the rule** (`web/src/execspec.ts`, the byte-identical data), so it
   still derives every classifier flag itself and refuses a signed text without it. Shared
   vectors, `test/vectors/execflags.json`, are generated from the Go rule and checked by the
   page's tests.
5. **The analysis reads the trailing command.** In the argv itself (not inside a script),
   after a first word the lists do not know, the first later word that names a listed program
   is analysed as the command that word runs: the script of `frobnicate sh -c SCRIPT` is
   parsed and an unreadable one refused; `frobnicate sudo rm -rf /` is found. A listed name
   that ends the argv is read only when stdin (or `xargs`) can be its script, so `pidof sh`
   draws nothing. Inside a script only the listed wrappers are looked through, as before: a
   script is high tier by the shell's own flag.
6. **The exec helper** classifies the command as asked by its own lists when it parses the
   ticket (`ParseTicket`, unchanged). The file the first word resolves to is classified by its
   name with the approved arguments, without the rule of point 2 (`execspec.ResolvedFlags`):
   a known program may resolve to a file of another name (a multi-call binary, an
   alternative), and applying the rule there would refuse on the target what the broker
   approved as ordinary, with no way for the agent to ask for it at the high tier.

**Consequences, only up.** A command that was ordinary and is flagged now needs a red card
and a tap every time. A pending request made before the upgrade is shown and signed with the
flags derived now. A "don't ask again" rule or an SSH standing rule is tried only for a request
the broker classifies as ordinary now, so a rule for such a command stops applying and lapses
at its time. An auto template never matches a request that is flagged now; a stored auto
template whose own words or enum values are flagged now is handled by `261224-205121-03`. A
CLI or helper newer than the broker refuses an ordinary ticket for such a command ("its tier
does not match its command"); an older CLI or helper runs what a newer broker approved as
high.

**Still a false negative.** An unlisted wrapper before a program that is not flagged
(`frobnicate rm -rf x`: no flag, and `rm`'s rules do not see it); a program that takes a
script file, its own language or a `NAME=value` command; a program wrongly in `plain`.

**Tests.** `internal/execspec` `TestClassifierUnknownFirstWord`, `TestFlagVectors`;
`internal/cmdcheck` `TestWrappersOutsideTheListsAreLookedThrough`; `internal/client`
`TestExecHelperResolution`; `internal/server` `TestExecWrappersAreHighTier`; `web/test`
`exec.test.ts` (the mirror and the shared vectors).
