# Command analysis: more than 16 wrappers in front of a command is refused

- Date: 2026-12-24
- Decided by: a contributor (AI agent), on a finding of an independent security review; within
  the owner's decision of `261206-140527-01-command-analysis.md` (refuse the unreadable)
- Status: built on branch `fix/exec-risk`; awaiting review
- Changes: `docs/EXEC.md` §5.1; `internal/cmdcheck/codes.json` (a new code)

The analysis looks through wrapper programs one at a time, at most 16 for one command. Behind
a seventeenth it stopped and returned having read nothing of the command, without a finding:
`env env ... CMD` stayed high tier (every wrapper is flagged), but the red card showed no
findings for `CMD`, and a script there that the analysis would refuse was not refused.

**Decided.** Reaching the limit is a finding of its own, `limits.wrappers`, severity
`refuse`, like the other limits (`limits.depth`, `limits.nesting`, ...): the request is turned
away before the owner is asked, with the usual advice. No ordinary command stacks 16 wrappers.
The limit is `cmdcheck.MaxWrappers`. `limits.depth` was not reused: its words are about
scripts inside scripts.

**Compatibility.** A refuse finding is never signed or put on a card, so the new code reaches
a page only through its byte-identical copy of the table. A pending request made before the
upgrade whose command is refused now can only be denied (`261206-151655-01` item 10).

**Tests.** `internal/cmdcheck` `TestTooManyWrappersAreRefused`.
