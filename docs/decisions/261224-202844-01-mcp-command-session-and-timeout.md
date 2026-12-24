# MCP: a command leads its own session; a timeout stops its process group; a late error is not an approval timeout

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of an independent review of the CLI;
  the two choices marked below await the owner's confirmation
- Status: accepted, not yet released
- Changes: `docs/API.md` section 3 (`aqmas mcp`), `docs/AGENTS.md` ("Using aqmas from an MCP
  client"); the results of `aqmas_run`, `aqmas_with_ssh_key`, `aqmas_with_github`,
  `aqmas_with_linear` and `aqmas_ssh_exec` gain the optional field `warning`

**What was wrong.** The MCP tools that run a command on the host started it with
`exec.CommandContext` and nothing else.

1. `timeout_seconds` ("seconds the command may run once started") killed the first process
   only. What it had started ran on with the delivered values in its environment, while the
   result said `timed_out: true`.
2. A command that exited 0 but left a process holding its stdout or stderr came back as a
   tool error (`exec: WaitDelay expired before I/O complete`), without exit code or output,
   although it had run and the credential had been delivered. The natural reaction to an
   error is to call again: another card, another delivery.
3. `approval()` turned any error that came back after the approval deadline into "the owner
   did not decide within the approval timeout; the request was withdrawn", also when the
   owner had approved and the command, which runs under the call's own context, failed later.

**What.**

1. The command is started as the leader of a new session (`setsid`), so it has a process
   group of its own. At the timeout, and when the call is cancelled, the whole group gets
   `SIGKILL`. A process that leaves the group on purpose (a daemon that calls `setsid`
   itself) is not reached; that is a deliberate act of the command.
2. A session rather than only a process group (**awaits the owner's confirmation**): with a
   group alone the command would stay in the session of the terminal the server was started
   from, as a background group. A tool that prompts there (`sudo`, `ssh` without
   `BatchMode`) would be stopped by the terminal driver and sit until the timeout; before
   this change it competed with the harness for the terminal. Without a controlling terminal
   it fails at once, which is what the tools already say ("there is nobody to answer
   prompts"). The alternative is `Setpgid` only.
3. `exec.ErrWaitDelay` is a completed run: the result has the exit code (0), the output
   until then, and `warning`. The process that still holds the output is **left running**
   (**awaits the owner's confirmation**). Killing the group there too was the alternative. It
   was not chosen because it would treat two equal cases differently: a background process
   whose output is redirected never triggers the wait and would survive, and one that exits
   non-zero is reported as an ordinary exit by Go without the marker. "Whatever is left of
   the group dies when the command ends" would be the consistent strict rule, and it would
   end a server that a command starts on purpose (`aqmas run` at the command line replaces
   itself with the command and has never stopped its children either).
4. `approval()` reports an approval timeout only when the flow itself returned a
   cancellation (`ErrCancelled`, `context.DeadlineExceeded`, `context.Canceled`) after the
   approval deadline. Every flow run under it returns one of these when its context ends
   (`sleepCtx`, the API client and the proxied calls return `ErrCancelled`).

Not changed: `aqmas_exec` runs its command on the target through the exec helper and is not
part of this; `aqmas run` at the command line still replaces itself with the command.

**Tests.** `TestRunCapturedTimeoutStopsTheGroup`, `TestRunCapturedOutputLeftOpen`,
`TestRunCapturedHasNoTerminal`, `TestApprovalTimeoutOnlyForAWait`.
