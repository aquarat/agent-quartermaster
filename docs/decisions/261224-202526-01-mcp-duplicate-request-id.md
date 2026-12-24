# MCP: a tools/call under an id that is still running is refused

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a note of an independent review of the CLI
- Status: accepted, not yet released
- Changes: `docs/API.md` section 3 (`aqmas mcp`)

`aqmas mcp` keeps the running calls by their JSON-RPC id, so that `notifications/cancelled`
can end one and withdraw its request. A second `tools/call` with an id that was still
running replaced the first call's entry, and whichever call ended first removed the entry
altogether: from then on a cancellation reached neither, and a request stayed in the owner's
queue until its approval timeout.

The second call is now refused with `-32600` (invalid request) and nothing is started for
it. The id is compared as the bytes the client sent (`1` and `1.0` are two ids, as before).
The entry is removed before the call's answer is written, so a client that reuses an id
after its answer is not refused by a race.

The alternative, running both and keeping a list of cancel functions per id, would start a
second request to the owner for a message that MCP forbids ("the request ID must not have
been previously used"), and one cancellation would then withdraw both.

**Test.** `TestMCPDuplicateID`.
