# Tree: a refused write proposal names a value only under a read grant, is audited and rate limited

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0
- Status: accepted, not yet released
- Changes: [TREE.md](../TREE.md) "Writing" and its threat table, API.md "aqmas's own data
  tree", the guide (AGENTS.md)

**What was wrong.** No read grant is needed to propose a write (`261215-150000-02`), and a
proposal is checked against the current values before a card exists. The refusals said the
value outright ("X is 86400 now, not ...", "agents may only lower it (it is 3600 now)"),
were not audited (the refused proposal's transaction rolls back), and `POST /v2/tree/writes`
was outside the tree's per-host rate. Any admitted host could so read every writable setting
of its organisations without a grant, a card or a trace. Settings, not secrets.

**What is decided.**

1. A refusal names a setting's current value only where a live read grant of the asking host,
   for calls from its address, covers the path. Otherwise the same refusal is given without
   the value: "is not X now: read it again", "agents may only lower it".
2. Every proposal the checks refuse is audited: `tree_write_refused`, actor and object
   `host:NAME`, with the answer's status and code, the number of writes and the paths that
   are paths. Nothing the host wrote as free text is in the entry.
3. Proposals count in the host's tree rate, 60 calls a minute shared with reads and read
   requests. That also bounds the audit entries of item 2, so they need no throttle of
   their own.
4. What stays: the outcome of the checks is one yes-or-no answer about the current value (an
   accepted `false` means the switch was on; "may only lower it" means the number is not
   above the one proposed; a refused `old` means the value is another), and an accepted
   proposal still answers with each `old` value. Both are inherent in checking before the
   owner is asked and in the compare-and-swap the card shows, and both now leave a record:
   an audit entry for a refusal, a card and a notice for an acceptance. Requiring a read
   grant before any proposal would close it and would undo "no read grant is needed to
   propose", which the motivating case (turn fleet upgrades off) relies on; not done.
5. The checks at the owner's challenge and tap (`treeCAS`) keep naming values: that batch
   has a card which shows them.

**Compatibility.** Status codes and error codes are unchanged; the message text of a 403 or
409 differs for a host without a covering read grant. An older CLI prints the message as it
comes. `POST /v2/tree/writes` can now answer 429 `rate_limited` for the rate, as the read
routes do.

**Tests.** `TestTreeRefusedProposals`: five refusals without a grant name no value and are
audited; a grant on another branch changes nothing; a covering grant brings the value back;
60 proposals a minute, then 429 for proposals and reads alike, and a call over the rate is
not audited as a refusal.
