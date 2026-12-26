# Hourly bounds on what one host makes the broker record and announce

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0. The three numbers
  are the owner's to confirm
- Status: accepted, not yet released
- Changes: `docs/API.md` (`POST /v1/requests`, bastion requests, exec, fleet check-in),
  `docs/DESIGN.md`, `docs/EXEC.md`, `docs/AGENTS.md`

**What was wrong.** Three things an enrolled host can make the broker do had no bound by time.

- A request for SSH, exec, Cloudflare or the bastion that waits for the owner is audited and
  sent to the owner's notification channels. The only limit was five pending at a time, and
  withdrawing a request frees its place at once. The newer request kinds (organisation
  requests, target proposals, deletion requests, GitHub, Forgejo, Linear, signing) each have
  an hourly limit for exactly this reason; these, the oldest, had none.
- An upgrade outcome reported with a fleet check-in is recorded and audited when it differs
  from the host's last one. Two texts sent in turn always differ. The route needs no admission.
- A command the static analysis refuses is audited and asks nobody.

The channel the owner is told to read after every decision, the page's recent activity and
the "used lately" facts of an item-deletion card (which reads the newest audit rows) all get
worse with such a flood.

**1. Requests that wait for the owner: 120 an hour per host**, counted over the four kinds
together, whatever became of them (`RequestsPerHour`, 429 `rate_limited`). A request approved
as it is made (a standing approval, an exec template or rule, an automatic Cloudflare scope)
notifies nobody: it is not counted and never refused by this limit, so what the owner has
already made automatic is not slowed down. The count is the store's (the `requests` table by
host and time, an index that exists): a request counts unless it was approved at the moment
it was made.

Why 120. Requests that all expire unanswered come to 30 an hour (five places, ten minutes
each). The other kinds allow 10 or 30 an hour, but one of their approvals lasts an hour or
more, while every exec command is its own request: a host running several agents through an
approval window can pass 30 honestly. 120 is one every thirty seconds for the whole hour,
each needing the owner's eyes.
*Alternative for the owner:* 60, or 30 as for the other kinds.

**2. Recorded upgrade outcomes: 12 an hour per host** (`fleetReportsPerHour`, one per
check-in interval), on top of the rule that the same outcome is recorded once an hour. A
report beyond it is a check-in only, as a repeated one is: the answer is the same 200, since
an older CLI must not fail over it. A fixed "one report an hour, whatever it says" would have
lost the success that follows a failure, which the page should show.

**3. Refused commands: 60 an hour per host** (`execRefusedPerHour`). A further refused
command is answered 429 `rate_limited` in place of 400 `command_unreadable`, and is not
audited. The bound also limits how fast a host can try spellings against the analysis.
*Alternative for the owner:* keep answering 400 with the reason and only stop auditing; that
keeps the message for an agent but leaves trying unbounded and unrecorded.

**Counts 2 and 3 are kept in memory.** A restart of the broker starts them again; a host
cannot cause one. They need no table, so an older broker reads the same database unchanged.

**What this does not do.** The item-deletion card still reads the newest 20 000 audit rows.
With these bounds one host needs more than a day of sustained activity to fill that window,
most of it notifying the owner, where it needed minutes of silence; a query bounded by time
needs an index on the audit log, which is a schema change left for a release that makes one
anyway. Other audited actions of a host (proxied
writes under a grant, tree reads, collections) keep their own limits and were not changed.

**Compatibility.** No configuration key, no schema change, no new field. A client sees 429
`rate_limited` where it saw 201 or 400 before; every CLI already prints that code.

**Tests.** `TestRequestsPerHour`, `TestFleetReportsPerHour`, `TestExecRefusalsPerHour`.
