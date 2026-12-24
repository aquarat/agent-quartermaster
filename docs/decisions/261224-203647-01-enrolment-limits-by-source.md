# Enrolment limits: by source, counting refusals, checked before anything is written

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0. What is left open
  (point 5) is the owner's to decide
- Status: accepted, not yet released
- Changes: `docs/API.md` (`POST /v1/enroll`, `GET /v1/enroll/{id}`), `docs/DESIGN.md`

`POST /v1/enroll` is the one route that changes something without a client certificate. Its
limits were 20 waiting enrolments in all and 3 per source address.

**What was wrong.**

- "3 per address" read as a bound on one party and was not: a machine with an IPv6 address
  has every address of its /64.
- A denial freed the place at once, so the same address could fill it again as fast as the
  owner denied.
- Every attempt, the ones the limits refuse included, parsed the body, verified the request's
  signature and took the store's write lock for a transaction that also expired stale rows.
- The holder of a poll token could keep any number of long-polls open, each reading the store.

**1. A source is an IPv4 address or an IPv6 /64.** The 3 are counted per source.

**2. A source's 3 are what waits and what was not approved in the last hour** (denied, or
left to expire). An approved enrolment does not count: several machines behind one address
can still be enrolled one after another as the owner approves them. A host whose enrolment
was denied by mistake has two more tries in the hour.

**3. The limits are checked first, in a read**, before the body is read; an attempt they
refuse costs one query and writes nothing. The write transaction checks them again, so two
attempts at once cannot both take the last place.

**4. At most 4 polls of one enrolment at once** (429 beyond). The CLI holds one.

**5. What this does not solve.** The agent API is meant for the LAN, where a party can take
several addresses. Seven IPv4 addresses (or seven /64s) can still hold all 20 places until the
owner denies them or they expire, and a real `aqmas enroll` is then refused. No count of
addresses fixes that for a route without authentication: a wider IPv4 prefix would also stop
a rack of honest machines, and letting a newcomer push out the oldest waiting enrolment lets
the same party push out the honest one. What would fix it is a gate the owner holds, for
example enrolments accepted only for some minutes after the owner opens a window on the
page, or a one-time code typed on the new host. That is a new owner-facing feature with its
own decisions and was not built here.
*For the owner:* whether to build such a gate.

Not done either: a limit on attempts per source by time (the handshake before it costs more
than the read that now refuses an attempt), and joining several waiting enrolments into one
notice.

**Compatibility.** No configuration key and no schema change. An older CLI sees the same 429
`rate_limited` as before, in one more case (after a denial). The 429 message for a source
changed.

**Tests.** `TestEnrollSource`, `TestEnrollmentLimitsBySource`, `TestEnrollmentLimitInAll`,
`TestEnrollmentPollsAtOnce`.
