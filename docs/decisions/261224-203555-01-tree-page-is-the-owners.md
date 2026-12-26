# Tree: the page's routes take the owner's session only

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. How
  much of the tree a person who approves for one organisation should see, once such people
  can be added, awaits the owner.
- Status: accepted, not yet released
- Changes: API.md "aqmas's own data tree" (Web API), [TREE.md](../TREE.md) "Interfaces"

**What was wrong.** `GET /api/ui/tree`, `POST /api/ui/tree/challenge` and
`POST /api/ui/tree/revoke` checked that there was a session, not whose. A decision
(`/api/ui/tree/decide`) was the owner's already. Nothing in the product creates a person who
is not the owner today, so nothing could be reached; with such a person, their session
would list every host's waiting read requests and write batches and every live read grant
across organisations, get the challenge text of another organisation's batch (and mark it
stale), and end any host's read grant.

**What is decided.** The three routes require the owner's session, by the check the
Workloads page uses for what spans organisations (`wlSessionDecider` with no organisation).
A session that is not the owner's gets the empty view from `GET /api/ui/tree` (as on a broker
without the tree, so a page that loads the panel for every session shows nothing rather
than an error) and 403 from `challenge` and `revoke`.

*For the owner:* the alternative is to show an approver the requests and grants of the
organisations they approve for, as the Workloads page does for grants. A read request is
not tied to one organisation (`fleet`, `hosts`, `audit` span all that admit the host), so
that needs a rule of its own; nothing is shown until there is one.

**Tests.** `TestTreeOwnerSessionOnly`.
