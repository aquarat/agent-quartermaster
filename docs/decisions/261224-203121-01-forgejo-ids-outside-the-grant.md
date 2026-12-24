# Forgejo: an ID outside the grant is answered like an unknown ID

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0
- Status: accepted, not yet released
- Changes: `docs/FORGEJO.md` §5 "Lookups"

`docs/FORGEJO.md` §5 says a grant does not reveal which repositories the bot can see: a
repository the grant does not name is refused before Forgejo is asked. A call that names a
repository or a team by ID (`/repositories/{id}`, `/teams/{id}` and below) cannot be refused
before the lookup, and its refusal then carried the flags a grant would need, with the
repository's or the organisation's name.

The broker's resolver now checks the grant after such a lookup. When the grant does not
cover the repository, or names no repository of the team's organisation, the resolver
answers as for an ID Forgejo does not know, and the call is refused with one text for both
cases ("repository N could not be resolved, or the grant does not cover it"), no
`X-Aqmas-Needs`. A repository or organisation the grant does cover is named as before: the
host already holds that name.

Not done: the two cases still differ in how long the answer takes when the ID was looked up
within the last minute (the lookup is cached). The lookup counts against the grant's hourly
calls either way.

**Tests.** `TestForgejoLookups` (the server, against a stand-in for Forgejo).
