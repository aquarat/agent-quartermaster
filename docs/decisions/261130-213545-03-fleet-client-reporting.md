# What each host's CLI reports, and how mixed versions stay compatible

- Date: 2026-11-30
- Decided by: a contributor (AI agent)
- Status: built on branch `fleet-upgrade`, not released

Every CLI already sends `User-Agent: aqmas/<version>`. From 0.13.0 it also sends
`X-Aqmas-Client: os=…; arch=…; install=user|system|other; autoupgrade=off|user|system` on
every agent API request, and the timer's check-in carries the same fields in its body plus the
outcome of an upgrade attempt.

The bastion records them after the client certificate is verified (`hostFromTLS`), in a new
table `fleet_clients` keyed by the host row, at most once a minute per host unless something
changed. It reads the version only from an exact `aqmas/<token>` User-Agent, because the local
Cloudflare and GitHub proxies forward a command's own requests with that command's agent.
Without the header (a CLI before 0.13.0) it records the version and clears the platform fields
only when the version changed, so a downgraded CLI does not keep a newer one's claims. The
fields are informational: nothing is authorised or refused by them, and a host can only
describe itself.

The Hosts page shows every active enrolment: version, platform, install kind, timer, last seen,
last check-in, last automatic upgrade with its error, and whether it is behind the target.
A host with an older CLI still shows its version, with "not reported" for the rest and the
command that opts it in.

Compatibility, both ways and additive only:

- new CLI, old bastion: the header is ignored; `POST /v1/fleet/checkin` answers 404 and
  `autoupgrade run` does nothing and exits 0; `status` says the bastion predates the feature.
- old CLI, new bastion: listed with its version; it upgrades by hand as before.
- JSON bodies are decoded leniently on both sides (unknown fields ignored); unknown header keys
  are skipped.
- Rolling the bastion back to 0.12.0: the two new tables are ignored.

Error text a host reports is stored as one line of at most 500 bytes with control and bidi
characters replaced, and drawn as text on the page.
