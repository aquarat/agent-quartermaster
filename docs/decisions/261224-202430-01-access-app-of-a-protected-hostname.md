# Cloudflare: the Access app of a protected hostname is not changed through aqmas

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. The
  reach of the change (the app's reusable policies and groups, and a refusal where a change
  used to pass) awaits the owner's confirmation.
- Status: accepted, not yet released
- Changes: `docs/CLOUDFLARE.md` §2.1 (`cf.access.apps`), §4 (the `access-protected-hostname`
  row, "The Access app of a protected hostname"); the approval page's texts for
  `cf.access.apps` and `cf.access.policies`

**Problem.** `access-protected-hostname` read only the body of an Access app POST or PUT: a
protected hostname never got an app. It did not read the app being changed. Where a protected
hostname has an Access app (the owner made it in the dashboard; the approval page behind
Access is the usual case, and the setup proposes that hostname as protected), a
`cf.access.apps` grant could move the app to another hostname with a PUT whose body no longer
names the protected one, delete it, or give it a `bypass` policy for everyone: every other
guard that names hostnames reads the existing object too (DNS records, Workers routes and
custom domains). The catalogue says of the scope "Never on aqmasd's protected hostnames".

**Decision.** The guard also reads the app as it is now, from the before-snapshot the write
already fetches. When any of its domains (`domain`, `self_hosted_domains[]`,
`destinations[].uri` / `.hostname`) touches a protected hostname, compared as the
`protected-hostname` guard compares and with an unjudgeable domain counting as a touch, these
are refused under the same guard name, never overridable by `cf.admin`'s header:

- `PUT` and `DELETE` of the app;
- `POST`, `PUT` and `DELETE` of its app-level policies (the before-snapshot of those writes is
  the app);
- `PUT` and `DELETE` of a reusable policy or of a group that the app uses. aqmasd already
  reads the account's app list for `access-policy-shared` on exactly these writes, and finds
  the use the same way (the policy's id in the app's `policies[]`, the group's id anywhere in
  the app), so nothing more is asked of Cloudflare.

Why the last point, which goes beyond the app's own routes: apps made in the dashboard use
reusable policies, so the plain way to open such an app is a `cf.access.policies` write to its
one policy, and a guard that held the app but not its policy would hold little. Creating a
policy or group stays free: nothing uses it until an app's PUT attaches it.

**What this refuses that passed before.** Repairing or removing, through aqmas, an app that
sits on a protected hostname. The guard's first purpose was that such a hostname has no app at
all (an identity provider behind Access breaks every login), and an owner whose protected
hostname got one by mistake might want an agent to delete it. That now needs the dashboard, a
`cf.call` card passing `access-protected-hostname` for the one call, or `cf.admin` where it
has no guard rails. For the owner: the alternative is a second list ("hostnames whose Access
app agents may not change"), so that `protected_access_hostnames` keeps its first meaning
only; that is a new configuration key, which older brokers refuse.

**Limits.** That an app's list entry carries its policies with their rules is how
`access-policy-shared` already reads it; it was not tried against Cloudflare. A group that
only another group includes is not followed. The Access organization and the identity
providers (`cf.access.idp-org`) are not held by this guard. With no protected hostname
configured nothing changes.

**Rollback.** No configuration or schema change. An older aqmasd reads the body only.

**Tests.** `TestAccessAppOfProtectedHostname`.
