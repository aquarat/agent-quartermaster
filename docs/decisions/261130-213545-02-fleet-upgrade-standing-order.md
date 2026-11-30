# The owner's fleet upgrade order is a standing "follow the bastion" setting, signed once

- Date: 2026-11-30
- Decided by: a contributor (AI agent); the owner asked for upgrades to be automatic after one
  action, the lead suggested a standing setting with a per-version confirmation
- Status: built on branch `fleet-upgrade`, not released

The order has two states:

- **follow**: hosts that opted in keep the aqmas CLI at the bastion's verified release record
  (`latest.json`, the record `/v1/releases/latest` serves and the bastion's own install
  writes). Turning it on is a passkey-signed action, object `fleet`, action `set`, id `cli`,
  params exactly `{"mode":"follow","version":"X.Y.Z"}` with the release the bastion holds when
  the owner signs. The challenge and the decide both refuse when the record names another
  release (the owner reviews again). The web UI parses and describes the canonical text and
  refuses to sign anything else, like every signed action.
- **off**: no passkey, only the session (it only stops something; like turning LLM vetting
  off). Audited, with a revision check against a stale page.

Per-version confirmation: while the order is on, the next release hosts install is the one the
owner approves for the bastion itself (Settings → Setup → Upgrade aqmas). That approval is
already a passkey-signed `update` whose canonical text names the CLI digests; asking for a
second tap per release for the fleet would contradict "automatic after one action" without
adding a check the bastion approval lacks. The fleet card says this in its warning, and the
order records the version that was current when it was turned on.

Not a one-off "upgrade to X now": that would need a new tap after every bastion upgrade, which
is what the owner wants to avoid.

Trust: the passkey stops a stolen web session or an agent from starting fleet-wide installs.
A host cannot verify the owner's passkey itself (it has no copy of the owner's credentials),
so a compromised aqmasd could tell hosts the order is on. What it could make them install is
still bounded by the host's own checks: a strictly newer release whose digest GitHub publishes
and the bastion's record repeats, the same bound as a manual `aqmas upgrade --yes`. A host
that must never change unattended does not enable the timer.

Revisit if the owner wants per-host or per-group orders, or a hold at a fixed version.
