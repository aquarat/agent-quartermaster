# The tunnel unit runs cloudflared as an unprivileged dynamic account

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a review of the bastion's units; it answers the
  open question "cloudflared runs as root" of `docs/DESIGN.md`. Changing the unit on an
  installed bastion is the owner's step and awaits the owner
- Status: built, not released. **Not exercised under systemd:** where this was written there
  was no systemd, so the unit was neither started nor checked with `systemd-analyze verify`;
  a test only checks the unit's text against the configuration example
- Changes: `deploy/bastion/cloudflared-aqmas.service`, `cloudflared-aqmas.yml.example`,
  `install.sh` (printed step 5), `docs/DESIGN.md` (runtime, open questions), `docs/UPDATES.md`
  (the note for existing installations)

**What was wrong.** `cloudflared-aqmas.service` had no `User=`. cloudflared, the one process on
the bastion that talks to the Internet side of the approval page, ran as uid 0 with an empty
capability set. That does not contain it: uid 0 without capabilities still opens every file
root owns (the maintenance secrets key, the alert credentials, the SSH host keys, backups),
and the service manager takes a caller of uid 0 for root. A compromise of cloudflared was
root on the bastion.

1. **A dynamic account, not a named one.** `DynamicUser=yes` with `User=cloudflared-aqmas`:
   the account exists while the service runs and owns nothing on disk. This is what
   `aqmas-lock-alert.service` already does. The alternative, a system account `cloudflared`
   with `/etc/cloudflared` readable by its group, needs an account created by the installer
   and makes the tunnel credentials group-readable; it would keep the file paths as they
   were. The owner may prefer it for an existing installation.
2. **The two files arrive as credentials.** `LoadCredential=` hands the configuration
   (`/etc/cloudflared/aqmas.yml`) and the tunnel credentials (`/etc/cloudflared/aqmas.json`) to
   the service; both stay root:root 0600 and the account cannot read `/etc/cloudflared`.
   Consequences: the credentials file has a fixed name (a unit file cannot hold the tunnel's
   UUID without being edited), and `credentials-file` in the configuration is the path the
   service sees, `/run/credentials/cloudflared-aqmas.service/credentials.json`. A token-based
   tunnel passes the token the same way (the unit's header gives the two lines).
3. **The hardening of `aqmasd.service`** that the unit lacked is added: `ProtectProc`, the
   remaining `Protect*` settings, `RestrictNamespaces`, `LockPersonality`,
   `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service` (a refused call fails with
   EPERM), and the broker's directories made inaccessible. With the account unprivileged these
   are a second layer, not the boundary.
4. **Existing installations change the unit by hand.** An upgrade never replaces unit files
   (`docs/UPDATES.md`), so the note there gives the steps, a check that the process is not
   uid 0, and the way back. An installation that runs the tunnel from the unit cloudflared's
   own installer writes (`cloudflared.service`) runs it as root as well and is pointed at the
   same steps.

**What remains.** The account reaches what any local process reaches: the web listener on
loopback, which the tunnel publishes anyway, and the agent API's port. A compromised
cloudflared still controls what the approval page shows (`docs/DESIGN.md`, "Approval
channel"); the passkey assertion per approval and the notice of what was applied are the
defences there, as before.

**Tests.** `TestTunnelUnitRunsUnprivileged` (the unit names an unprivileged dynamic account,
reads nothing from `/etc` itself, and the example's `credentials-file` is one of the unit's
credentials).
