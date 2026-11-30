# LLM vetting: fixes from the re-review; socket activation verified on systemd

- Date: 2026-11-30
- Decided by: an AI agent (lead), from the coordinator's re-review of `34897d5`..`800a86b` and
  the coordinator's check on a real systemd
- Status: built
- Supersedes in part: `261130-225906-01-vetting-socket-activation-and-security-review.md`
  ("Accepted": the per-client revocation risk was described wrongly)

**Verified on systemd 259 (Fedora 44)** by the coordinator, so no longer an open question:
- a `PrivateUsers=yes` service whose primary group owns a root:group 0660 socket-activated
  socket connects to it; a service that is not a member is refused;
- a supplementary group also opens it under `PrivateUsers=yes` (inside the service the group
  shows as 65534, but access is granted) — the earlier uncertainty would have resolved in favour
  of the first design, but socket activation stays: it keeps the socket's owner and mode out of
  the vetting account's hands and needs no group on either side;
- `RemoveOnStop=yes` removes the socket but leaves its directory (so removal deletes
  `/run/aqmas-vet` itself).

**No release contained the broker-group fallback** (commits `de277d2`..`4daf4ba`, superseded by
`84ba404` before any release). Only a by-hand installation from those unreleased commits could
have put `aqmas-vet` in the `aqmas` group; whoever made one should rotate what is root:aqmas 0440
under `/etc/aqmas` (the release-reading tokens, the deploy key) after running "Set up LLM
vetting" again, which takes the account out of the group.

**The per-client revocation risk, corrected.** If OpenAI revokes per client rather than per
grant, revoking the replaced sign-in after saving the new one ends the new one too, and the test
call right after the sign-in will probably not show it (the new access token stays valid until
its first renewal). Signing in again does *not* recover by itself if the file still holds the dead
token, because each sign-in revokes it and with it the new one. Recovery is **sign out, then sign
in** (the sign-out leaves no token to revoke). Two mitigations: a new sign-in no longer revokes a
sign-in OpenAI already refused to renew; and when a renewal is refused the health, the Vetters
table and the panel say "expired or was revoked (OpenAI refused to renew it): sign out, then sign
in again".

**Sign-in and sign-out from a terminal go through the running service.** `aqmasd vet
chatgpt-login` and `chatgpt-logout` (also the runner's use of it) talk to the service over the
operator socket, which covers a renewal the service holds only in memory. Only when nothing listens
(the service is not running, so nothing is in memory) do they work on the file alone; if the
service is there but does not answer, the sign-out still ends the file's sign-in but fails with
a message that a renewal held in memory was not revoked. The output says "revoked" only when
everything live was. The runner's result says "there was no live sign-in" when the file was
already a signed-out one. When the service stops, it saves a renewal held only in memory, or
revokes it if it still cannot be saved.

**Other fixes.**
- `/run/aqmas-vet` left by the earlier `RuntimeDirectory=` (owned by `aqmas-vet`; the socket
  units would reuse it): with the service and both sockets stopped, the setup task removes it
  unless it is root's and not writable by others (`os.RemoveAll`, which follows no link), then
  starts the sockets. Removal deletes the directory too.
- The `aqmasd vet` commands make themselves non-dumpable first (`PR_SET_DUMPABLE 0`, no core),
  so the sandboxed service cannot ptrace the operator commands the runner starts with `runuser`.
- Removal deletes `aqmas-vet` only if it is a system account (uid 1..999), and refuses before
  changing anything otherwise; it deletes the earlier broker drop-in and reloads systemd before it
  restarts the broker.
- The broker socket's group is the broker account's primary group, looked up, not assumed to be
  named like the account.
- `LISTEN_*` are removed from the environment whether or not they were meant for the process.
