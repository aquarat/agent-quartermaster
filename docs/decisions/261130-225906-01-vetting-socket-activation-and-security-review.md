Superseded in part by `261130-231949-01-vetting-re-review-fixes.md` (the per-client revocation risk under "Accepted"; terminal sign-in and sign-out through the running service)

# LLM vetting: systemd socket activation instead of the group fallback; sign-in fixes

- Date: 2026-11-30
- Decided by: an AI agent (lead), from an independent security review of the web-UI setup
  (commits `345e237`..`4daf4ba`)
- Status: built
- Supersedes in part: `261130-222608-02-vetting-setup-from-the-web-ui.md` (the two variants, the
  automatic fallback into the broker's group and its exposure scan; the reach check now only
  verifies), `261130-222608-01-chatgpt-vetter-review-fixes.md` and
  `261130-222608-03-chatgpt-sign-in-from-the-browser.md` (a new sign-in no longer revokes the old
  one before the exchange)

**Why the fallback had to go.** Putting `aqmas-vet` in the `aqmas` group gives an
internet-facing service the broker's group: later tasks write secrets root:aqmas 0440 under
`/etc/aqmas` ("Enable self-update": the release-reading tokens, the deploy key), so a scan at
setup time proves nothing about tomorrow; the group can unlink or pre-create the runner's spool
`request` and block every Setup task; `aqmas-vet` owned its socket, so it could chmod it to
fake the "permission" that triggered the fallback; and a failed fallback was not undone.

**Socket activation is the only variant.** Two root-installed socket units:
- `aqmas-vet.socket`: `/run/aqmas-vet/vet.sock`, `SocketUser=root`, `SocketGroup=aqmas` (the
  broker's own group, which its `PrivateUsers=yes` maps to itself), `SocketMode=0660`,
  `RemoveOnStop`, `FileDescriptorName=broker`.
- `aqmas-vet-operator.socket`: `/run/aqmas-vet/operator.sock`, `aqmas-vet:aqmas-vet 0600`, for the
  `aqmasd vet` operator commands (and the runner's `runuser ... aqmasd vet health`), which run as
  the service's user and could not open the broker's socket any more. Config key
  `operator_socket`.

`aqmas-vet.service` has `Requires=`/`After=` both and `Sockets=` both, takes the listeners
(`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`, descriptors from 3) and serves the same API on each,
with the `SO_PEERCRED` check on every connection as before. It has no `RuntimeDirectory=`
(systemd creates the directory for the sockets) and is in no group but its own; the broker needs
no drop-in. Without activation the service still creates its sockets itself (tests, a start by
hand; `socket_group` applies only then and the setup task does not write it). systemd, not the
vetting account, owns the socket, so the account cannot change who may open it.

**The setup task** installs the three units, removes the broker drop-in of the earlier variant,
takes `aqmas-vet` out of the broker's group if it was put there (`gpasswd -d`), rewrites the unit
without `SupplementaryGroups=`, and the configuration without `socket_group`: a host that ran
the earlier variant converges. The reach check only verifies: it waits (up to 90 s, the broker
retries every minute) for an `ok` record made after the broker restarted, tolerating a first
error, and otherwise fails with what the broker recorded. Nothing is changed in response.

**Sign-in and sign-out.**
- A new sign-in exchanges the code, checks the token-sharing scope and the ID token, writes the
  file under the lock, and only then revokes the sign-in it replaced, best effort and outside the
  lock. Any failure after the exchange revokes the *new* refresh token; a failed sign-in never
  costs the working one.
- A refresh the service holds only in memory (its save failed) is the live sign-in: a new sign-in
  and a sign-out revoke it too.
- After a save that succeeded and a later one that failed, the service remembers the refresh token
  the file holds now (not the one it started from), so it never takes a spent token from the file.
- `aqmasd vet chatgpt-logout` signs out whatever `[openai] auth` says (the default token file and
  issuer when it is not `chatgpt`), and `--forget` deletes the file. "Set up LLM vetting" runs it
  when OpenAI switches to an API key, "Remove LLM vetting" always; if it cannot revoke, the file
  is deleted anyway and the owner is told to remove the connection in ChatGPT.
- The sign-in address is pinned in the broker and in the page to
  `https://auth.openai.com/api/accounts/authorize` (the configured `auth_url` is for the vetting
  service's tests only and never reaches a browser).
- The broker's sign-in routes answer an error, never an empty 200, without a connection to the
  vetting service or with unreadable signed parameters.

**Removal is re-runnable.** "Remove LLM vetting" is offered while anything of an installation is
left (units, `/etc/aqmas-vet`, `/var/lib/aqmas-vet`, the sign-in file, the account), and removes
whatever is there; run after "keep the votes" it deletes them and the account.

**Accepted:** revoking the old refresh token after the new one is saved could, if OpenAI revokes
per client rather than per grant, end the new sign-in too; the test call right after shows it,
and signing in again (nothing older left to revoke) recovers.
