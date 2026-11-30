# Root fleet-upgrade timer: the executable, children, trust failures and the pin's origin

- Date: 2026-11-30
- Decided by: a contributor (AI agent), fixing the findings of the second (security) review
- Status: built on branch `fleet-upgrade`, not released
- Amends: `261130-221734-01-fleet-root-timer-pins-trust.md`

1. **The executable itself must be root's.** A root-controlled directory was the only check;
   a user-owned or group/world-writable `/usr/local/bin/aqmas` in it could be rewritten by its
   owner and then run as root by the timer. `enable` (system install) and every run as root
   now require the executable to be a regular file (not a link) owned by root and writable by
   nobody else, and refuse with the `chown`/`chmod` that fixes it. A run reports the refusal to
   the bastion once.
2. **No child process inherits a real uid of root under the user's identity.** After giving
   up root (euid the user, real uid root) a child could call setuid(0). `autoupgrade` starts
   only `systemctl`, `loginctl` and `launchctl`, by absolute path (`/usr/bin`, `/bin`), never
   through PATH, with a minimal environment; when the process has dropped to a user it takes
   root back for the child and drops again afterwards (failing to drop again ends the process).
3. **A certificate failure is not an outage.** The pinned CA not vouching for the bastion's
   certificate, or the bastion refusing this host's client certificate (a TLS alert about a
   certificate), is a failure: logged once (kept in the state file, shown by `status`), exit 1.
   It cannot be reported to the bastion, because the TLS connection is what failed.
   Connection failures and HTTP 502-504 stay quiet outages.
4. **The pin is trust on first use, and the owner sees it.** `sudo aqmas autoupgrade enable`
   prints the server and CA pin it will write into the root timer and asks for confirmation on
   the terminal (`--yes` for scripts; the Help installer passes it, but it installs a user
   timer, which pins nothing). The pin is only as good as the user's configuration at that
   moment; UPDATES.md "Trust" says so and says to compare it with the Help page.
5. **The GitHub check runs as root when it reads nothing of the user's** (no `[github]
   token_file`): under sudo, with root's HOME, so on macOS the platform verifier does not
   consult the user's trust settings. The root timer's GitHub client ignores proxy settings
   from the environment.
6. **Smaller.** The state file, configuration, client certificate and key and CA file must be
   regular files (a FIFO would hang the reader); a run is bounded to 10 minutes; the release
   download is bounded by that, not by the 60-second API timeout; a group of 0 (root) is refused
   for the user a root command acts for; standing problems (a configuration that no longer
   matches the pin, an executable root must not run) are logged and reported once, not every
   five minutes; the pinned run uses the enrolment's CA certificate as the anchor when it is
   exactly the pinned one.
