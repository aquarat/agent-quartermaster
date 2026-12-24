# Trusting aqmas on fleet hosts (milestone 1)

## sshd on each fleet host

`deploy/hosts/install-host-trust.sh` installs (dry run by default, `--apply` to change, backs
up what it replaces to `/var/backups/aqmas-host-trust/<UTC time>/`, validates with `sshd -t`
and `sshd -T` before reloading sshd, restores the backup on a failed check, then waits up to
10 s (`SSHD_WAIT_SECONDS`) for sshd's port(s) to listen again, since Fedora's reload briefly
closes the socket; `--uninstall` reverses it):

- `/etc/ssh/aqmas_user_ca.pub` (root:root 0644): the SSH user CA, from `aqmasd print-ssh-ca`
  on the bastion (the same key `GET /v1/ssh-ca` publishes). Only an `ssh-ed25519` line is
  accepted; `--ca-fingerprint` refuses any other key than the one the owner read.
- `/etc/ssh/aqmas_principals/alice` (root:root 0644, directory 0755): exactly one line,
  `alice@<name>`, where `<name>` is the host's name in aqmasd's `[[targets]]` (not
  necessarily `hostname -s`), for the login user from `--user` (repeatable) or `$SUDO_USER`;
  `root` is refused (meant for fleets with `PermitRootLogin no`).
- `/etc/ssh/sshd_config.d/10-aqmas.conf` (`deploy/hosts/10-aqmas.conf`):

```
TrustedUserCAKeys /etc/ssh/aqmas_user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/aqmas_principals/%u
```

sshd uses the first value it reads for these keywords, so no earlier file may set them (the
script checks `sshd -T`).

```
sudo ./install-host-trust.sh --name dev-1 --ca-key aqmas_user_ca.pub            # plan
sudo ./install-host-trust.sh --name dev-1 --ca-key aqmas_user_ca.pub --apply \
     --ca-fingerprint SHA256:<as read on the bastion>                              # do it
```

Site policy comes from `/etc/aqmas/host-trust.conf` (or `--policy FILE`; format in
`deploy/hosts/host-trust.conf.example`) plus `--refuse NAME|ADDRESS` and
`--needs-approval NAME`: refused hosts (always list the bastion, by name and address) are never
configured, needs-approval hosts only with `--i-have-owner-approval`. The login user defaults to
`$SUDO_USER`; pass `--user` otherwise.

### The bastion itself

Run by hand, the installer never configures the bastion: the site policy refuses it, and that
stays so. The bastion's own sshd is configured only by the maintenance runner, through the
Setup task **Allow aqmas access to the bastion** ([BASTION-ACCESS.md](BASTION-ACCESS.md) §3).
The runner calls the same script with `--bastion-self`, which skips the refuse rules for that
run and is accepted only together with `--inspect-user` and `--inspect-command`: it installs
the CA and the principals file of the read-only `aqmas-inspect` account, plus
`/etc/ssh/sshd_config.d/90-aqmas-inspect.conf`, a `Match User` block that forces that account
into `aqmasd inspect` and disables forwarding, and it checks with `sshd -T -C user=…` that the
forced command applies to the inspect account and not to the owner's (`--admin-user`). The
owner's principals file on the bastion is written by the runner from root's allowlist, with a
`from="…"` restriction. Nothing here touches `authorized_keys`: the emergency key remains the
way in when aqmas is down.

`AuthorizedPrincipalsFile` only affects **certificate** logins; existing `authorized_keys`
logins keep working, so rollout is additive. Removing long-lived keys from agent sockets and
`authorized_keys` is a later, separate step.

The certificate carries `source-address <requesting host>/32`, which OpenSSH's sshd enforces,
so a certificate copied off the requesting host is useless elsewhere.

Rollout order: one canary host, verify cert login + plain key login + `sshd -t`, then the rest.
Keep a second root session open while changing sshd on a host.

## Targets that run `aqmas exec`

A target runs bound commands ([EXEC.md](EXEC.md)) when, besides the above, the aqmas CLI is
installed **root-owned** (enrolling the target is not needed):

```
sudo install -o root -g root -m 0755 aqmas /usr/local/bin/aqmas   # later: sudo aqmas upgrade
```

`aqmas` is the release build for the target's platform (`uname -sm`): `aqmas-linux-arm64`,
`aqmas-linux-amd64`, or, from 0.18.0, `aqmas-linux-arm` for an older 32-bit ARM target
(`armv6l` or `armv7l`: a Raspberry Pi Zero or 1, an ARMv7 board). The helper and `aqmas
upgrade` work the same on each. `aqmas autoupgrade enable` installs a systemd timer, so on a
target without systemd (Alpine's OpenRC, for example) upgrade by hand with `sudo aqmas upgrade`.

and aqmasd's `[[targets]]` entry names it:

```toml
exec_helper    = "/usr/local/bin/aqmas"
exec_ca_file   = "/etc/ssh/aqmas_user_ca.pub"  # optional; the default, which this installer writes
exec_state_dir = ".local/state/aqmas/exec"     # optional; the helper's replay cache
```

The certificate's forced command starts that binary as `aqmas exec-helper`, which refuses to
run unless it and its directories are root-owned and not group- or other-writable, checks a
ticket signed by the same SSH CA, and runs the command once and without a shell. A helper the
account can replace (the Help page's `~/.local/bin/aqmas`, configured as `.local/bin/aqmas`)
needs `exec_helper_user_owned = true`; read EXEC.md §9 before setting it. Keep `ForceCommand`
out of `sshd_config` for the login user and options off the principals line; either would
change or break the forced command. A target without `exec_helper` refuses exec.
`exec_helper` is a start-up error on a target with a `principal` override (Forgejo: not an
OpenSSH server) and on a target with `source_address = false` (exec certificates are always
bound to the requesting address).

## Forgejo (built-in SSH server on :2222)

Details and the source reading behind them: `deploy/hosts/forgejo-ca.md`. In short:

- Forgejo checks certificates against `[server] SSH_TRUSTED_USER_CA_KEYS`
  (`GITEA__server__SSH_TRUSTED_USER_CA_KEYS` in the container environment).
  An unparsable value is fatal at Forgejo startup, and the value is split on commas.
- Forgejo does **not** map a principal to a user by name. It looks each certificate principal
  up as a *principal registered on a user account* (exact string match).
  `SSH_AUTHORIZED_PRINCIPALS_ALLOW` only limits what a user may register. The owner registers
  the principal once under *Settings -> SSH / GPG keys -> Manage SSH Certificate Principals*.
- **The principal must contain `@`**: aqmasd's config validation refuses a bare Forgejo
  principal such as `alice`, because a bare name would also log in as Unix user `alice` on
  any host that trusts the CA without an `AuthorizedPrincipalsFile`. M1 uses
  `principal = "alice@forgejo"`, so Forgejo needs
  `SSH_AUTHORIZED_PRINCIPALS_ALLOW = anything` (neither `username` nor `email` would accept
  that string; `anything` only affects what can be registered, not who can log in).
- **Stock Forgejo refuses every aqmas certificate that carries `source-address`**, which is
  every certificate of a target left at its default. The built-in server checks a certificate
  with `golang.org/x/crypto/ssh`'s `CertChecker.CheckCert` and declares no supported critical
  options, and `CheckCert` rejects a certificate with any critical option it was not told
  about. The login fails; nothing is silently ignored. Two ways out:
  1. **Patch the server to accept and enforce `source-address`** (declare it in
     `SupportedCriticalOptions` and refuse a connection whose remote address is outside it,
     as an x/crypto server does after `CertChecker.Authenticate`). The target stays at its default and a copied
     certificate is useless elsewhere. Prefer this wherever you can change the server.
  2. **Set `source_address = false` on the target** (next section), for a server you cannot
     patch. aqmasd then leaves the option out, and **a copy of the certificate works from any
     address until it expires**.
- Fleet hosts accept only `alice@<host>` and Forgejo only the registered `alice@forgejo`,
  so a host certificate does not open Forgejo and a Forgejo certificate does not open a host.
  aqmasd's config validation refuses two targets that would issue the same principal.
- With `ALLOW = anything`, any *other* Forgejo account could register a principal such as
  `alice@db-1`, and a db-1 grant would then open Forgejo as that account. Only matters if
  other accounts exist; register the owner's principal first.

## aqmasd targets config (excerpt)

```toml
[[targets]]
name = "db-1"            # [a-z0-9-]; used in principals and in `aqmas ssh db-1`
address = "192.0.2.61"
aliases = ["db.example.com"]  # optional; may not shadow another selector
port = 22
users = ["alice"]
host_key = "ssh-ed25519 AAAA..."   # pinned, sent as known_hosts_line in grants

[[targets]]
name = "forgejo"
address = "192.0.2.50"
port = 2222
users = ["git"]
principal = "alice@forgejo"        # registered on the Forgejo account; must contain "@"
max_ttl_seconds = 3600
host_key = "ssh-ed25519 AAAA..."   # the built-in server's key (ssh-keyscan -p 2222)
# source_address = false           # only for a server that refuses source-address; see below
```

Other per-target keys: `high_risk = true` marks the card `high`. `forgejo_user` is a
deprecated alias of `principal` and is subject to the same `@` rule.

On a broker that has switched to organisations, an added, removed or changed target is held
back after the restart until you approve the change in **Settings → Configuration**
([SETUP.md](SETUP.md#changing-the-configuration)).

### Adding a target without editing the file (0.18.0)

An agent that prepared a machine (the CA in `TrustedUserCAKeys`, an `AuthorizedPrincipalsFile`
listing `USER@NAME`, sshd reloaded) can propose it: `aqmas target propose NAME --address ADDR
--user USER --host-key-file KEY --why "..."` from a host admitted to the personal
organisation. The card on Approvals shows the target; **Review…** has the broker read the
machine's host key itself and shows the exact configuration change. One passkey tap pins it
and the broker serves the target at once. A key the broker reads that differs from the
agent's cannot be approved. The broker reads the key only from an address a target may have:
an address that is, or as a name resolves on the bastion to, loopback, link-local, multicast
or unspecified cannot be approved (propose the machine's own address). When the broker reads
no key, the card says in the broker's own words whether nothing answered or a machine
answered without a key it could read; either way approving then pins the agent's key,
unchecked. Such targets live in the pinned configuration, not in
`config.toml`: Settings → Configuration lists them with **Remove…**, and a target of the same
name added to the file replaces one at the next start. Agents may propose only `address`,
`port`, `users`, `aliases`, `host_key`, an absolute `exec_helper`, `high_risk` and
`max_ttl_seconds`; everything else is a file edit ([API.md](API.md#ssh-target-proposals-0180)).

### `source_address = false`: certificates not bound to the requesting host

`source_address` (boolean, default `true`) says whether this target's certificates carry the
`source-address` critical option. Leave it alone for OpenSSH and for any server that enforces
the option. Set it to `false` only for an SSH server that refuses a certificate carrying it
and that you cannot change: a Go server that calls x/crypto's `CheckCert` without
`SupportedCriticalOptions`, such as stock Forgejo.

What changes for that target:

- The certificate has no `source-address`. Whoever obtains a copy of the certificate and its
  private key can use it from any address until it expires; nothing else limits it.
- `max_ttl_seconds` may be at most 3600 (a start-up error otherwise) and is 3600 when unset.
- The approval card carries a warning and "High risk", and the text the passkey signs has
  `cert_profile` = `no-source-address;permit-pty;permit-port-forwarding` instead of
  `source-address;…`. aqmasd issues an unbound certificate only on a signature over that text.
- Every certificate needs its own passkey tap: no standing approval, no batch, no approval
  window. `aqmas targets` shows "certificate not bound to this host's address".
- The audit entry of each approval says the certificate is not bound to the source address;
  the ntfy notice and the Web Push of the request say so ("SSH access NOT bound to its
  address"), and the active grant on the Approvals page carries the same warning.
- The certificate keeps `permit-pty` and `permit-port-forwarding`: such a target may be a
  general SSH server, and the profile is the one a bound certificate has, minus the binding
  (`decisions/261130-150000-02-release-review-fixes.md`).
- The target offers no exec (`exec_helper` is refused with it).
- On a re-pin that turns it on (or off) for an existing target, the target's policy row is
  derived again: standing approvals off while unbound, back on when it is bound again.

Limits:

- It needs the organisations catalogue. Before the cutover the signed text has no certificate
  profile, so requests for such a target are refused (409).
- The cutover pins `[[targets]]` in the configuration fingerprint, and `source_address = false`
  is part of it: the plan you sign at the cutover lists `SourceAddress: false` for the target.
  On a broker that is already cut over, adding the key to a target changes the fingerprint, so
  the target is held back until you review the change in **Settings → Configuration**, exactly
  as for any other change to a target; the review lists `source_address` going from unset to
  `false`. `source_address = true` is the default and changes nothing.
- The bastion's own sessions ([BASTION-ACCESS.md](BASTION-ACCESS.md)) are not a target and have
  no such key: their certificates always carry `source-address`.

`aqmas ssh alice@192.0.2.61` and `aqmas mosh alice@db.example.com` share the
`alice@db-1` cache. For services sharing an address, use `user@address:port` or the
canonical target name. Names and aliases are matched case-insensitively without DNS lookups.
Use canonical names for `ssh-config`. Mosh needs the client locally, mosh-server on the
destination, and a reachable UDP port. The SSH certificate authenticates its bootstrap.

Using a Forgejo grant from git: `aqmas cert git@forgejo --why "..."` prints the key,
certificate and known_hosts paths; use them in `GIT_SSH_COMMAND` with the same options
`aqmas ssh` passes (`-F none -o IdentitiesOnly=yes -o IdentityAgent=none -i KEY
-o CertificateFile=CERT -o UserKnownHostsFile=KNOWN -o StrictHostKeyChecking=yes`). A
`git-ssh` helper is an open question (DESIGN.md).
