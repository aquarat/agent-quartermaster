# agent-quartermaster (`aqmas`)

Credential broker for a single owner's fleet: AI agents and the owner request short-lived,
passkey-approved access (SSH certificates, Cloudflare API grants, env credential sets and
single-value secrets, signatures from keys that never leave the broker, single bound commands,
GitHub through a proxy that keeps the token; Forgejo and other HTTP APIs later) instead of
holding long-lived keys. The server (`aqmasd`) runs on a dedicated
bastion host; hosts enroll with the `aqmas` CLI.

## Status: alpha, use at your own risk

- This is **alpha software**. It works for its author's one installation; expect rough edges.
- It has **not had an independent security review**.
- It **brokers credentials**: SSH certificates, API tokens, signing keys. A mistake in it, or
  in how you deploy it, can expose them.
- **Use it at your own risk** (caveat emptor). There is no warranty; see the licence.
- **APIs, configuration and storage formats may change without a migration path** between
  versions.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

The approval page has seven tabs: **Approvals** for daily work, **Vault** for the credentials
(a searchable list of secrets, env sets, signing keys, SSH keys and what the broker holds; Add item, Delete;
Reveal after a tap), **Hosts**, **Activity**, **Security** (passkeys, open buckets, recovery key), **Settings**
(Setup, upgrades, policies) and **Help** for enrollment and command examples using the running
server’s URL and CA pin. The review behind this layout is [docs/UI-REVIEW.md](docs/UI-REVIEW.md).

## Install the CLI on a machine

Open **Help** on your broker's approval page. "Install aqmas and enroll a machine" has one
copy-paste command for every supported machine: Linux arm64, x86-64 and 32-bit ARM (ARMv6 and
later, for older machines such as a Raspberry Pi Zero or an ARMv7 board), macOS on Apple Silicon
and on Intel, in bash or zsh. It picks the build from `uname -sm` (an Apple Silicon Mac whose
shell runs under Rosetta still gets the arm64 build), says what it is about to do, downloads the
CLI of the release the broker runs from this repository's GitHub release, checks it against the
SHA-256 the broker recorded when it verified that release (the hashes are in the command; on a
broker that compares GitHub alone they are GitHub's published hashes as they stood then, with a
second source they are what both agreed on), stops on a mismatch, installs `~/.local/bin/aqmas`
and prints its version. It then asks on the terminal whether to enroll the machine and under
which name (the hostname, up to the first dot and lowercased, unless you type another) and runs
`aqmas enroll` with the broker's agent API address and CA pin. It needs no configuration on the
broker; without `agent_api_url` it installs only and says so. A broker without a verified record
of its release yet (before self-update is set up) checks against GitHub's published `SHA256SUMS`
instead, and says that this is a check against GitHub only. The macOS Intel build
(`aqmas-darwin-amd64`) is listed in its own `SHA256SUMS.extra`, and the 32-bit ARM Linux build
(`aqmas-linux-arm`, from 0.18.0) in `SHA256SUMS.more`; a broker whose record predates one of
them checks that build against the published file and says so. Per-platform install blocks
and the enroll-only command are on the same card for doing it by hand.

Later, `aqmas upgrade` upgrades the CLI from the broker
([docs/UPDATES.md](docs/UPDATES.md)); installed in `~/.local/bin` it needs no sudo. With
`aqmas autoupgrade enable` (the install command offers it) a host upgrades itself instead,
through the same checks, once the owner turns on fleet upgrades under **Hosts**: one passkey
tap upgrades every host that opted in.

## For agents

An agent on an enrolled machine learns aqmas from aqmas: `aqmas guide` prints the agent guide
of the installed version ([docs/AGENTS.md](docs/AGENTS.md): how approvals work, every command
with examples, what to do on each error), and `aqmas guide --json` is a command summary for
programs. Point an agent's notes or knowledge base at that command instead of copying it.

- **Discovery.** `aqmas ls` and `aqmas targets` list what the machine may ask for (paths,
  kinds, key names, SSH targets; never values). It is an owner switch per organisation,
  "Hosts may list what they can ask for" under Settings, off by default; while it is off a
  host has to be told each path.
- **Organisations.** `aqmas org ls` lists the organisations the machine is admitted to.
  `aqmas org request ORG --why "..."` asks to be admitted to one and `aqmas org create ORG
  --why "..."` proposes a new one; the owner decides on a card (admit, create and admit with
  one tap, or deny). The answer to a request never tells the machine whether an organisation
  exists; the owner can let hosts see organisation names (Settings → Organisations), off by default.
- **MCP.** `aqmas mcp` is an MCP server on stdin/stdout with the same abilities as tools:
  `aqmas_guide`, `aqmas_status`, `aqmas_list_credentials`, `aqmas_list_targets`,
  `aqmas_list_orgs`, `aqmas_request_org`, `aqmas_create_org`, `aqmas_run`
  (a command with a secret), `aqmas_sign`, `aqmas_with_ssh_key`, `aqmas_store_env`,
  `aqmas_with_github`, `aqmas_exec` (one bound command on a target) and the deprecated
  `aqmas_ssh_exec` (a command over an SSH login, only for targets without the exec helper; it
  will be removed in a later release).
  Register it with `claude mcp add aqmas -- aqmas mcp`, or
  `{"mcpServers": {"aqmas": {"command": "aqmas", "args": ["mcp"]}}}`. Tools that need the
  owner block until the owner decides; no tool returns a secret's value or a private key.
- **Secrets.** Vault → Add item → Secret holds one value (an API key, say) with the
  environment variable it is delivered as: `aqmas run ORG/SERVICE/SECRET --why "..." --
  COMMAND`, or `aqmas get` for the value itself.
- **Don't ask again.** When approving an env set or secret release the owner may choose
  "don't ask again" for 1, 6 or 24 hours, up to a limit set per item (one hour by default):
  the same machine then gets the same value again without another tap. Every delivery is
  still logged, and the rule ends when the value, the policy or the admission changes, or
  when the owner revokes it.
- **Files and some keys only.** A key of an env set can hold a file (a certificate, a key,
  a kubeconfig; binary too, up to 64 KiB): `aqmas set put PATH KEY --from-file FILE`, or
  "Add file" in the Vault. `aqmas run|checkout PATH --files` writes it as a private RAM-backed
  file and puts its path in the variable, removed when the command ends or at check-in.
  `--only KEY[,KEY]` releases just those keys of a set (one certificate and key pair out of
  several), and the owner's card says so.
- **Approving.** The Approvals page lists everything that waits for the owner, of every kind,
  oldest first, then what was approved and is still live. An ordinary approval is one click on
  its card: the text the passkey signs is prepared beforehand and can be read on the card
  first. A click on a card that has only just appeared or moved is ignored and says so, so a
  list that changes cannot put another request under the pointer. High-risk ones keep a
  separate "check, then confirm". Letting a new machine join and
  admitting it to an organisation is one signature. Each browser is offered notifications once.
- **Forgejo.** `aqmas fj` reads and writes your Forgejo through aqmas as a dedicated bot
  account (its token stays on the bastion): issues, pull requests, Actions runs and logs,
  and any API call, each checked against a grant you approved. `aqmas fj issue create`
  files an issue only after you approve its exact text.
- **Deleting on request.** `aqmas item delete ORG/SERVICE/NAME --why "..."` (and `aqmas set
  delete` for an env set) asks you to delete a whole item, such as a duplicate GitHub item.
  Asking changes nothing; a red card shows the item, its live grants and rules and who used it
  lately, and one tap over that exact item moves it to Vault → Deleted, restorable for 7 days.
- **The bastion itself.** `aqmas ssh bastion -- logs aqmasd` reads logs through a read-only
  account (one tap). A root session as the owner's admin account (`aqmas ssh|mosh` with the
  bastion's name or address) is a red card approved twice, from the hosts root allows: a
  list, or any host admitted to Personal. Your emergency key stays the way in when aqmas is
  down.
- **SSH keys.** Vault → Add item → SSH key holds a key pair for a forge or a server that
  takes a plain public key (a deploy key, an `authorized_keys` line). The page shows the
  public line to paste there. `aqmas ssh-agent ORG/SERVICE/KEY --why "..." -- git clone
  ssh://git@forge.example.com/...` runs a command with a private agent socket for that one
  key: one approval covers the logins within a time-boxed grant and the key never leaves
  aqmas. Handing the key file out (`aqmas ssh-key`) is a per-key setting, off by default,
  with a red card each time.
- **Delete.** An env set, secret, signing key or SSH key is deleted with one tap: unusable
  at once, restorable from Vault → Deleted for seven days, then destroyed.
- **One bound command.** `aqmas exec web-1 --why "..." -- systemctl status nginx.service`
  asks for exactly that command: the owner's card shows the words, the certificate can run
  nothing else and lives a minute, and the target's own aqmas checks a CA-signed ticket and
  runs it once, without a shell. Owner-signed command templates approve routine commands
  without a tap; root, high-risk targets, shells and `sudo` always need one.

## Documentation

- Design and milestone 1 scope: [docs/DESIGN.md](docs/DESIGN.md)
- The guide for agents (`aqmas guide`): [docs/AGENTS.md](docs/AGENTS.md)
- API contract: [docs/API.md](docs/API.md), shared types in `internal/api`
- Credential sets from the Vault tab (write-only form, reveal) and signing inside aqmas:
  [docs/SIGNING.md](docs/SIGNING.md). Signing keys should not leave aqmas where a signer
  scheme exists: agents call `aqmas sign ORG/SERVICE/KEY --why "..." FILE`; `aqmas run`
  remains for the cases where that is not possible.
- SSH key pairs in the Vault, and deleting Vault items (the seven-day bin, what a backup
  still contains): [docs/SSH-KEYS.md](docs/SSH-KEYS.md)
- Alerts for waiting requests (Web Push to the owner's browsers, ntfy, and optionally Apple
  alerts to the owner's native app): [docs/NOTIFICATIONS.md](docs/NOTIFICATIONS.md),
  [MOBILE.md](MOBILE.md)
- Host and Forgejo trust: [docs/HOSTS.md](docs/HOSTS.md)
- Command-bound SSH (`aqmas exec`, the exec helper, command templates): [docs/EXEC.md](docs/EXEC.md)
- GitHub through the broker's proxy (`aqmas gh`, the owner's token stays sealed): [docs/GITHUB.md](docs/GITHUB.md)
- Workload grants (one job's run of a trusted launcher, checked online by a trusted resource
  service; first increment): [docs/WORKLOADS.md](docs/WORKLOADS.md)
- Agents reading aqmas's own data (fleet, hosts, policies, their grants, audit) and proposing
  narrowing changes to settings (`aqmas tree`): [docs/TREE.md](docs/TREE.md)
- LLM vetting, shadow votes for study only (off unless configured): [docs/LLM-VETTING.md](docs/LLM-VETTING.md)
- Cloudflare (milestone 2): [docs/CLOUDFLARE.md](docs/CLOUDFLARE.md)
- Setup from the approval page (organisations cutover, sealing, self-update, upgrades) and the root maintenance runner: [docs/SETUP.md](docs/SETUP.md)
- Reproducible releases, `aqmas upgrade` and passkey-approved bastion updates: [docs/UPDATES.md](docs/UPDATES.md)
  Releases come from this GitHub repository alone by default (one published source, plus the
  bastion's own rebuild from source); a second, independent release source is optional and is
  named only in the bastion's configuration.

Toolchain: Go 1.27, Bun 1.4.4 for `web/`. `make vet test build`, `cd web && bun test`,
`make interop`, `make interop-cf`.

## Example deployment

Every site-specific value lives in configuration, never in the code:

- the bastion's `/etc/aqmas/config.toml` (`deploy/bastion/config.example.toml`): public URL
  (e.g. `https://approvals.example.com`), TLS SANs, targets with pinned host keys, ntfy topic,
  Cloudflare Access and Cloudflare account settings, and where releases come from (`[updates]`:
  GitHub by default, an optional second source);
- each enrolled host's `~/.config/aqmas/config.toml`, written by
  `aqmas enroll --server https://192.0.2.10:8443 --ca-pin sha256:...` (the host name defaults
  to the machine's hostname; `--name web-1` sets another);
- each target host's `/etc/aqmas/host-trust.conf` for `deploy/hosts/install-host-trust.sh`
  (`deploy/hosts/host-trust.conf.example`).

Examples in this repository use placeholders: `example.com`, RFC 5737 addresses
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and hosts such as `bastion`,
`build-box`, `web-1` and `db-1`, with login user `alice`. Keep your own deployment notes,
target lists and host keys in private ops documentation.

## Licence

agent-quartermaster is free software: you can redistribute it and/or modify it under the terms of
the GNU Affero General Public License, version 3 (AGPL-3.0-only), as published by the Free
Software Foundation. See [LICENSE](LICENSE). If you run a modified version as a network service,
the AGPL requires you to offer its source to the service's users.
