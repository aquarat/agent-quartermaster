# Keeping the agent API to the LAN is the operator's step, and the documents say so

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a review of the bastion's installer; whether the
  installer should do more is the owner's choice and awaits the owner's confirmation
- Status: documents and the example changed; no behaviour changed
- Changes: `deploy/bastion/install.sh` (printed step 2), `config.example.toml`,
  `aqmas-firewall.service` (header), `docs/DESIGN.md` "Runtime on the bastion"

**What was wrong.** DESIGN.md said of the agent API "firewall it to the LAN", and the installer
printed "Open the agent API to the LAN only" above a firewalld rule that only opens the port
for one range and keeps nobody else out. The example configuration listens on every
interface, IPv4 and IPv6. The rule set that does restrict the port
(`deploy/bastion/aqmas-firewall.nft` with `aqmas-firewall.service`) is shipped, and nothing
installs it or mentioned it. Where firewalld is not running, its zone already admits the
port, or the machine has a routable IPv6 address, the enrolment endpoint and the TLS listener
are reachable from wherever the machine is.

**Decided.** The words are made true; the installer still performs no network step. It now
says that nothing restricts the port, gives the two ways to do it (one address in
`listen_agent`, or the shipped nft table, with the commands to install it), and says of the
firewalld rule that it only opens. The example configuration and DESIGN.md say the same.

**Why not have the installer do it.** `install.sh --apply` would need the LAN's range as an
argument and would load a packet filter on the machine it runs on: a wrong range cuts every
host off from the broker, and the rule set could not be exercised where this was written. An
installer that refuses `--apply` without a range, or that enables the table itself, is the
alternative; so is an example that binds the LAN address. Each changes an installation step,
which is the owner's to decide.
