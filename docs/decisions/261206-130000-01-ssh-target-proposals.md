# Agents propose SSH targets; the owner approves them on a card

- Date: 2026-12-06
- Decided by: the owner asked for issue #8 to be addressed (Forgejo #8, filed by an agent on
  another host after preparing two photo frames); the design is an AI agent's (`target-propose`
  workstream), following the issue's suggested shape and the existing re-pin
- Status: built on branch `target-propose`, for 0.18.0
- Builds on: `261203-141315-01-cloudflare-from-the-web-ui.md` (a configuration that lives in the
  pin), `261201-141827-01-org-requests.md` (a host's request the owner decides on a card),
  `261130-103833-03-config-change-review.md` (the configuration review re-pin)

**What.** A host admitted to the personal organisation proposes a new SSH target (`aqmas target
propose NAME --address A --user U ... --why ...`, MCP `aqmas_propose_target`, `POST
/v2/target-proposals`). The owner sees a card on Approvals; **Review…** has the broker read the
machine's host key and shows the exact configuration change; one passkey tap approves it. The
target is served at once. Wire contract: docs/API.md "SSH target proposals".

1. **Approving is a configuration re-pin**, the one Settings → Configuration and Cloudflare from
   the web already make: `organisations.Diff` between the pin and the candidate, the catalogue
   effects of `organisations.Repin` (the new set at `personal/fleet/NAME` with the default
   policy), a history row signed by the SSH CA (on a sealed broker the tap opens it for an
   instant), the anchor file moved. Nothing new is trusted: the review is complete or refused,
   it must name exactly one target `added` and nothing else, and the finish rebuilds it and
   compares the signed text byte for byte.

2. **Where an approved target lives (the issue's open question): in the pin only.** It carries
   `Source: "web"` (a field the file cannot set, omitted from the JSON form while empty, so no
   existing fingerprint changes) and is added to the loaded configuration at every start, as a
   web-made `[cloudflare]` is. The broker does not write `config.toml`: the root runner would
   have to edit a root-owned file from a request the broker made, which is a new path from the
   broker to root for little gain, and two sources of truth that can drift either way. So:
   - **the file wins**: a file target with the same name replaces the web one at the next start
     (the configuration review shows the difference, and approving it drops the web one);
   - a web target that no longer fits the file's targets (a name, alias, address or principal
     clash) is left out at start, and the review shows it as removed;
   - the owner removes a web target with **Remove…** in Settings → Configuration (one tap, the
     same re-pin with the target archived). Changing one is remove and propose again, or a file
     edit; agents cannot propose a change or a removal (later, if wanted).

3. **Live without a restart.** Target lookups (`Config.Target`, `Config.Resolve`) answer from a
   list that a re-pin replaces atomically (`Config.ReplaceTargets`, an atomic pointer shared by
   copies of the configuration); the rest of the configuration stays what it was at start. The
   Cloudflare-from-the-web candidate and the "file changed on disk" check use the live list, so
   a later Cloudflare re-pin keeps the web targets.

4. **The host key is the broker's reading.** When the owner opens the review (preview and
   challenge, never when a host asks: an admitted host cannot make the bastion connect
   anywhere by itself), the broker connects to `address:port` and runs an SSH key exchange that
   stops at the host key (no login; 10 s). It asks for the agent's key type when one was given,
   else ed25519, ECDSA, RSA. Then:
   - both and equal: pinned; the agent gave none: the broker's is pinned (the card asks the
     owner to compare the fingerprint with the machine if they can);
   - both and different: **cannot be approved** (deny and look). The agent cannot override it;
   - the broker could not reach the machine: the agent's key is pinned, with a warning that it is
     unchecked (the bastion may be on another network path than the hosts);
   - neither: cannot be approved.
   The key and its check are in the signed text; the finish does not read the key again.

5. **What an agent may propose**: `name`, `address`, `port`, `users` (1-8), `aliases` (up to
   8), `host_key`, an absolute `exec_helper` (root-owned; docs/EXEC.md), `high_risk`,
   `max_ttl_seconds`. Principal overrides, `source_address = false`, user-owned exec helpers,
   `exec_ca_file` and `exec_state_dir` stay file-only (each widens what a certificate can do or
   where it works). The CA, `public_base_url` and `[ttl]` are never touched.

6. **Who and how often.** Only hosts with an active admission to the personal organisation
   (targets are its `fleet` service). Ten minutes to decide, as env proposals; ten proposals per
   host an hour (each notifies the owner); one pending proposal per host and name; the shared
   pending cap. **No existence oracle**: a proposal for a name that exists is accepted like any
   other and the card says it cannot be approved, as organisation requests do. Host revocation,
   replacement and passkey recovery supersede pending proposals.

7. **Blocked while another change waits**: a configuration review, a restart owed after one, or
   a pin behind its anchor. The card says so; Deny is always possible.

8. **What the owner signs** never includes the host's reason (as organisation requests). Deny is
   a signed tap too (`object: "target", action: "deny"`), opening nothing.

9. **Not done (from the issue's suggestions):** an automatic test login after approval (the
   broker signing a certificate for its own key to check the target trusts the CA). It needs a
   login account and a principal on the target for the broker itself, which the targets do not
   have; the agent's first `aqmas exec` or `aqmas ssh` shows the same thing.

**Why not reuse Settings → Configuration as is.** It reviews a file the owner edited as root on
the bastion; the point of the issue is that adding a routine machine should not need a root
shell there.

**Review fixes (same day, an independent review of the branch).**

10. **A key type the machine does not offer is a mismatch**, not "unreachable": when the read
    for the agent's key type fails, the broker reads again with its usual list, and any key it
    gets is compared (and differs). Before, an agent could give a key of a type the machine
    lacks and have its own key pinned with only the "unchecked" warning. Legacy `ssh-rsa`
    (SHA-1) signatures are accepted for the read, last, so an old server is not left unread.
11. **A pin behind its anchor** (an older database put back) **does not bring web targets
    back**: they are not served (the configuration review shows them as removed) until the
    rollback is resolved: on a sealed broker by confirming in the Vault, on an unsealed one by
    deleting `config-pin.head` as root and restarting (the page says so).
12. **Another target at the same address and port**: a shared login user cannot be approved
    (asking by address would become ambiguous and fail for the existing target); a different
    pinned host key there cannot be approved; otherwise a warning names the other target.
13. The proposing host must still be admitted to the personal organisation at approval;
    loopback, unspecified, link-local and multicast addresses (and `localhost`) are refused.
