# Agents propose changes to aqmas's own configuration file

- Date: 2026-12-06
- Decided by: the owner ("agents should be able to propose changes to aqmas configuration";
  whole-file proposals, chosen from three options); the design is an AI agent's
  (`config-propose` workstream)
- Status: built on branch `config-propose`, for 0.18.0
- Builds on: `261206-130000-01-ssh-target-proposals.md`, `261130-103833-03-config-change-review.md`,
  the agent-queued maintenance tasks (docs/BASTION-ACCESS.md §7)

**What.** A host admitted to the personal organisation reads the configuration file (`aqmas
config show`, `GET /v2/config`), edits it and proposes the whole new file (`aqmas config
propose`, MCP `aqmas_propose_config`). It is the agent-queued maintenance task `config-apply`:
the owner approves it on its card with a pinned passkey; the root runner checks it again, keeps
a copy of the old file, writes the new one and restarts aqmasd (and puts the old one back if the
broker is not healthy). Wire contract: docs/API.md "Configuration proposals".

1. **Whole file, against a named version.** The proposal carries the new file and the SHA-256
   of the version it was edited from; the broker and the runner refuse it once the file on the
   machine is another one, so a proposal can never silently undo a later edit. `aqmas config
   show --out FILE` writes `FILE.base` so the CLI proposes against the right version.
2. **Locked parts.** A proposal may change `[[targets]]`, `[ttl]`, the Cloudflare zones,
   tunnels, guard rails, scopes and rates, `owner_name`, `client_cert_days`, `tls_sans` and
   `agent_api_url`. Everything else is locked, by name (`[seal]`, `[updates]`, `[bastion]`,
   `[vetting]`, `[access]`, `[ntfy]`, `public_base_url`, `data_dir`, the listeners,
   `cli_download_base_url`, the Cloudflare `api_base`, token credentials and files and
   `snapshot_dir`) and by default (any key the list does not allow). Why: those are trust
   anchors or decide where secrets go. A proposal pointing a "token file" at a file the broker
   can read and `api_base` at a server of its choosing would send that file away as a bearer
   token; changing update sources, Access or the seal recipient changes who is trusted. The
   rule lives in `config.ProposalLocked`, used by the broker (to refuse early) and the runner
   (authoritative).
3. **Two taps when the pinned configuration changes.** The first (red) tap is a setup/run
   signature, which is all the root runner trusts; the re-pin of SSH targets, `[ttl]` or
   Cloudflare needs the SSH CA, opened by a bucket-opening tap of its own. So after the restart
   Settings → Configuration shows the same change for a second tap, as after a hand edit.
   Folding both into one tap would need the runner to accept bucket-opening assertions, a
   larger change to the runner's trust; not done.
4. **The card shows every changed line** (with three lines of context; unchanged runs folded and
   counted; the whole proposed file one click away), against the current file only after the
   page checked its SHA-256 is the signed `old_sha256`. It is marked "Changes aqmas itself"
   (red), says that the broker restarts (buckets close, windows end), and carries the reason as
   unverified context, as every card.
5. **Plain text only**: tabs and line feeds, no carriage returns, controls or format characters
   (nothing can hide in the file, and the page and Go encode it alike). At most 32 KiB; the
   signed parameters of this task may be 48 KiB.
6. **No secret in a proposal.** A file holding `[ntfy] topic_url` (an unsealed broker keeps the
   topic there; it is a credential) is neither handed out nor proposed against: the request
   texts reach the audit log, the cards and the shadow vetting service.
7. **Limits** are those of every queued maintenance request: one pending per host, three in
   all, a cooldown. A proposal needs the maintenance runner (not bastion access).

**Review fixes (same day, an independent review).** `tls_sans` (on a sealed store a changed SAN
list turns the agent API off until the leaf is renewed, and the runner's health check sees only
the web listener), `client_cert_days` (unbounded, and not pinned) and `owner_name` (unbounded,
used in passkey ceremonies) are locked too: a proposal may change `[[targets]]`, `[ttl]`, the
Cloudflare zones, tunnels, guard rails, scopes and rates, and `agent_api_url`. Proposals are
refused before the switch to organisations (nothing would be held for the second review). A
proposed file may hold no multi-line strings and must keep `[bastion]` removable by the page
(`maint.ConfigEditable`, checked by the broker and the runner), so a proposal cannot take away
the owner's own later edits. The runner reads requests up to 256 KiB (the file is escaped three
times on the way), reads the file again just before writing it, and says truthfully what a
rollback did.
