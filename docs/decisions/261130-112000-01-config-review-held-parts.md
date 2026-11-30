Superseded in part by `261130-140000-01-config-review-hardening.md` (a changed `[ttl]`).

# Configuration change review: what a changed configuration holds back

- Date: 2026-11-30
- Decided by: a contributor (AI agent), building `261130-103833-03-config-change-review.md`
- Status: built on branch `ws/config-review`

A cut-over broker whose configuration file no longer matches the pinned fingerprint now starts
instead of refusing. What it does not serve until the owner has reviewed the change:

- **SSH targets** that were added, removed or changed (any key of the `[[targets]]` entry): no
  request, no approval, no certificate (also none already signed and not yet collected), no
  listing in `aqmas targets`, not eligible for approval windows. Their auto-approvals cannot
  issue. Denying, revoking and showing what exists still work, against the pinned definition.
- **Every SSH target and Cloudflare** when `[ttl]` changed: their limits derive from it.
- **Cloudflare** (requests, proxy calls, snapshots, child-token delivery) when `[cloudflare]` or
  the effective scopes changed: it is not set up at all, so a reviewed change takes effect at the
  next restart.
- **Everything the fingerprint covers** when the pinned configuration cannot be read back with
  its own fingerprint (a binary that encodes it differently), or when the fingerprints differ for
  a reason none of the above explains.

Served as before: unchanged targets, env sets, secrets, signers, SSH keys, the bastion (never part
of the fingerprint), enrollment and passkeys.

Still refusing to start, because these are not edits the owner can approve with a tap:

- a changed SSH CA or internal CA pin;
- a changed `public_base_url` (passkeys are bound to it, so no tap could approve it);
- a mismatch in a supervised mode (seal import, bucket migration, a format-1 sealed store,
  recovery), which work on a reviewed configuration only.

Agents asking for something held get HTTP 409 `config_review` with a message that the owner must
review a configuration change; the CLI maps it to exit 3 ("stop, tell the owner"), because asking
again cannot help.

Why: erring towards holding back anything the fingerprint covers that changed, while a single new
target no longer takes the whole broker down.
