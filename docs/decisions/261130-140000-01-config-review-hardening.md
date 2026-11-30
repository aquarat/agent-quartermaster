# Configuration change review: signed history, pinned [ttl], complete diffs

- Date: 2026-11-30
- Decided by: a contributor (AI agent), after an independent review of `ws/config-review`
- Status: built on branch `ws/config-review`
- Supersedes in part: `261130-112000-01-config-review-held-parts.md` (what a `[ttl]` change
  holds) and `261130-112000-02-config-review-repin.md` (how the history is trusted, the
  completeness rule, restored sets)

**The re-pin history is signed by the SSH CA.** The re-pin tap opens the SSH CA bucket for an
instant on a sealed broker (like an SSH approval); the CA signs each `config_repins` row over
`(seq, old fingerprint, new fingerprint, SHA-256 of the pinned configuration text)`. The row also
keeps the owner's full WebAuthn assertion for forensics. At start every row must verify against
the broker's SSH CA public key (on a sealed store the one the root-pinned manifest names) and its
pinned text must hash to its fingerprint; otherwise the broker **refuses to start** ("not signed
by this broker's SSH CA"). Refusing, rather than holding everything, because a row that fails is
evidence of a database written by someone without the CA, and the pin it leads to cannot be
trusted for anything. A database writer can still bring back an older, genuinely signed state
(truncate the history and the pin to an earlier step): that is the rollback-to-an-older-copy case
BUCKETS.md already lists as not detected. Settings shows the pin, the number of re-pins and the
last one.

**A changed `[ttl]` takes effect nowhere before the review.** Instead of holding every SSH target
and Cloudflare, the broker runs on the pinned `[ttl]` everywhere (grant limits, pending and
enrollment expiry, env and vault deadlines, the bastion's caps) until the re-pin; the new values
apply at the next restart. After a `[ttl]` re-pin every SSH target and Cloudflare are held until
that restart (as for a re-pinned Cloudflare change), so nothing is approved under the old values
on the new revisions. Chosen over holding those paths because the pinned values were reviewed and
nothing new is served under them.

**Complete by construction.** The diff compares the union of the JSON keys of both sides, and the
broker rebuilds the configuration from the pinned one plus exactly the shown changes, derives the
catalogue as the cut-over does and requires the loaded fingerprint. A review that does not
reproduce it is marked incomplete: everything is held and it cannot be approved (restore the
file). Added and removed targets list every key with a value, `false` and `0` included (null and
empty strings say nothing and are left out; the card shows an unpinned `host_key` as a row with a
warning).

**A restored set starts from the default policy.** A set removed earlier and added back (same
deterministic ID) gets the cut-over's default policy row at the organisation's current policy
revision, replacing what it had; relaxed proxy durations at that revision are dropped. The card
says so.

**Approval windows** ignore saved set IDs that are not eligible now (held or archived) instead of
invalidating the whole policy; a re-pin removes archived IDs from saved policies.

**Cloudflare while held is not decided item by item.** It is not set up while its change waits,
so the scope catalogue that a Cloudflare card is rebuilt from does not exist; nothing of it can
be used meanwhile (no proxy, no token delivery), pending requests expire, revoking the host ends
its grants, and the re-pin ends them all. SSH items of held targets can be denied and revoked.

**The review error is for admitted hosts only.** A host without an admission to the personal
organisation hears the uniform "not found", never a held target's name.

**Errors.** Only a moved pin or catalogue is a 409 conflict at the tap; anything else is a 500
with a log line.
