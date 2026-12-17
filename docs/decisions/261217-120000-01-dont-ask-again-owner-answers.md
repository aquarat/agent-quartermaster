# "Don't ask again": the owner's answers (Forgejo #23)

Superseded in part by `261217-163555-01-every-rule-follows-the-ceiling.md` (after 0.24.0: the
per-item limits of every kind follow `rule_max_hours` above 24 hours too).

- Date: 2026-12-17
- Decided by: the owner (comment on #23, chat on 2026-12-17 and a confirming question): keep
  the long rules and still offer them; offer "don't ask again" for signing (the "oracle" rule);
  one per-item control, as built; policy automatic approvals lapse after a configurable time;
  a contributor (AI agent) for the choices below
- Status: released in 0.24.0
- Supersedes in part: `261215-150000-01-dont-ask-again-24h.md` (the 24-hour ceiling for every
  kind, the start-up pass, the refusal of `standing_indefinite`, "no rule for signing")
- Changes: `docs/SIGNING.md` and `docs/SSH-KEYS.md` "Don't ask again"; `docs/API.md` (TTL
  choice, Vault actions, automatic approvals); `docs/EXEC.md`; `docs/ORGANISATIONS.md`;
  `docs/TREE.md`; `docs/AGENTS.md`; `deploy/bastion/config.example.toml`; `docs/UPDATES.md`

## The owner's answers

1. *Cap the existing longer rules at 24 h?* "You can keep 30-day rules and indefinite rules."
   Nothing is ended or shortened, and they are still offered.
2. *Signing?* "It can be very cumbersome to authorise 20 or more requests in a short space of
   time, so please offer the oracle option."
3. *One per-item control?* "Yes, we can go with that for now and see if it is sufficient."
   Kept as built.
4. (Asked with the answers.) Automatic approvals set in a policy get a time limit: they lapse
   after a configurable maximum, 24 hours by default, until the owner renews them with a tap.

## 1. Ceilings are settings, per kind

- **No start-up pass.** The pass that ended rules "until revoked" and shortened longer ones
  (`standing_ended`, `standing_shortened`) is removed, with its store function. A rule made
  before 0.24.0 is kept as it is.
- **SSH and exec rules**: `[ttl] max_standing_hours` (24) and, on owner devices,
  `owner_max_standing_hours` (720), used as written again (no clamp, no warning). Checked at
  the challenge (`policy.StandingHours`, the limits of the binding) and where the rule is made
  (`actionWithinCeiling` with the host class's hours).
- **Cloudflare rules**: the same hours, or "until revoked" where the organisation's policy has
  `standing_indefinite` on. Policies with it are accepted again (catalogue replacements,
  organisation requests, the default policy of proposed organisations), and a stored `true` is
  read as `true` (`offers_standing_indefinite`). A **new** organisation still starts with it
  off (`initialPolicy`, the page's `NEW_ORG_POLICY`): the owner turns it on in the policy. That
  keeps the signed vectors of organisation requests unchanged.
- **Every other kind** (SSH keys, signing keys, env sets and secrets, GitHub, Forgejo, Linear,
  tree reads): a new `[ttl] rule_max_hours`, 24 by default, 1 to 720. The per-item limits whose
  storage or signed format holds the value stop at 24 hours whatever it says (the env set table,
  the GitHub, Forgejo and Linear bounds, the tree's canonical record); raising those formats
  would make a rollback unable to read them, so it was not done. Above 24 the setting lengthens
  SSH-key and signing rules; below 24 it lowers every kind. The tree's read rules follow it
  through `treeRuleMax` (one line). *Superseded after 0.24.0 by `261217-163555-01`: every one
  of these kinds now follows the setting above 24 hours too, with the rollback notes there.*
- **The store's last line** reads the configured ceilings (`store.Limits`, set by the broker):
  the standing table refuses a finite rule longer than the longest class limit and "until
  revoked" for anything but Cloudflare; every other table refuses a rule longer than
  `rule_max_hours`.
- **Where the settings live.** The three new keys are in `[ttl]`, the pinned part of the
  configuration, because they limit what a tap can allow. Each is left out of the pinned JSON
  form while unset (`omitempty`), so an upgrade does not move the fingerprint; setting one is a
  configuration change the owner reviews in Settings like any `[ttl]` change.
- **The SSH-key limit** moves from `ssh_keys.standing_cap` (a pre-release column with a
  24-hour `CHECK`) to a new table `key_standing`, shared with signing keys and bounded by the
  setting. A store that has the old column has its values copied once.
- **The tree.** Commit 552b7a0 made a tree policy write turn `standing_indefinite` off because
  the broker then refused it; that is undone (`treeApplyPolicy` keeps the current value, the
  test expects it kept). A tree write still only narrows: `standing_indefinite` can only be
  turned off.

## 2. "Don't ask again" for signing (the oracle rule)

- **Per signing key, off by default**: the same `standing-cap` vault action as SSH keys (a tap;
  a new limit ends the key's rules), 0 to `rule_max_hours`.
- **Chosen on the card** of a signing request, single-use or time-boxed, up to the key's limit.
  The signed text carries `standing_seconds` and `standing_signatures_per_hour`.
- **What it approves**: single-use requests from the same host, address and binding, signed as
  asked, whatever they contain, at most 16 artifacts a request. A time-boxed request (`--ttl`)
  still asks: it is already a "don't ask again" of its own, and a rule over it would multiply
  what one tap allows.
- **Hourly cap**: `[ttl] signing_rule_per_hour` (30 by default, 1 to 1000), signed into each
  rule when it is made, so a later change of the setting does not widen a live rule. 30 is the
  host's own limit of signing requests an hour, and covers the owner's case of 20 requests in
  a short time. Over the cap the request is an ordinary card (not a refusal), audited as
  `sign_rule_over_cap`: the owner can still approve it.
- **Restart and Close all** pause it (the key's bucket is closed); the tap on the next request
  for that key re-arms it, as for SSH keys and tree reads. **Ends** when the key, its revision,
  the host's admission or the organisation's policy changes (the triggers of `sign_standing`),
  on Revoke (Approvals, a tap; the grants it approved end too), and at its time.
- **Never** for a hand-out. aqmas has no break-glass marking for a signing key: a key the owner
  wants tap-only keeps its limit off, the default.
- Audited: `sign_standing_create`, `sign_auto_approve` (with the digests and the hour's count),
  `vault_ssh_standing_revoke`. `standingKinds` lists `POST /v2/sign/requests` as a rule.
- Stored in `sign_standing` with SSH-login rules (a new column `per_hour`); a rule's kind is
  its key's scheme. The Approvals page lists both with Revoke.

## 3. Policy automatic approvals lapse

- **What they are**, found in the code: a Cloudflare scope marked automatic in an
  organisation's rules (`cf.read`, `cf.cache.purge`; for an item, its "auto" list), and an exec
  template whose approval is `auto`. A workload launcher's automatic approval already has a
  signed duration; its maximum is now the same setting. There is no automatic approval for an
  SSH target: an SSH set's rule cannot be marked automatic (only "don't ask again" rules).
- **The limit lives outside the signed policy**, in a new table `auto_approvals` keyed by the
  setting (kind and key: `set/scope`, `organisation/template`), so the policy, catalogue and
  template formats and the catalogue's pinned fingerprint are unchanged. A setting approves
  only while its row is not turned off and its end is ahead.
- **When the limit starts**: the owner's tap that turns a setting on (a policy replacement, a
  Cloudflare item's auto list, a template replacement; off→on only, so a tree write or an
  unrelated policy change never renews anything); at the start of the broker for every setting
  that is on and has no limit yet, which is how the settings that exist at the upgrade get the
  full time from the upgrade rather than an immediate lapse (`armed_by` "upgrade"); and, for a
  setting turned on by a path that sets none (an activation, a configuration review), at its
  first use ("turned-on"). A setting turned off in its policy forgets its limit.
- **`[ttl] auto_approval_hours`**, 24 by default, 1 to 720.
- **Renew** is a passkey tap over a new canonical object, `auto_approval` / `renew`, whose
  params are the setting and its time (`api.AutoApprovalRecord`); only the owner renews.
  **Turn off** needs no tap (it only removes access; the owner or an approver of the
  setting's organisation); the policy is unchanged and Renew turns it on again.
- **Buckets** (review, 2026-12-17): a lapsed or turned-off setting keeps no bucket open. The
  "auto" holds (a Cloudflare item's, `execauto` on the SSH CA) live only while a setting
  behind them is in force, and a card says its tap re-arms automatic approval only for one
  that is. Renew puts the hold back on a bucket that is open; on a closed one the next card's
  tap re-arms it, as after a restart.
- **The page** lists every setting with its time left, Renew and Turn off
  (`GET /api/ui/auto-approvals`).
- **Told and audited**: the sweeper sends an ntfy notice an hour before the end (a quarter of
  the time when that is shorter) and audits the lapse (`auto_approval_lapsed`), once each;
  `auto_approval_armed`, `auto_approval_renew`, `auto_approval_off`.

## Rollback to 0.23.0

0.23.0 starts on a 0.24.0 store: it ignores `key_standing`, `auto_approvals` and the new
columns, so signing has no rule and automatic approvals have no time limit while it runs. It
refuses unknown configuration keys: remove `rule_max_hours`, `signing_rule_per_hour` and
`auto_approval_hours` first; if the owner had reviewed a configuration with them, 0.23.0 then
cannot verify its pin, so it holds every SSH target and Cloudflare until the owner reviews the
configuration again, and that review revises every item of the configuration. Back on
0.24.0, the limits are where they were: a lapsed one stays lapsed until renewed, and settings
turned on under 0.23.0 get the full time from that start. Details in `docs/UPDATES.md`.
