# Every kind of "don't ask again" follows `rule_max_hours` above 24 hours

- Date: 2026-12-17
- Decided by: the owner (an optional extra after 0.24.0: env sets, secrets, GitHub, Forgejo,
  Linear and tree reads follow the configured ceiling like SSH keys and signing keys); a
  contributor (AI agent) for the choices below
- Status: built after 0.24.0, unreleased
- Supersedes in part: `261217-120000-01-dont-ask-again-owner-answers.md` ("the per-item limits
  whose storage or signed format holds the value stop at 24 hours whatever it says")
- Changes: `docs/GITHUB.md`, `docs/LINEAR.md` ("Don't ask again", bounds tables);
  `docs/ORGANISATIONS.md`; `docs/SSH-KEYS.md`; `docs/SIGNING.md`; `docs/TREE.md`;
  `docs/API.md` (TTL, Vault actions); `docs/BUCKETS.md` (schema); `docs/UPDATES.md` (rollback);
  `deploy/bastion/config.example.toml`

## What

`[ttl] rule_max_hours` (24 by default, 1 to 720) is the ceiling of every kind without a setting
of its own, and now every one of them can go above 24 hours when it is set higher. The default
is unchanged: nothing changes unless the owner raises the setting, which is a configuration
change the owner reviews. An unset `rule_max_hours` is still left out of the pinned
configuration form, and the catalogue's pinned fingerprint is untouched (no scope or catalogue
text changed).

- **The formats** hold the most the setting can say (720 hours): `envset.StandingCapMax`,
  `ghaccess`/`fjaccess`/`linaccess.MaxStandingSeconds` (and the page's `MAX_STANDING_SECONDS`),
  `api.TreeMaxRuleSeconds` (the tree canonical's check, and the page's `MAX_RULE`). The broker
  checks the configured ceiling where a limit is set and where a rule is made, as before
  (`standingWithinCeiling`, `store.Limits`).
- **The pages** offer 1, 6 and 24 hours as before, then 3, 7 and 30 days (and the ceiling
  itself when it is not a step) only up to the ceiling and the item's limit (`ruleSteps` in
  `web/src/vault.ts`; the tree keeps its 1, 4, 8 and 24 hours). A card never offers more than
  the broker accepts: the broker sends a card's limit within the ceiling (`standing_caps` of
  the env state, `standing_cap_seconds` of GitHub, Forgejo and Linear requests,
  `itemCapOffered`), and the key cards cut theirs to the vault state's `rule_max_seconds`.

## Per kind

- **Env sets and secrets.** `set_standing.cap_seconds` has a table `CHECK` of 0 to 86400, which
  SQLite cannot change without rebuilding the table (and 0.23.0 and 0.24.0 rely on it). A limit
  above 24 hours goes to a new table, `set_standing_long` (`cap_seconds > 86400`), and
  `set_standing` keeps `min(limit, 86400)`, so an earlier binary reads a valid 24-hour limit.
  The long row is in force only while `set_standing` is untouched since: triggers on
  `set_standing` (insert, update, delete) remove it, so an earlier binary's change of the limit
  (or a purge) wins, and coming back does not revive a limit the owner replaced. The store
  writes `set_standing` first, then the long row. The rules table (`env_standing`) has no
  `CHECK` on a rule's span; the store's own check already followed the setting.
- **GitHub and Forgejo.** `StandingCap` sits in the item's signed bounds. Two ways were
  possible: raise the format's maximum, or keep the signed bounds at 24 hours and put a longer
  limit in a side table, as `key_standing` does. **Chosen: raise the maximum** (720 hours) and
  check the configured ceiling where the owner sets bounds (`itemCapWithin`). Why:
  - one limit per item, in the bounds the owner signs and sees; a side table would make the
    signed bounds say one thing while another, separately tapped value decides, which is
    exactly what signed bounds are there to prevent, and would need a second control on the
    item page and a second canonical action;
  - the stored bounds are read without validation (0.23.0 and 0.24.0 check `Validate` only when
    the owner sets bounds, or when a tree write rebuilds them), so a longer value does not
    break an earlier binary; it only refuses to re-sign such bounds, which the rollback note
    covers ("lower to 24 hours first");
  - the honest cost on rollback is that an earlier binary honours the longer limit the owner
    signed. 0.23.0 has no ceiling of its own on these rules; 0.24.0 still checks
    `rule_max_hours` where a rule is made. Both are the owner's own signed choice.
  A limit the bounds already have is kept when the ceiling is lowered later (an unrelated
  bounds change does not have to lower it), but cannot be raised above the ceiling; a changed
  limit, lower ones included, is within the ceiling (`itemCapWithin`, which the data tree's
  bounds writes also check before a card, `treeBoundsAfter`). New rules and the card stop at
  the ceiling whatever the bounds say; a rule made before the ceiling was lowered runs to its
  own end, as every kind's rules have since 0.24.0 (Approvals → Revoke ends it).
- **Linear.** As GitHub. New in 0.24.0, so 0.23.0 has nothing to read; but a rollback to
  0.24.0 does (0.24.0 has Linear), with the same note as GitHub.
- **Tree reads.** `api.TreeMaxRuleSeconds` and the canonical check go to 720 hours;
  `treeRuleMax` already took the configured ceiling. It keeps its other bound, the host class's
  `max_standing_hours` (24 hours on an agent, 720 on an owner device), as `docs/TREE.md` said
  since 0.24.0: raising `rule_max_hours` alone lengthens an owner device's read rules, and an
  agent's only once `max_standing_hours` allows it too. That is the cautious reading; the view
  sends the page the agent class's value (`max_rule_seconds`). A stored read rule longer than
  24 hours is honoured by 0.24.0 (it checks a rule's length only where it is made).
- **SSH keys and signing keys** were already done in 0.24.0 (`key_standing`); their cards now
  share the steps above.

## What the earlier review got right and wrong

Checked against the code: `StandingCap` is validated only when bounds are set (`ghBoundsChoice`,
`fjBoundsChoice`, `linBoundsChoice`) and where a tree write rebuilds them (`treewrite.go`),
never when stored bounds are read; `set_standing` has the `CHECK`; the store's own check
followed the setting.
"Linear and tree reads have no rollback concern" holds for 0.23.0 only: a rollback to 0.24.0
reads both, so `docs/UPDATES.md` covers them.

## Rollback

To 0.24.0: it ignores `set_standing_long` and its triggers (an env set's limit reads as 24
hours; rules already made run to their end); it refuses to re-sign GitHub, Forgejo or Linear
bounds whose limit is above 24 hours (a bounds change, or a tree write on that item, is
refused until the limit is lowered), and honours them otherwise. Lower such limits to 24 hours
first if the bounds must stay editable. To 0.23.0, the same, plus the 0.24.0 notes. Details in
`docs/UPDATES.md`.
