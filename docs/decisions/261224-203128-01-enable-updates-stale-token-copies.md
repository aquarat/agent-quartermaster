# Enable self-update: copies of older tokens are removed before new ones are staged

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a note of an independent review of the
  maintenance runner
- Status: accepted, not yet released
- Changes: nothing documented; `internal/maint/task_updates.go` (`tokenSwap.stage`)

"Enable self-update" replaces the release-reading tokens in steps: the new values are staged
as `NAME.new`, checked against the published releases, and only then moved into place, with
the previous file kept as `NAME.old` (an empty `NAME.old` marks "there was none") until the
broker has restarted on the new configuration. A rollback moves `NAME.old` back.

A run that ended after it cleared its journal and before it removed the `.old` files left
them behind, and nothing looked for them again. The next run that failed **before** its own
switch (a token could not be stored, the release check failed) called the same rollback,
which then put the older token back in place of the current one, or deleted the current one
where the left-over file was the empty mark. The broker would then read releases with a
token the owner had replaced, or with none.

`stage` now removes `NAME.old` together with `NAME.new`. This is safe because of the order
the runner already keeps: a run stages before it commits anything, and an interrupted run
(its journal is still there) is recovered, rollback included, before any new task starts;
so an `.old` file present when a run stages belongs to no switch that can still be undone.

The alternative, a rollback that knows whether this run has committed, needs state in
`tokenSwap` and in the journal's recovery path for the same result.

**Test.** `TestEnableUpdatesStaleTokenCopies`.
