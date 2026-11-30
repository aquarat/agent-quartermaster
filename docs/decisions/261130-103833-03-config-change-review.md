# A reviewed, passkey-approved way to change the pinned configuration

- Date: 2026-11-30
- Decided by: the owner
- Status: to build

At the organisations cut-over the owner signed a plan that pins a fingerprint of the
configuration (targets, CA pins). The broker refuses to start when the configuration file no
longer matches it (`cutover.go`, "signed personal catalogue differs from configuration"). That
protects against a quietly edited configuration file, but nothing lets the owner approve a
legitimate change: no SSH target can be added or changed (for example `source_address = false`)
on a cut-over broker.

Build a configuration change review: when the file differs from the pin, the broker does not
serve the changed targets; Admin shows the exact differences, and one passkey tap over that
exact difference re-pins (with the usual service revision bumps, so approvals made against the
old target definitions end). Searched before deciding: no such mechanism existed on main or on
any branch (2026-11-30).
