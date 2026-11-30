# Decision log

One file per decision, the owner's or a contributor's (human or AI agent), named
`YYMMDD-HHMMSS-NN-title.md` in UTC; `NN` breaks ties when two are written in the same second.
Each record says who decided, what, why, and what it replaces. A record is never rewritten
once committed: when a decision changes, add a new record and mark the old one
`Superseded by <file>` in a line at its top.

Read the log before changing behaviour it covers, and add a record for every decision you make
while working on aqmas (design choices included, not only the owner's). Records before
2026-11-30 were not kept here; the design documents (`DESIGN.md`, `ORGANISATIONS.md`, ...) hold
those decisions in their "owner decisions" sections.

## Fleet CLI upgrades

- `261130-213545-01-fleet-upgrade-pull-agent.md`: an opt-in timer on each host pulls and
  upgrades through the verified path; the bastion never pushes.
- `261130-213545-02-fleet-upgrade-standing-order.md`: the owner's order is a standing
  "follow the bastion's release", signed once; off needs no passkey.
- `261130-213545-03-fleet-client-reporting.md`: what each CLI reports, and mixed versions.
- `261130-213545-04-fleet-installer-offer.md`: the Help installer offers automatic upgrades.
- `261130-221734-01-fleet-root-timer-pins-trust.md`: a root timer trusts only the bastion and
  CA pin root wrote into it; the user's configuration supplies the client certificate only
  (supersedes part of `-213545-01`).
- `261130-221734-02-fleet-review-fixes.md`: the installed version on the report, `disable`
  without an enrolment, `--config-dir` always, report coalescing, an unreachable bastion is
  exit 0, 503 while paused, unit details.
- `261130-224004-01-fleet-root-timer-hardening.md`: a root-owned executable, children only by
  absolute path and never while dropped, certificate failures are failures, the pin is shown
  and confirmed, GitHub checked as root, regular files only.

## Web UI

- `261130-233338-01-no-confirm-modal.md`: after a confirmed action the decision sheet closes
  by itself and the result is announced in a page notice (no "Done" to tap); warnings stay
  until dismissed, errors stay in the sheet with their retry; focus never falls to `<body>`.
- `261130-235146-01-notice-review-fixes.md`: two regions (ordinary results polite and timed,
  warnings assertive and kept until dismissed, also over a sign-in), above the phone tab bar,
  focus restored without scrolling and only for keyboard focus or after a decision (to the
  next card's same button), results reported even when a page change closed the sheet.
