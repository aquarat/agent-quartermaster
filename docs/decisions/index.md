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

## Env names (Forgejo #2, #3)

- `261130-235314-01-env-names-three-classes.md`: names are allowed by default, approvable per
  set, or never; a set's revisions are its allow-list, and the signed record lists the names
  outside the defaults (`outside_defaults`).
- `261130-235314-02-go-and-short-prefixes.md`: `GO`, `SHEL`, `HIST`, `TERM`, `VIM`, `RUST`,
  `EDITOR`, `PROMPT` match the tools' own names, so `GOOGLE_API_KEY` is a credential.
- `261130-235314-03-never-list.md`: the never list covers what becomes approvable; every name
  0.12 accepted stays allowed by default.
- `261130-235314-04-default-credential-names.md`: `_SALT`, `_PASS`, `_PASSPHRASE`,
  `_CREDENTIAL(S)`, one qualifier after a credential word, Bundler host credentials (not
  mirror/local/build), Cargo and Poetry tokens, `NPM_TOKEN`.
- `261130-235314-05-plain-config-by-approval.md`: `RAILS_ENV`, `PORT`, `NODE_ENV` need the
  owner's approval; no default list of config names.
- `261130-235314-06-set-check-reports-every-problem.md`: `set check` reads past a refused name
  whose value is quoted and reports each name's class.
- `261130-235314-07-env-names-mixed-versions.md`: `name_rules` on release requests, 409
  `upgrade_required` for an older CLI, and the other version pairs.
- `261130-235314-08-run-env-rename.md`: `run --env NAME` takes a default name or the secret's
  own.
