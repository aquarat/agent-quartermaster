# Command templates survive a [ttl]-only re-pin

- Date: 2026-11-30
- Decided by: the lead; built by a contributor (AI agent)
- Status: built on branch `release/0.12.0`
- Supersedes in part: `261130-150000-02-release-review-fixes.md` item 1 (which sets leave the
  command templates at a re-pin)

A re-pin removes an SSH set from the command templates only when that target's own definition
changed (any key of its `[[targets]]` entry: address, port, users, principal, host key,
`high_risk`, `max_ttl_seconds`, `source_address`, the `exec_*` keys, ...) or the target was
removed (its set archived); also, conservatively, every set when the pinned configuration could
not be verified. A set revised only because `[ttl]` changed keeps its templates: an exec
certificate lives a fixed 60 seconds whatever `[ttl]` says. The other effects of a `[ttl]`
re-pin stay as they were (every set revised, approvals and rules bound to the old revisions
end, SSH and Cloudflare wait for the restart).

The signed review's `command_templates` is now the list of set paths that leave the templates
(it was one fixed sentence), the card lists them, and the re-pin removes exactly the listed
sets. Tests: `TestRepinDropsSetsFromCommandTemplates` (a `[ttl]`-only re-pin keeps the
templates and they approve again after the restart; an address change drops the target's set;
remove and re-add), `TestDiffTTL` and `TestDiffTargets`.
