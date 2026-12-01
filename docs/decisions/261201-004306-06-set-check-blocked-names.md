# `aqmas set check` with the blocklist model

- Date: 2026-12-01
- Decided by: a contributor (AI agent)
- Status: built on branch `envset-names`, not released
- Supersedes: `261130-235314-06-set-check-reports-every-problem.md` (the part about name
  classes; reading past a refused name with a quoted value stands, as recorded there)

Only the file's syntax is a problem: a line that is not `NAME=value`, a name that is not
well-formed (lower case, `export NAME`), an unquoted value with quotes or `$`, a quoted value
that never closes. These are reported by line number only, the name never printed. A refused
name whose value is quoted does not stop the check; a quote before the `=` or inside a bare
value, or an unclosed quote, still does.

A blocked name is not a problem: it would import and reach the card. Stdout lists it with the
other names (one per line, then `add|replace|remove NAME` with a path, unchanged), and stderr
lists the blocked names with the reason for each and what the owner must do (drop or rename).
The summary counts keys and blocked names. Exit 0 when only blocked names are reported.
