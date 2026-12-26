# Several sets in one request: every approved path is a set path; shell records are checked before collecting

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from two notes of an independent review of the CLI
- Status: accepted, not yet released
- Changes: the CLI's handling of a multi-set release (`261202-003000-01`); no wire format

**Approved paths.** The CLI checks each approved release against its own selectors. A glob
matches three-segment paths only, but a `--set-regex` matches whatever text the regex
accepts, and the file names of `aqmas checkout` took the third segment of every approved
path: with a broker that answered with a two-segment path the CLI stopped with a Go panic
instead of an error. A release whose path is not `org/service/set` (three slugs) is now
"not the ones asked for", like any other set that was not asked for, before anything is
collected. An honest broker only has such paths, so nothing changes against 0.26.0 or 0.27.0.
`fileNames` itself no longer indexes a path it has not checked.

**Shell records.** `aqmas checkout-shell` of one set refuses, before the owner is asked, a
set that is still checked out to a shell (its record could not be saved after the values
were collected). The multi-set form had no such check: the failure came after every set was
collected, left records for the sets before it, and printed no exports. It now checks

- the sets named outright before the request is made (no card), and
- every approved set, glob and regex matches included, after the approval and before the
  first collection.

The second check still costs the owner's tap, because with listing off the CLI does not
know what a glob matched until the approval; nothing is collected, so the grants lapse
unused. Asking the broker for the matches first was the alternative; it would tell a host
with listing off what exists, which `261202-003000-01` rules out.

**Tests.** `TestRunGroup` (a path that is no set path), `TestGroupFileNames`,
`TestGroupShellAlreadyCheckedOut`.
