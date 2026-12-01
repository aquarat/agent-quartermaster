Superseded in part by 261201-004306-06-set-check-blocked-names.md (name classes; reading past a refused name stands)
# `aqmas set check` reads past a refused name and says what each name needs

- Date: 2026-11-30
- Decided by: a contributor (AI agent), for Forgejo #3
- Status: built on branch `envset-names`, not released

Until now a refused line that held a quote stopped the check ("nothing after line N was
checked"), because the quote might open a value that runs on, and the lines after it would then
be value text that must never be read or named as assignments. That also stopped it after the
most common case, a refused name with a quoted value (`LD_PRELOAD='...'`,
`export FOO="..."`).

When the refused line is `NAME=` followed by a quote, the value is now read exactly as an
accepted one would be (same quoting and escape rules), dropped, and the check goes on after its
closing quote: one run lists every problem. Its text is never kept or printed, and the lines it
spans are never read as assignments. The check still stops where the extent is not known: a
quote that is never closed, a bad escape inside it, a quote before the `=` or inside a bare value
(`FOO=it's`), or text with a quote after the closing quote. ParseFile (the import) uses the
same scanner and still refuses the whole file.

Messages for a refused name now say why: `export` is not accepted, the name is not capitals,
digits and underscores, or it is a name aqmas never stores (with the reason). The name itself
is still not printed for a refused line.

The check also reports the class of each name that passes, on stderr (stdout keeps one name
per line, then `add|replace|remove NAME` with a path, as scripts read it): names outside the
defaults are listed as needing the owner's approval, or, with a path, as already allowed for the
set when the set holds them; the summary counts "allowed by default", "already allowed for the
set" and "need the owner's approval". Names that need approval are not problems: exit 0.
