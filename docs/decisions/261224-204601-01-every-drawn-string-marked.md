# The page marks hidden and blank characters in every string it draws, not only where a call site asks

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. Marking
  the no-break space and the other space separators awaits the owner's confirmation: text
  that uses them honestly (French punctuation, CJK text, "10 MB" typed with a no-break space)
  now shows markers.
- Status: built, not released

**What was wrong.** `visibleText` (`web/src/format.ts`) turns invisible and direction-changing
characters into `⟨U+XXXX⟩` markers, but only where a call site wrapped its string in it. The
DOM builder put any other string in as it was. A review found about ten places that drew
names from the broker or from an upstream service (bot logins, repository names, Linear
viewer and workspace names, hosts, paths, file names) without it. None could run script; all
could show text that differs from what it is. And characters that draw as blank but are not
the space passed unmarked everywhere: every other space separator, the blank Braille pattern,
the null notehead. They can pad a value or push part of it out of sight.

**What is built.**

- *The builder marks.* `append` in `web/src/dom.ts` (used by `h` and `replace`) draws every
  string child through `visibleText`. A call site can no longer forget it; the calls that
  exist stay (applying it twice changes nothing). Two exceptions, both explicit: `asIs(text)`
  makes a text node that is drawn exactly, used for a revealed value only (the owner may
  select and copy it, so each character must be the secret's own); and the text of a
  `<textarea>` is its value, not something drawn.
- *Text set another way.* The summary lines of the Forgejo, GitHub, Linear, signing and SSH
  key cards are set with `textContent`; they now pass through `visibleText` by hand.
- *The rule for characters.* Every character of the general category Cf (format) is marked,
  as `visibleText` already did; this is the rule `internal/maint/spec.go` applies to text the
  broker must show, where it refuses them. A test now writes the category out code point by
  code point. Added: every space separator (Zs) other than U+0020, U+2800 and U+1D159. Space,
  tab and newline are left as they are.

**Not chosen.** Marking only the two characters that are never honest text (U+2800, U+1D159)
and leaving the space separators: the no-break space is the one most useful for padding,
because the page does not collapse it. Refusing instead of marking: the page cannot refuse
what the broker has accepted; it can only show it.

**Limits.** Other strings set with `textContent` or a native `append` were not all read: those
found that carry only the page's own words, counts, times or the broker's error texts were
left. Look-alike letters are not marked (host, user and target names have their own
plain-name warning, command words an ASCII warning).

**Tests.** `web/test/format.test.ts` (the Cf code points, the blank characters, twice is
once), `web/test/dom.dom.test.ts` (the builder, `asIs`, a textarea), `forgejo.dom.test.ts`
(a request's names in a sentence built as one string and in the summary line),
`vault.dom.test.ts` (a revealed value is exact).
