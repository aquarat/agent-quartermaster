# Command templates: a stored list is not classified again when it is replaced

- Date: 2026-12-24
- Decided by: a contributor (AI agent); found while lengthening the classifier's lists
  (`261224-205121-01`, `-02`)
- Status: built on branch `fix/exec-risk`; awaiting review
- Builds on: `261130-124500-03-exec-templates-storage.md`,
  `261130-124500-04-exec-template-matching.md`
- Changes: `docs/EXEC.md` §7

A signed `exec_templates:replace` carries the whole old and new list, and the canonical check
validated both in full, including the rule that an `auto` template's literal words and enum
values carry no flag. The flags come from lists that grow between versions. An `auto` template
stored under older lists whose words are flagged by today's would have made every later change
of that organisation's templates fail ("current templates: ..."), including the change that
removes it: the owner could not have repaired it from the page.

**Decided.** The list being replaced is checked for everything except that rule
(`execspec.ValidateStoredTemplates`); the new list is checked in full, as before, by the
broker and by the page. So:

* the stored template keeps approving the requests that are still ordinary, and approves
  nothing that is flagged now: template matching is tried only for a request without a flag
  (`handleCreateExec`), whatever the template says;
* the next change of the list has to make it a `tap` template or remove it: the page's editor
  and the broker refuse a new list that holds it as `auto`.

Not chosen: rewriting stored templates to `tap` at start-up (a change of signed state without
a signature), or refusing to start (an upgrade that needs manual repair of the store).

**Tests.** `internal/execspec` `TestTemplates`, `internal/server/canon`
`TestExecTemplatesPlan`, `internal/server` `TestExecWrappersAreHighTier` (an auto template for
a program in no list approves a plain value and not one that names a shell).
