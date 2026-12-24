# GitHub Projects: only an issue or pull request of a granted repository goes on or off a project

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0, following the
  owner's decision of 2026-12-23 that `gh project` stays refused
  (`261223-144007-01-github-account-repo-list.md`). Which Projects mutations stay, and that
  the rest are refused rather than moved behind a capability, await the owner's confirmation
- Status: accepted, not yet released
- Changes: `docs/GITHUB.md` §2.2, §3.3 ("Mutations", ID resolution); `docs/AGENTS.md` (GitHub)
- Narrows `261130-134500-03-github-capabilities.md` (`account`: "harmless account state")
  and the mutation table of `261130-150000-01-github-review-fixes.md`

**Problem.** The mutation table held 21 Projects mutations, each needing `write` and
`account`, and a project's node needs `account` and nothing else. A project belongs to a
user or an organisation; no repository names it. So a host with a `write` grant for one
repository and `account` (both normal risk: no red card, "don't ask again" allowed) could
delete any project the owner's token can write, make a private one public, close it, copy
it, and delete its fields and items, in every organisation, with no repository of that
organisation in the grant. The card for `account` reads "account-wide lists ... never the
content of repositories outside the grant", and the documents call it "harmless account
state". Deleting a board or publishing a private one is neither.

**What.** Two mutations stay, the ones gh's issue and pull request commands send for
`--project`, `--add-project` and `--remove-project` (gh 2.103.3, one document with one of
them per project):

- `addProjectV2ItemById`: `contentId` must resolve to an issue or a pull request. Its
  repository is touched, so the grant must cover it at `write`; the project's node needs
  `account`, as before.
- `deleteProjectV2Item`: `itemId` must resolve to a project item that holds an issue or a
  pull request. The resolution query now reads an item's content, and an item resolves to
  that repository, which the grant must cover at `write`, with `account`. A draft exists in
  the project alone: removing its item deletes its text, it resolves to no repository, and
  it is refused. So is an item whose content the token cannot see.

So what a grant with `write` and `account` can do to a project is put an issue or pull
request of a granted repository on it and take such an item off again. Both are undone by
the other; taking an item off loses the values the project held for it (status, iteration).

Every other mutation whose name contains `ProjectV2` is refused whatever the grant, with a
refusal that says what is supported: create, update (title, description, read-me,
visibility, closing), delete and copy a project, mark it as a template, link it to a
repository, create, update and delete fields, add, update and convert drafts, archive,
unarchive and order items, set and clear their field values. `createIssue` with
`projectV2Ids` keeps working: it is `addProjectV2ItemById` in the same call and classifies
the same (`write` on the repository, `account`).

**Why refuse, not gate.** The review offered two other ways: a new high-risk capability for
Projects, or `org` bound to the project's owner as organisation rulesets are.

- A new capability changes what cards, bounds, the page and older brokers must agree on,
  and it would make `gh project` half work: every `gh project` command starts by reading the
  project (`projectV2(number:)` with its items and fields), which the owner decided stays
  refused, because a project's items are issues of any repository.
- `org` would fit an organisation's project, with words about organisation administration
  that do not mention projects; a user's own projects have no such capability.
- With the reads refused, the gh commands that change a project did not work through the
  proxy before this change either (each looks the project up first); a host writing its own
  GraphQL could use the mutations. The exception is `gh project create`, which reads only
  the owner's ID: it worked with `write` and `account` and is refused now. Nothing the
  tests show as intended is taken away, and this is the conservative reading of
  "`gh project` stays refused". The documents did say "ProjectV2 mutations → `account`";
  they are changed with the code.

**Reads.** A project item's ID now resolves to the repository of its issue or pull request
wherever an ID is resolved, so `node(id:)` of such an item is read as that repository's
object (its content, its field values; the project itself by identity), under `read` on
that repository. It needed `account` and gave identities before. The same item was already
readable this way through `Issue.projectItems` of a granted repository. A draft's item and
a project by ID are as they were (`account`, identities).

**The card.** The title of `account` is unchanged ("account-wide lists ..."). It does not
mention projects, as it does not mention follows or watches; `docs/GITHUB.md` §2.2 now
does. Adding "project items of granted issues and pull requests" to the title is the
owner's choice (the title is in `internal/ghaccess`, `web/src/ghaccess.ts` and
`test/vectors/github.json`, and is not part of anything signed).

**For the owner.**

- If changing projects through aqmas is wanted (`gh project create` included), it needs a
  capability of its own (high risk), a decision on `gh project`'s reads, and a rule that
  binds a project to the grant (its owner must own a granted repository, or the grant names
  owners).
- `deleteProjectV2Item` could be refused too, at the cost of `--remove-project`.

**What rests on GitHub**, none of it tried against GitHub: that the resolution query's
`ProjectV2Item.content` answers with the item's own issue or pull request (the schema says
so), and that the two mutations refuse an item or content of another kind.

**Tests.** `ghscope` (`projects_test.go`): gh's document with both mutations; each alone, by
literal and by variable; content and items of another repository (the grant must name it);
content that is a repository, a label, a user, a project or an item, and an item that is a
draft, an issue, a field or a project, all refused; grants without `account`, at `read`, for
another repository or for none do not allow it; every other `ProjectV2` mutation of the
embedded schema, built from the schema, refused with this rule's own message (also beside
an allowed write, in a fragment, under an alias); the table holds no other Projects
mutation; reads by ID; the resolution query's answer for an item with an issue, a pull
request, a draft and hidden content.
