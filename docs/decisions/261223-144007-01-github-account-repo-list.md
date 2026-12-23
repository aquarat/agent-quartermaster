# GitHub `account` reads repository metadata in an owner's repository list (`gh repo list`)

- Date: 2026-12-23
- Decided by: the owner, for the widening and its limit ("Widen `account` for repo list only:
  with `account`, allow repository metadata fields (description, visibility, dates, language,
  counts; never content) on the owner's and organisations' repository lists. `gh project`
  stays refused."); a contributor (AI agent) for the field list, the arguments, which lists
  count and what was left out
- Status: accepted, released in 0.27.0
- Changes: `docs/GITHUB.md` §2.2, §3.3; `docs/AGENTS.md` (GitHub); the `account` capability's
  card wording (`internal/ghaccess`, `web/src/ghaccess.ts`, `test/vectors/github.json`)
- Narrows nothing; widens `261130-134500-03-github-capabilities.md` (`account`) for one list

**Problem.** `gh repo list` and `gh repo list OWNER` send one GraphQL query: `viewer` or
`repositoryOwner(login:)`, its `repositories`, and for each repository `nameWithOwner`,
`description`, `isPrivate`, `isFork`, `isArchived`, `createdAt`, `pushedAt` and, on
github.com, `visibility`. The catalogue treated those repositories as foreign and
let them select identity fields only, so `createdAt` and `pushedAt` refused the whole command,
with or without `account`. The same list over REST (`GET /user/repos`, `/users/{login}/repos`,
`/orgs/{org}/repos`) has always needed `account` and nothing more, and GitHub answers it with
its whole repository object: description, visibility, dates, language, licence, topics, size,
counts, settings, the caller's permissions.

**What.** In an owner's repository list a repository may select metadata from a closed list,
with `account`. The list is `repositories` of a `User`, an `Organization` or a
`RepositoryOwner`, however the owner was reached (`viewer`, `user`, `organization`,
`repositoryOwner`, an owner node, the owner of a granted repository), with any of the list's
own filters. Nothing changes without `account` (the list needed it before and needs it now),
and nothing changes anywhere else.

**The list** (`internal/server/ghscope/repolist.go`; `docs/GITHUB.md` §3.3 has it field by
field). Each line says why it is metadata.

- Identity (`id`, `databaseId`, `name`, `nameWithOwner`, `url`, `resourcePath`, `sshUrl`):
  allowed on every foreign repository already.
- Description and links (`description`, `descriptionHTML`, `shortDescriptionHTML`,
  `homepageUrl`, `mirrorUrl`, `securityPolicyUrl`): the line under a repository's name and
  the links beside it; REST has `description`, `homepage`, `mirror_url`. The security policy's
  address is derived from the name.
- Visibility and kind (`visibility`, `isPrivate`, `isFork`, `isArchived`, `isTemplate`,
  `isMirror`, `isEmpty`, `isLocked`, `isDisabled`, `lockReason`, `isInOrganization`,
  `isUserConfigurationRepository`, `usesCustomOpenGraphImage`): flags; REST has `private`,
  `visibility`, `fork`, `archived`, `disabled`, `is_template`.
- Dates (`createdAt`, `updatedAt`, `pushedAt`, `archivedAt`): REST has the first three.
- Sizes and counts (`diskUsage`, `forkCount`, `stargazerCount`, `watchers { totalCount }`,
  `issues { totalCount }`, `pullRequests { totalCount }`): REST has `size`, `forks_count`,
  `stargazers_count`, `open_issues_count`. The two issue counts take `states` and no other
  argument, so a count cannot be asked by label, head branch, author or mention: with those,
  `totalCount` would answer questions about what the issues say.
- Settings (`has*Enabled`, `isBlankIssuesEnabled`, `isSecurityPolicyEnabled`, the merge
  switches, `autoMergeAllowed`, `allowUpdateBranch`, `deleteBranchOnMerge`, `forkingAllowed`,
  `webCommitSignoffRequired`): switches, most of them in REST's object; the merge switches
  were already allowed on a foreign repository for `gh pr create`.
- The owner's own relation (`viewerPermission`, `viewerCanAdminister`, `viewerHasStarred`,
  `viewerSubscription`, `viewerDefaultMergeMethod`): about the token's user, not the
  repository; REST has `permissions`, and stars and watches are `account` lists.
- Languages (`primaryLanguage`, `languages` with names, colours and sizes), topics
  (`repositoryTopics` with the topic's name), the licence (`licenseInfo`: key, names, SPDX
  id, link) and the detected code of conduct (`codeOfConduct`: key, name, link; not `body`):
  connections and objects whose nodes are plain labels. REST has `language`, `topics`,
  `license`.
- `owner`, `parent`, `templateRepository`, `defaultBranchRef`: by the identity rule every
  foreign repository follows, unchanged (`defaultBranchRef { name }`, a parent's name and
  owner). The widening does not reach a listed repository's parent or template.

Every level of the list is written out, sub-fields and arguments included; a field, a
sub-field or an argument that is not on it is refused, whatever its alias and through inline
and named fragments. A field GitHub adds later is refused until someone lists it.

**REST as the yardstick, honestly.** Not every listed field is in REST's list object:
`archivedAt`, `isEmpty`, `isMirror`, `isLocked`, `lockReason`, `isInOrganization`,
`isUserConfigurationRepository`,
`usesCustomOpenGraphImage`, `securityPolicyUrl`, `isSecurityPolicyEnabled`,
`isBlankIssuesEnabled`, `hasSponsorshipsEnabled`, `viewerHasStarred`, `viewerSubscription`,
`viewerDefaultMergeMethod`, the sizes of languages other than the first, and separate counts
of open issues and pull requests are GraphQL's only. They were judged to be of the same kind
(flags, a date, sizes, the owner's own state). In the other direction REST's documented
object is wider than this list: GitHub's schema for it names `temp_clone_token`,
`security_and_analysis` and `custom_properties`, none of which is allowed here. That schema
was read from GitHub's documentation; what a live answer holds for the owner's token was not
checked.

**Left out, and why** (of the 67 fields `gh repo list --json` offers in gh 2.103.3, 53 work
and these 14 are refused; `gh repo view` reads all of them on a granted repository):

- `issueTemplates`, `pullRequestTemplates`, `contactLinks`, `fundingLinks`: read from files
  of the repository.
- `labels`, `milestones`, `latestRelease`, `projects`, `projectsV2`: the repository's own
  data (names of labels, planning text, release names and tags, projects), not a description
  of it; REST's list object has none of them.
- `assignableUsers`, `mentionableUsers`: who has access to the repository (`collaborators`
  needs `admin`).
- `viewerDefaultCommitEmail`, `viewerPossibleCommitEmails`: the owner's e-mail addresses,
  which over REST need `user`.
- `openGraphImageUrl`: a link that serves the image, which may be one the owner uploaded, to
  whoever holds the link, outside the proxy. In doubt, so out.

Also out, though nobody asked: `hasVulnerabilityAlertsEnabled` and everything about security
alerts, `stargazers` and `watchers` as lists of users, counts of anything but watchers, issues
and pull requests, `interactionAbility`, the merge message settings, custom properties.

**Only this list.** The owner's words were "the owner's and organisations' repository
lists", for `gh repo list`. So the rule is tied to the field `repositories` of an owner
returning a `RepositoryConnection`. These stay identities, although their REST twins also
answer with repository objects under `account`: `repository(name:)` of an owner (one
repository by name is not a list; a grant can name it), `starredRepositories`, `watching`,
`repositoriesContributedTo`, `topRepositories`, `pinnedItems`, a team's and a topic's
repositories, forks and parents of any repository, and an owner found in search results
(identity mode). Another user's list (`user(login:)`) is included: it is the same field, REST
serves `/users/{login}/repos` under `account`, and it holds what the owner's token may see of
that user. Widening any of the others is the owner's to decide.

**Search.** `gh repo list` with `--language`, `--topic`, `--archived`, `--no-archived` or
`--visibility internal` does not read the list: gh sends `search(type: REPOSITORY, query:
"… user:OWNER")` with the same node fields. Search results are judged by the search rule,
which this record does not change; those variants stay refused until that rule allows
metadata. `--visibility public|private`, `--fork` and `--source` only set arguments of the
list and work.

**`gh project`** stays refused: an owner's `projectV2` and `projectsV2` are projects, whose
items are issues of any repository; nothing here touches them. An owner's `issues` and
`pullRequests` stay identities too.

**The card.** `account` read "your repositories and organisations by name"; it now reads
"your repositories with their metadata (description, visibility, dates, languages, counts),
organisations by name". The title is the page's own wording for a capability, compared with
the broker's by name and risk only; it is not part of a signed request or of an item's
bounds, so grants, "don't ask again" rules and bounds are unaffected.

**Accepted residual.** With `account`, a host learns the description, topics, language mix,
dates and counts of every repository in a list the owner's token can read, private ones
included. REST already gave that; an owner who does not want it does not grant `account`, or
removes it from the item's bounds.

**Tests.** `ghscope` (`repolist_test.go`): the two bodies gh 2.103.3 sends, byte for byte, and
the `--visibility`, `--fork`, `--source` variables; each of the 67 `--json` fields with gh's
own selection, alone and the 53 together, for `viewer` and for an owner; refused without
`account` with `--cap account` as the missing flag; some seventy selections inside the list,
refused and allowed (content by every route, counts with other arguments, traversal through
`parent`, `templateRepository`, `owner` and topics, aliases, inline fragments, directives),
each through `nodes` and `edges`, for `viewer`, a user and an organisation, and every
refusal checked to be the list's own; named fragments, also one fragment used both in the
list and on a granted repository; the same fields outside the list;
`gh project`; and the list checked against the embedded schema (every field exists, every
leaf is a scalar or an enum, every identity field is still allowed). Not tested: a live
GitHub, and `gh` itself through the proxy (`fakegh` does not serve this query).
