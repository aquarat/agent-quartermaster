# GitHub search: results of a limited GraphQL search are read in full; advanced issue search is parsed

- Date: 2026-12-23
- Decided by: the owner for the GraphQL point ("GraphQL search results are readable in full
  when the query is limited by `repo:` qualifiers naming only granted repositories, matching
  what REST search already does for a read grant"); a contributor (AI agent) for the parsing
  rules, which searches read groups, the bound proof, the resolution of names and what was
  left out
- Status: accepted, released in 0.27.0
- Changes: `docs/GITHUB.md` §3.3 (Search under "Other REST"; "Own and foreign" under GraphQL)
- Supersedes in part: `261130-150000-01-github-review-fixes.md` (item 9: no boolean operators
  or parentheses), `261130-163000-01-github-second-review.md` (item 2: GraphQL search results
  are foreign) and `261130-173000-01-github-third-check.md` (item 5: the REST parameters).
  Unlimited searches keep those rules.

**Problem.** An audit ran gh 2.103.3 through the catalogue. Every command that searches failed:

- `gh search issues|prs` send `GET /search/issues?advanced_search=true&q=…` and wrap the
  keywords in parentheses: `( fix ) repo:acme/web type:issue`; several `--repo` become
  `(repo:acme/api OR repo:acme/web)`, and `is:` and `in:` values are grouped the same way. The
  parameter was refused, and so was every parenthesis.
- `gh pr list` and `gh issue list` with `--search`, `--author`, `--assignee`, `--label`,
  `--draft`, `--app` or `--milestone` send a GraphQL `search(query:, type: ISSUE_ADVANCED)`
  and read the results (`headRefName`, `labels`, `updatedAt`, ...). `ISSUE_ADVANCED` counted as
  a search across GitHub, and results were identities only whatever the query.
- `gh pr status` sends `repository(...)` and two `search(type: ISSUE)` fields with
  `repo:acme/web state:open …`, and reads review and check state of the results.

**What (owner).** The results of a GraphQL search limited by `repo:` qualifiers are own
objects, like what `repository(owner, name)` returns: the call touches the repositories named
and reads its results in full under `read`. REST search has returned issue bodies and code
under the same condition since the first release.

**What "limited" means (contributor).** One reader (`ghscope/search.go`) serves REST and
GraphQL. A search is limited when

1. no `repo:` qualifier anywhere in the query is negated or names something that is not one
   `owner/name` (`repo:acme/*`, `repo:acme/web,evil/x`), and there is no `org:`, `user:` or
   `owner:` anywhere; and
2. the structure proves a bound: terms joined only by `AND` or spaces are bound when one of
   them is; terms with an `OR` among them are bound only when every one is; a group is bound
   when its content is; a single term is bound only when it is a `repo:` qualifier.

Rule 2 for a run with an `OR` asks for every term to be bound, so it holds whichever of AND
and OR binds tighter: `repo:acme/web is:open fix OR repo:acme/api` is not limited, although
both repositories might be granted. A limited search touches **every** repository a `repo:`
qualifier names, inside groups too: `( fix OR repo:acme/api ) repo:acme/web` can only return
results of `acme/web`, and still needs `acme/api`. That is stricter than the grammar needs,
and it keeps the decision right if the qualifiers were ever OR-ed, as the legacy grammar
does.

**Groups only where the call asks for the advanced grammar.** GitHub has two grammars for
issues. Asked without credentials on the public API on 2026-12-23 (public repositories, an
issue count of 74 in one and 3 in the other, 12 of the first matching a keyword):

| Query | Legacy (`/search/issues`) | Advanced (`advanced_search=true`) |
|---|---|---|
| `repo:A repo:B is:issue` | not none (OR; repository search returns both) | none (AND) |
| `(repo:A OR repo:B) is:issue` | 422, "listed users and repositories cannot be searched" | 77, both |
| `( kw OR repo:B ) repo:A is:issue` | 12, all in A | 12, all in A |
| `( kw ) repo:A` and `(kw) repo:A` | the same 12 | the same 12 |
| `repo:A is:issue kw OR repo:B` | none | 15: the 12 and all of B (AND binds tighter) |
| `(repo:A) is:issue` | **13 results from five other repositories** | 74, all in A |
| `"repo:B" repo:A is:issue` | none (a phrase) | none (a phrase) |
| `repo:A is:issue kw or repo:B`, `… \|\| …`, `… , …` | | none: words, not operators |
| `repo:A,B is:issue` | | 422 |
| `repo:A is:issue NOT kw` | | 62: `NOT` negates |
| `(repo:A) is:issue "kw" -"x y"` | | 422 "invalid syntax", no fallback to legacy |

The sixth row decides it: the legacy grammar takes a parenthesis as part of a word, so
`(repo:acme/web)` is text to look for across GitHub and limits nothing. A query with a group
must therefore never count as limited unless GitHub is known to read it in the advanced
grammar, and the only way the proxy knows is that the call asks for it. So `AND`, `OR` and
parentheses are read only

- on `GET /search/issues` with `advanced_search=true` (now an allowed parameter of that route,
  with that value only), and
- in a GraphQL search of type `ISSUE_ADVANCED`.

Everywhere else (issue search without the parameter, type `ISSUE`, and code, commit,
repository, discussion, user and topic search) a parenthesis or an operator outside quotes is
refused, as before. Those queries have no structure, both grammars split them into the same
words, and rule 2 is "at least one `repo:`": the advanced grammar ANDs several `repo:` (no
results), the legacy one ORs them, and all of them are touched.

**The advanced reader.** `(` opens a group only at the start of a term and `)` closes one only
at its end, followed by a space, another `)` or the end; up to five deep, GitHub's documented
limit. `AND` and `OR` are the exact upper-case words, each between two terms. Refused: a
negated group (`-(…)`), a parenthesis inside a term or an unquoted value (`fix(x)`,
`label:(a OR b)`), an empty group, unbalanced parentheses, an operator at the start or end or
beside another, `and`/`or`/`not` in any other case and `NOT` (quote a word to search for it).
Quoted phrases and quoted values are opaque, as before. GitHub gets the query rebuilt from
the tokens, `(fix) repo:acme/web` for gh's `( fix ) repo:acme/web` (`Need.Query`); reading the
rebuilt query gives the same decision (`TestSearchReader`).

**GraphQL.** `search(query:, type:)` with a limited query and a type `repo:` limits (`ISSUE`,
`ISSUE_ADVANCED`, `REPOSITORY`, `DISCUSSION`):

- touches every repository named, each resolved with `Resolver.Canonical` as
  `repository(owner, name)` is (a renamed repository touches both names; a name that does not
  resolve is refused), at most 16 a search;
- walks the selection as own. A result is an issue, pull request, discussion or repository of
  one of the repositories the call touches, which is what "own" means; from there only the
  same-repository edges of `scope.go` stay own, so `headRepository`, `headRef`,
  `closingIssuesReferences`, a cross-reference's `source`, `subIssues`, a repository's
  `parent` and `forks`, and the repositories of a user met on the way read as identities only,
  exactly as under `repository()` (`TestGraphQLSearchReach`);
- any other search (no `repo:`, widened, or type `USER`, `ISSUE_SEMANTIC`, `ISSUE_HYBRID`)
  needs `account` and its results are foreign, as before. Each `search` field of a document
  is judged by itself: a second, unlimited field does not borrow the first one's repositories,
  also through a shared fragment.

The query string of a GraphQL search is not rewritten: it sits in the document or its
variables, which are forwarded re-serialised. What the reader accepts differs from its rebuilt
form only in the number of spaces between tokens, parentheses included.

**A tab is refused (independent review, 2026-12-23, before release).** The reader first took
a tab as a separator, like a space. GitHub does not: it ends a qualifier's value at a space
only, so in `sort:stars<TAB>repo:acme/web is:private` the reader saw a `repo:` qualifier where
GitHub saw one `sort:` with a junk value and no `repo:` at all, a search across everything
the token can see, which this change would then have read in full under a read grant for
`acme/web`. Checked against GitHub's public REST search: `-label:zzqq<TAB>repo:octocat/
Spoon-Knife readme` answered about 69.5 million issues from unrelated repositories, with and
without `advanced_search=true`; the same with a space, 4,590, all in that repository. A tab
is now refused like every other control character, in REST and GraphQL searches alike (REST
was not exposed: its query goes out rebuilt with spaces). The lesson for this reader: where
the query reaches GitHub as written, every character the reader treats as structure must be
one GitHub treats the same way; only the ASCII space, the double quote, the colon after a
known qualifier, a leading `-`, and with the advanced grammar parentheses and the words
`AND` and `OR`, are.

**What classifies now** (the classifier run on gh 2.103.3's recorded requests, in the tests):
`gh search issues|prs` with `--repo`; `gh pr list` and `gh issue list` with `--search`,
`--author`, `--assignee`, `--label`, `--draft`, `--app`, `--milestone`; `gh pr status`; and a
discussion search by `repo:` with `category:`, in the shape gh's discussion client writes it
(not a recorded request). Each of the list and search commands also asks GitHub which
search types exist (introspection), which is decided separately. Qualifiers gh writes that
the reader did not know were added: `category:`, `project:`, `good-first-issues:`,
`help-wanted-issues:`.

**Stays as it was.**

- `gh search issues|prs` without `--repo` (`author:@me …`), and with `--owner`: `account`.
- `gh status` (`assignee:@me state:open archived:false`, no `repo:`) and `gh repo list OWNER
  --topic x` (`user:OWNER`) search across GitHub and read more than identities: refused.
- gh's request when GitHub does not offer `ISSUE_ADVANCED` (type `ISSUE` with `( … )`), and
  `gh search issues` without `advanced_search`: refused when the query has a group.
- `search_type` (semantic and hybrid issue search): refused on REST, `account` on GraphQL.
- Code and commit search without a limiting `repo:`: refused.

**Not verified.**

- GraphQL could not be asked without a token. That `ISSUE_ADVANCED` reads the grammar
  `advanced_search=true` reads, and that `repo:` limits `REPOSITORY` and `DISCUSSION` searches
  in GraphQL as it limits REST repository search (checked: `repo:A` returns A alone, also with
  `fork:true`), rests on GitHub's documentation and on gh relying on both.
- The table above is what GitHub answered on one day for a handful of queries, not a grammar.
  The reader refuses what was not tried (other operators, negated groups, parentheses inside
  words) instead of guessing.
- Whether GitHub's search follows a renamed repository's old name. The GraphQL search resolves
  every name and touches both; REST search does not resolve names (unchanged).
- If GitHub ever read a call that asks for the advanced grammar in the legacy one, a query
  whose every `repo:` follows a `(` directly would be a search across GitHub. gh's own
  queries are not of that shape: a single `--repo` is written outside any group, and several
  end in a `repo:x)` the legacy grammar rejects (422, second row).

**Tests.** `ghscope`: `TestSearchGrouping`, `TestSearchGroupingRebuilt`, `TestSearchReader`
(REST and the reader), `TestGraphQLSearchGh` (gh's requests as sent), `TestGraphQLSearchLimits`
(widening operators and groups, negated `repo:`, `org:`/`user:`/`owner:`, quoted `repo:`, case
variants, type and query by literal, variable and default, several `search` fields, shared
fragments), `TestGraphQLSearchReach`; the broker's `TestGitHub` checks what GitHub receives for
`gh search issues`. Three changes to the reader that would each be unsafe (unlimited results
own, an OR treated as an AND, groups read for type `ISSUE`) were each made once and failed
these tests.
