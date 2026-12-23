# GitHub GraphQL: `__type(name:)` lookups pass, in a closed form, under any grant

- Date: 2026-12-23
- Decided by: the owner asked for the gaps in gh's coverage to be closed (an audit ran gh
  2.103.3's commands through the catalogue); a contributor (AI agent) for the form, the
  limits, forwarding rather than answering locally, and keeping `__schema` refused
- Status: accepted, released in 0.27.0
- Changes: `docs/GITHUB.md` §3.3 (was "no introspection beyond `__typename`"), §6

**Problem.** gh asks GitHub what a type has before it builds some queries, to work with
older GitHub Enterprise servers too:

    query PullRequest_fields{PullRequest: __type(name: "PullRequest"){fields(includeDeprecated: true){name}},StatusCheckRollupContextConnection: __type(name: "StatusCheckRollupContextConnection"){fields(includeDeprecated: true){name}}}
    query PullRequest_fields2{WorkflowRun: __type(name: "WorkflowRun"){fields(includeDeprecated: true){name}}}
    query SearchType_enumValues{SearchType: __type(name: "SearchType"){enumValues(includeDeprecated: true){name}}}
    query Release_fields{Release: __type(name: "Release"){fields{name}}}
    query LinkedBranchFeature{LinkedBranch: __type(name: "LinkedBranch"){fields{name}}}

(and `Issue_fields`, `Repository_fields`, `ProjectV2_fields` with `fields{name,args{name}}`
in its source). The proxy refused all introspection but `__typename`, and gh treats the 403
as fatal: `gh pr merge`, `pr checks`, `pr status`, `release list`, `issue develop`, `gh
search issues|prs` and `pr list` / `issue list` with `--search`, `--label`, `--author` and
the other filters that go through search stopped there.

**What.** A GraphQL query whose top-level fields are `__type(name:)` lookups is a call any
grant allows: `read`, no repository, no capability, like `viewer { login }` or `rateLimit`.
It is forwarded to GitHub like every other call. The form is closed:

- **Nothing else in the query.** The top-level fields (through fragments) are `__type`, at
  most four, and `__typename`. Any other field beside a lookup refuses the call, whether it
  could be attributed on its own or not: an introspection document is judged by a walk of its
  own, and nothing may ride along past the walk that attributes repositories. Another
  operation in the same document is not run by GitHub and, as before, only the operation
  named is judged.
- **One type's own definition.** A lookup may select `name`, `kind`, `description`,
  `fields`, `enumValues`, `inputFields`; of a field, an argument, an input field or an enum
  value: `name`, `description`, `isDeprecated`, `deprecationReason`, `defaultValue`, a
  field's `args`; and `type` as a reference: `name`, `kind`, `ofType` (the same three again).
  `interfaces`, `possibleTypes`, `ofType` on the type looked up, `specifiedByURL`, `isOneOf`
  and the `fields`, `enumValues` or `inputFields` of a referenced type are refused. So there
  is no path from the type asked about to another type's members.
- **No alias inside a lookup** (the lookups themselves carry aliases: gh's do). Fields of one
  name merge into one answer, so a lookup answers each list once.
- `__type` anywhere else (in a mutation, below another field) does not validate. `__schema`
  is refused.

**Why it is harmless.** GitHub's GraphQL schema is public: GitHub publishes it, and the
proxy embeds a copy (octokit/graphql-schema). A type lookup takes a type name and returns
names, descriptions and type references of the schema; it has no argument that names a
repository, a user or a node, and returns no data of any. It reads nothing the grant is
there to guard, which is why no level, repository or capability is asked of the grant. A
host needs some live GitHub grant to reach the proxy at all, as for every call.

**Why it is bounded.** The existing limits apply before anything else (64 KiB, 2000
selections after expanding fragments, depth 20, 12 fields of one response name in a
selection, no fragment cycles). Beyond them: at most four lookups; no way from one type to
another's members; no aliases below a lookup. The answer is therefore at most four types'
own definitions, each list once, with reference chains no deeper than the depth limit.

**Forwarded, not answered from the embedded schema.** gh asks in order to learn what the
server it talks to supports; the embedded copy is refreshed with releases and can be behind
or ahead of GitHub. An answer from the copy could tell gh that a field exists which GitHub
no longer has, or hide a new one. Forwarding costs one upstream call and needs the closed
form above, since the document goes to GitHub as it is (re-serialised). The proxy does not
read or alter the answer.

**`__schema` stays refused.** Nothing gh sends needs it. The same argument about content
holds (it is the same public schema), but not the one about cost: `__schema { types { … } }`
answers with every type at once, megabytes for the usual introspection query, and
`types { fields { type { fields … } } }` multiplies. Bounding it would take a second set of
rules for no caller. A host that wants the whole schema can read the published one.

**Left out.**

- `interfaces` and `possibleTypes` (names only would be harmless, but `possibleTypes` of
  `Node` alone is hundreds of entries, and nothing asked for them).
- Directives (`__schema { directives }`), with `__schema`.
- Whether GitHub accepts every field the form allows (`isDeprecated` on an argument,
  `includeDeprecated` on `args`) was not tried against GitHub; the proxy validates against
  the GraphQL specification's introspection types, and what GitHub does not know it refuses
  itself.
- `gh issue develop --list` passes its feature detection now and is then refused at its
  next query (`Issue.linkedBranches { nodes { ref { name, repository { url } } } }`: a linked
  branch can be in another repository, so it is identity only, and `ref` is not an identity
  field). Not part of this change.

**Tests.** `ghscope` `TestTypeIntrospection`: gh's five documents as the audit recorded them
and three more built from gh's source, each allowed by a `read` grant for an unrelated
repository; everything a lookup may select; variables, fragments, four lookups; two
operations in one document; and refused: `__schema`, every kind of field riding along (a
repository, granted or not, `viewer`, a node, `rateLimit`, a search, through fragments), the
ways from a type to another type's members, `interfaces`, `possibleTypes`, five lookups,
aliases, a reference chain past the depth limit. `fakegh` answers `__type` from the schema
(`TestTypeIntrospection` there).
