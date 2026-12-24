# GitHub GraphQL: one value written for a list is read as the list of one, in every form

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0, of the
  same kind as `261224-202254-01`. That one value in a variable is now accepted where it was
  refused (below) awaits the owner's confirmation
- Status: accepted, not yet released
- Changes: `docs/GITHUB.md` §3.3

**Problem.** `createCommitOnBranch` takes its file changes as two lists,
`fileChanges.additions` and `fileChanges.deletions`, and a path under `.github/workflows/` in
either needs `workflows`. The rule read each as a decoded list and passed over any other
value. GraphQL reads one object written there without brackets as the list of that object
(`261224-202254-01`), so a commit written that way as a literal was classified as a plain
`write` whatever its path.

The same form in a variable was refused, though not by this rule: the collection of ID
arguments, which every call's arguments go through first, reads values by their Go type and
did not know the list type the parser's variable coercion makes. So the classifier had two
readings of one call: one value as a literal was accepted (and, for IDs, read correctly),
one value in a variable was refused with "must be an object" or "must be a non-empty
string".

**What.** Every read of a field's arguments in `ghscope` goes through `gqlargs.Of`
(`gqlWalk.argMap`): `repository(owner, name)`, `Ref.compare`, `search`, the collection of IDs
and URLs in queries and mutations, and each mutation's own rule. One value where the schema
has a list is therefore the list of that value in every form (literal, variable, a variable
for the list, a variable's default), at any depth:

- one file change given for `additions` or `deletions` is checked like a list of one;
- one ID given for a list of IDs (`labelIds`, `nodes(ids:)`) is resolved and attributed like
  a list of one: its repository must be granted, and an ID that resolves to nothing refuses
  the call;
- arguments that cannot be put in the form the schema gives them refuse the call (400).

`createCommitOnBranch`'s rule also refuses (400) file changes that are not an object,
`additions` or `deletions` that are not a list, and an item without a path. None of these can
reach it after validation and `argMap`; they are refused so that a later change which lets one
through fails closed.

**Accepting one value in a variable.** These calls were refused and are accepted now, needing
exactly what the list of one needs. The alternative is to keep refusing them, or to refuse
one value for a list in every form. Refusing every form would break ordinary queries
(`states: OPEN`, `labelIds: "…"`), which the classifier has always accepted as literals;
refusing only the variable form keeps two readings of one call, which is what hid the fault.
With one reading, a call needs the same whichever way it is written.

**Not verified.** That GitHub coerces one value to a list was not tried against GitHub; it is
the specification's rule. If GitHub does not, such a call is rejected there. GitHub's own
`workflow` scope on the token applies as before.

**Tests.** `ghscope` `TestOneValueForAList` (a workflow file added or deleted as a list and as
one object, each as a literal, in the input's variable, as the list's variable, in a
variable's default, with the path in a variable; an ordinary file; one ID for a list of IDs
in a mutation and in `nodes`, of another repository, unknown and empty) and
`TestCommitOnBranchUnreadShapes`.
