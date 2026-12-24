# GraphQL proxies: arguments are read as input coercion gives them to the server (one value for a list)

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. The
  choice between reading one value as a list and refusing it (below) awaits the owner's
  confirmation
- Status: accepted, not yet released
- Changes: `docs/LINEAR.md` §3.1; new package `internal/server/gqlargs`

**Problem.** GraphQL coerces an input value to the type the schema gives its position. Where
the type is a list, a value that is not a list is read as the list of that one value: at any
depth, for a literal in the document, for a variable and for a variable's default. A server
that follows the specification therefore reads `issues: {…}` as `issues: [{…}]`.

The classifiers decide on the argument values the parser returns. Those keep the form that
was written: a literal object stays an object, and the parser's variable coercion wraps one
value in a Go list type of its own, not the type a decoded JSON list has. The Linear
classifier's argument check (`scanArgs`: fields refused or needing a capability wherever they
appear in a mutation's arguments) looked inside objects and decoded lists only, so it did not
look inside one object passed in a variable for a list-typed field. `issueBatchCreate` with
one issue given for `issues` reached Linear with fields `docs/LINEAR.md` says are refused
whatever the grant (`delegateId`, `displayIconUrl`), under a plain `write` grant. A list of
one, and one object written as a literal, were refused as documented.

**What.** One function, `gqlargs.Of`, returns a field's arguments in the form the server
reads, for a GraphQL classifier to read arguments through (the Linear classifier here; the
GitHub classifier has a record of its own):

- at a list-typed position the value is a list: the one that was given, or the list of the
  one value that was given (so `[[T]]` given one `T` is `[[T]]` of it); null stays null and an
  empty list stays empty;
- at an input-object position the value is an object, and each of its fields is shaped by
  that field's type;
- inside a value the schema does not describe (a custom scalar that carries JSON), objects
  and lists are returned in the two plain Go types, without wrapping;
- a value that fits none of this (an input-object position holding something else, a Go type
  that is no JSON kind, nesting deeper than 64) is an error, and the classifier refuses the
  call.

In `linscope` the arguments of every mutation root field are read this way before
`scanArgs` and the rule's own check (`moveCheck`, `selfCheck`). `scanArgs` now refuses a value
of a Go type it does not know where it used to pass over it. The variables are still
forwarded as they were sent; only the reading changed.

**Why read it as a list, not refuse it.** Refusing every non-list value at a list-typed
position would be simpler and needs no model of the server's coercion. It was turned down
because writing one value for a list is ordinary GraphQL (`states: OPEN`, `labelIds: "…"`,
a filter's `in: "…"`), and the GitHub classifier has accepted the literal form since it was
written; refusing would break calls that work today. Reading the value as the specification
does is safe whichever way the server behaves: a server that coerces reads what was checked,
and a server that does not coerce rejects the call.

**Alternatives turned down.**

- *Convert only the variables* (a JSON round trip after coercion). It fixes the Go types but
  not a literal written at a list-typed position, which needs the schema's type.
- *Also scan the variables as they were sent.* It would refuse calls on a key's name alone
  where the key is not in a mutation's arguments (a variable used in the selection of the
  mutation's payload), and after this change no value is left that the scan cannot enter.
- *Patch each place that reads a list.* The next rule that reads an argument would have to
  remember; one reading for every argument does not.

**Not verified.** That Linear coerces one value to a list was not tried against Linear; it is
the specification's rule and the behaviour of the reference implementation. If Linear does
not, such a call is rejected there.

**Tests.** `gqlargs` `TestOf`, `TestOfShapes`, `TestOfLeavesVariables`; `linscope`
`TestOneValueForAList` (one issue and a list of one, in the input's variable, as the list's
variable, as a literal, in a variable's default; `delegateId` and `displayIconUrl` refused in
each; a value in an unknown Go type refused by `scanArgs`).
