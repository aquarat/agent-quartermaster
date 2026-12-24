# GitHub GraphQL: an owner stays an owner inside a fragment; organisation and enterprise administration data is refused

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0. Refusing the
  administration fields, rather than putting them behind `org`, awaits the owner's
  confirmation
- Status: accepted, not yet released
- Changes: `docs/GITHUB.md` §3.3 ("Owners", "Fields refused whatever the grant")
- Narrows `261130-150000-01-github-review-fixes.md` (any other field of an owner needs
  `account`)

**A way round `account`.** A field of an owner (a user, an organisation) other than its
identity needs `account`. The walk judged a field by the type of the selection it stands
in, and inside an inline or named fragment that is the fragment's type. `ProjectV2Owner`
and `PackageOwner` are interfaces a user and an organisation share with issues, pull
requests and repositories, so they are not owner types, and `viewer { ... on ProjectV2Owner
{ projectsV2 { nodes { title } } } }` needed nothing: any grant read the titles of the
owner's private projects, and the names of packages the same way. Now an owner stays an
owner inside a fragment on a type that is not one: the selection is judged as the owner's,
so it needs `account`, exactly as the same fields do without the fragment. A fragment on
another owner type (`... on User` under `repositoryOwner`) is judged as that type, as
before, and so is the same interface on a repository's own object (`issue { ... on
ProjectV2Owner { ... } }`).

**Administration data under `account`.** Once `account` is needed, every field of an owner
whose type cannot belong to a repository was walked freely. For an organisation that
included `samlIdentityProvider` (the sign-on settings and, through `externalIdentities`,
the SAML and SCIM identities and e-mail addresses of its members), `ipAllowListEntries`
and `domains` (with each domain's verification token), and for an enterprise `ownerInfo`
(administrators, sign-on with its recovery codes, allow lists, policies). `account` is a
normal-risk capability whose card speaks of lists. Over REST the comparable organisation
routes need `org`, for an organisation that owns a granted repository.

These four fields are now refused whatever the grant, in the table that refuses credential
fields (`261224-202157-01-github-credential-fields.md`).

**Why refuse, not `org`.** `org` is bound to an organisation: the grant must name one of its
repositories. A REST path names the organisation; the GraphQL walk does not carry it (an
organisation is reached by login, by node ID, through `viewer { organizations }`, as a
repository's owner), so needing `org` here would have meant `org` for every organisation
the token reaches. Carrying the organisation through the walk is possible and was left
for when something needs these fields; nothing gh sends does.

**What this does not do.** It is not an allow list of what `account` may read below an
owner. An organisation's profile, members, teams, pending members, repository migrations
and the like still read with `account`; so do REST's account reads (the owner's activity
feeds, an organisation's alert lists), which this change does not touch.

**For the owner.**

- Whether these fields should be readable with `org` for an organisation that owns a
  granted repository (needs the walk to carry the organisation).
- Whether `account` below an owner should become an allow list, as the repository list is.

**Tests.** `ghscope` (`fields_test.go`): the four fields by every way to an organisation
(login, node, the owner's own organisations, a repository's owner, `repositoryOwner`),
under an alias and through fragments, each refused by this rule; the rest of an
organisation with `account`; projects and packages of `viewer`, a user, an organisation,
a repository owner, an owner node and a granted repository's owner inside fragments on the
shared interfaces, inline, named and nested, each needing `account` and naming it as the
missing flag; identity fields free there; the same interfaces on an issue and a repository
unchanged. Not tested: GitHub itself.
