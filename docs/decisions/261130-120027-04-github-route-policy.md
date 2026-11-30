Superseded by 261130-134500-03-github-capabilities.md (owner: nothing is refused for ever)

# GitHub proxy policy: four levels, a closed route catalogue, GraphQL checked against the schema

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), for the lead's and owner's review
- Status: proposed (design in `docs/GITHUB.md` §2.2, §3.3-3.4)

A grant names repositories and one level: `read`, `write`, `actions` (dispatch, rerun, cancel
workflows) or `workflows` (workflow-file changes, through the workflow token). `actions` and
`workflows` are high risk. A built-in catalogue (`ghscope`) maps every REST path, git URL and
LFS call to one repository and the level it needs; repository settings and administration,
deletion, transfer, visibility, protection and rulesets, secrets and variables, webhooks, deploy
keys, collaborators, runner tokens, the user's keys, emails and gists and organisation
administration are refused at every level. A few account reads gh needs are allowed with any
grant (`GET /user`, `/rate_limit`, `/meta`, `/users/{login}`); search only with `repo:`
qualifiers that are all granted. GraphQL is parsed against an embedded copy of GitHub's public
schema: queries may start only at a granted `repository`, at `node(s)` resolving to granted
repositories, at `viewer` identity fields, `rateLimit` or a restricted `search`; reaching another
repository, user or organisation allows identity fields only; mutations must be on an allowlist
and every `ID` argument must resolve (a cached `nodes` lookup) to a granted repository or to a
user, bot or team. Unknown routes, fields and mutations are refused. Pushes are not unpacked; the
ref updates at the start of a push are read for the audit row and notice.

Why: the owner's rule is that anything aqmas cannot attribute to a granted repository is
refused; a closed list and a schema make that checkable, and fail closed when GitHub adds things.
