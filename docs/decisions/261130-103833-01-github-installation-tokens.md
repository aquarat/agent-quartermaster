Superseded by 261130-120027-01-github-pat-proxy.md (deferred: may return for the owner's own repositories)

# GitHub access through GitHub App installation tokens

- Date: 2026-11-30
- Decided by: the owner
- Status: to build

Agents get GitHub access (gh CLI, git over HTTPS, the REST/GraphQL API) through aqmas: the agent
asks for repositories and permissions with a `--why`, the owner approves with a passkey, and
aqmas mints a GitHub App **installation access token** narrowed to exactly those repositories
and permissions. The App's private key is held by aqmas (sealed), never by a host.

Chosen over App *user* tokens: installation tokens can be narrowed per request (repositories and
permissions), user tokens cannot. Accepted consequence: the token acts as the App's bot account,
not as the owner (pull requests and commits show the bot; personal endpoints such as gists,
stars or creating repositories under the user do not work).

GitHub fixes an installation token's lifetime at one hour; aqmas revokes it early when the grant
ends. Configuration lives in the sealed store / Vault, not in the configuration file (a changed
configuration file stops a cut-over broker; see `261130-103833-03-config-change-review.md`).
