# Forgejo `account`: the card says that it reaches beyond the granted repositories

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0. Whether to keep the
  capability as it is and say so, or to narrow it, is the owner's choice and awaits the
  owner's confirmation.
- Status: accepted, not yet released
- Changes: `docs/FORGEJO.md` §2.1, `docs/AGENTS.md`; the title of `account` in
  `internal/fjaccess` and `web/src/fjaccess.ts`

## The problem

The card for `account` ended "never the content of repositories outside the grant". The
calls the capability opens name no repository, and Forgejo answers them from everything the
bot can read: `GET /repos/issues/search` returns whole issues and pull requests,
notifications carry their subjects, the activity feeds of the bot, a team or another user
carry commit messages, issue titles and comment text, and the bot's tracked time names the
issues. `docs/FORGEJO.md` §2.1 listed issue search and notifications under `account` without
that promise, and the classifier's tests expect them there. The card is the text the owner
approves under, and it was the one that was wrong.

## Decision

The routes stay under `account`; the words change. The card now reads: "the bot's
account-wide lists and searches: its repositories with their metadata, organisations and
teams, notifications, activity feeds, packages by name, issue, repository and user search.
Not limited to the granted repositories: they return issues, pull requests, comments and
commit messages of every repository the bot can read, but no files. At write: mark
notifications read, star, follow". `docs/FORGEJO.md` §2.1 says the same at more length, and
the agents' guide tells an agent that `account` covers every repository the bot can read.

"No files" holds by construction: no route under `account` is below
`/repos/{owner}/{repo}/`, and none of them returns file contents.

The capability stays normal risk, so it can be part of a "don't ask again" grant, as before.

## Why not narrow the routes

Issue search and notifications under `account` are what the documents describe and what a
host uses to find work across the bot's repositories. Forgejo's issue search has no
parameter that limits it to a list of repositories, so the proxy cannot make it answer for
the granted ones only. The bot is the ceiling: the owner already limits what any grant reaches by what the
bot is a collaborator on.

## For the owner

- **A "don't ask again" grant that includes `account`, approved before this change, was
  approved under the old words.** It keeps working. Revoke it if the old card was the reason
  it was given.
- **Alternatives**, either of which can follow later:
  1. move the calls that return other repositories' text (issue search, notifications,
     activity feeds, tracked time) to a capability of their own and keep `account` to names
     and metadata. A new capability is absent from the bounds of existing items until the
     owner adds it, and older CLIs do not know its name;
  2. make `account` high risk (a red card, at most an hour, never "don't ask again").
- An item whose hosts must see only the repositories they are granted: leave `account` out
  of its bounds.
