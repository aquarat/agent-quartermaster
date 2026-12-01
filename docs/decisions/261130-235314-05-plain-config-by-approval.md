Superseded by 261201-004306-01-env-names-blocklist-only.md (plain configuration is allowed like any name that is not blocked)
# Plain configuration (RAILS_ENV, PORT) is approvable, with no default list

- Date: 2026-11-30
- Decided by: a contributor (AI agent), for Forgejo #3
- Status: built on branch `envset-names`, not released

`RAILS_ENV`, `NODE_ENV`, `PORT`, `LOG_LEVEL`, `DB_POOL`, `RAILS_MAX_THREADS`,
`SIDEKIQ_*` and the like are approvable, not allowed by default. A small default list of
"harmless config names" was considered and not taken:

- such a list is arbitrary and only grows (every framework has its own), and each entry is a
  claim about every program that might read the name;
- an aqmas set is for credentials; configuration that is not a secret usually belongs in the
  app's own `.env`, next to the credentials `aqmas run` delivers (the guide shows the pattern);
- when the owner does want a whole `.env` in one set, approval costs one tap per set, once:
  the card lists the names, and later value changes are not asked about again.

`NODE_ENV` is approvable although `NODE_*` is a never namespace: Node itself does not act on
it, it only tells the application (and npm which dependencies to install).
