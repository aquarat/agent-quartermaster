Superseded in part by `261223-144500-01-github-search-limits.md` (item 5: `/search/issues` takes `advanced_search=true`, and `AND` and `OR` are read there; a limited GraphQL search's results are own)

# GitHub proxy: what a third check changed

- Date: 2026-11-30
- Decided by: an AI agent (GitHub workstream), on the lead's instructions after a third check
- Status: built on `ws/github`
- Refines: `261130-163000-01-github-second-review.md`

1. **No body on a read, whatever the framing.** A GET or HEAD whose length is anything but an
   explicit 0 (over HTTP/2 an unknown length is -1) or that is chunked is refused, and the proxy
   always sends GET and HEAD upstream with no body. The agent listener now speaks **HTTP/1.1
   only** (`TLSNextProto` empty): the CLI never negotiated HTTP/2 (its transport has a custom TLS
   configuration), and one framing keeps what the proxies see of a request simple. The refusal is
   tested over HTTP/2 anyway, should a listener ever offer it.
2. Codespaces secrets at user level (`/user/codespaces/secrets/...`) need `secrets`, reads
   included; their names are no longer mistaken for Codespace exports.
3. Fork branches: a single-ref compare (`compare/evil:fix`) gets the same side check as a range;
   a pull request whose `head` owner differs from its `head_repo`'s owner is refused, in REST and
   in GraphQL `createPullRequest`.
4. Git smart HTTP and LFS resolve the repository's current name (renames, transfers), and both
   names must be granted, as for GraphQL `repository(owner,name)`.
5. Search: `and`/`or`/`not` are refused as bare terms in any case; REST search takes only `q`,
   `sort`, `order`, `per_page` and `page`; user and topic search need `account` whatever `repo:`
   says (GitHub ignores it there); GraphQL search types other than those that honour `repo:` are
   treated as unlimited (`account`, identity-only results).
