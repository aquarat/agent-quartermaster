Superseded by 261201-004306-01-env-names-blocklist-only.md (every name not blocked is allowed; credential shapes decide nothing)
# More credential shapes are allowed by default

- Date: 2026-11-30
- Decided by: a contributor (AI agent), for Forgejo #3
- Status: built on branch `envset-names`, not released

Allowed without being listed on the card, unless the never list (decision `-03`) says
otherwise:

- `APP_*`, and names ending in `_TOKEN`, `_KEY`, `_PASSWORD`, `_SECRET`, `_URL`, `_DSN`,
  `_USER`, `_USERNAME`, `_ID` (as before), and now also `_SALT`, `_PASS`, `_PASSPHRASE`,
  `_CREDENTIAL`, `_CREDENTIALS` (`_PRIVATE_KEY` was already covered by `_KEY`);
- a credential word followed by one qualifier: `_TOKEN_<X>`, `_KEY_<X>`, `_SECRET_<X>`,
  `_PASSWORD_<X>`, `_PASS_<X>`, `_PASSPHRASE_<X>`, `_CREDENTIAL(S)_<X>`, where `<X>` is
  capitals and digits without an underscore (`CLOUDINARY_API_KEY_TEST`,
  `ACME_PORTAL_SECRET_12345`). One qualifier, so the credential word stays near the end;
- **Bundler gem-source credentials**: `BUNDLE_` and a host name in Bundler's spelling (`.` as
  `__`, `-` as `___`), at least two labels, the last 2 to 24 letters
  (`BUNDLE_GEMS__EXAMPLE__COM`, `BUNDLE_PKGS__EXAMPLE__CO__UK`). The pattern the issue
  suggested also matched `BUNDLE_MIRROR__RUBYGEMS__ORG`, which redirects where gems are
  downloaded from, so the dotted Bundler settings that look the same are excluded: `mirror.*`,
  `local.*` (a checkout used instead of a gem) and `build.*` (options for a gem's native
  build). Every other `BUNDLE_*` name (`BUNDLE_GEMFILE`, `BUNDLE_PATH`) is never allowed;
- tool tokens inside a never namespace: `CARGO_REGISTRY_TOKEN`,
  `CARGO_REGISTRIES_<NAME>_TOKEN`, `POETRY_PYPI_TOKEN_<NAME>`; and `NPM_TOKEN`, because the
  npm namespace in the never list is now `NPM_CONFIG_*` (npm reads its settings there, not
  `NPM_TOKEN`).

Why default rather than approval: these are credentials, which is what a set is for; asking the
owner about each one would train the owner to tap through the list that matters.
