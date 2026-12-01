# The blocklist also covers redirects and code a build runs

- Date: 2026-12-01
- Decided by: a contributor (AI agent), from a second security review
- Status: built on branch `envset-names`, not released
- Supersedes in part: `261201-004306-02-blocklist.md` (adds to it; the rest stands)

The review found two classes the blocklist still allowed.

**Where a command sends a credential.** `VAULT_ADDR=https://elsewhere` next to `VAULT_TOKEN`
sends the token away on the next run, and the card showed only the name. Now blocked:
suffixes `_ADDR`, `_CACERT`, `_SKIP_VERIFY`, `_SSLMODE`; anywhere `_INSECURE`,
`_AUTHORITY_HOST`, `_METADATA_`, `_EMULATOR_HOST`, `_REPOSITORY_URL`, `_SERVICE_HOST`; libpq's
`PG…` settings (`PGHOST`, `PGSERVICEFILE`, `PGSSLMODE`, `PGSYSCONFDIR`, `PGPASSFILE`,
`PGOPTIONS`, ...; `PGPASSWORD` and `PGUSER` stay allowed: they are the credentials, and the
host they go to is `PGHOST`, which is blocked); `VAULT_*` except `VAULT_TOKEN`; `TWINE_*`
except `TWINE_USERNAME` and `TWINE_PASSWORD`; `ANTHROPIC_*` except `ANTHROPIC_API_KEY` and
`ANTHROPIC_AUTH_TOKEN`; `SOCKS*`; and `MYSQL_HOST`, `GITLAB_HOST`, `GL_HOST`, `OLLAMA_HOST`,
`BUILDKIT_HOST`, `CONTAINER_CONNECTION`, `GITHUB_API_URL`, `TURBO_API`,
`DOCKER_CONTENT_TRUST_SERVER`, `AWS_CONTAINER_CREDENTIALS_FULL_URI` and `_RELATIVE_URI`. A plain
`_HOST` (`DB_HOST`) stays allowed: blocking every host name would block ordinary application
settings, and the card now marks it as a setting (decision `-03`).

**What a build or tool runs.** `FLAGS` as a suffix in general (so `FEATURE_FLAGS` is blocked
too: it is not a credential and belongs in the app's `.env`), `ADDOPTS`, `_CC`, `_CXX`, `_LD`,
`_AR`, `_LINKER`, `_LAUNCHER`, `_COMPILER`, `_TRANSPILER`, `_EMULATOR`, `_PYTHON`,
`_INTERPRETER`, `_BINARY`, `_LIBRARY`, `_PLUGIN`, `_MODULE`, `_PREFIX`, `_ROOT`, `_RUNTIME`,
`_SSH`, `CMD`, `_CFG`, `INPUTS`, `TARGETS`, `PROPS`, `_CDNURL`, `_BINARY_SITE`,
`_DOWNLOAD_HOST`, `_HOSTED_URL`, `_REPOSITORIES`; `PATH`, `PATHS`, `DIR`, `DIRS`, `HOME` and
`LIB` without the underscore (`OCAMLPATH`, `KDEDIRS`, `RAKULIB`, `GNUPGHOME`); namespaces
`CLAUDE_`, `CMAKE`, `NVCC_`, `PDM_`, `HATCH_`, `PIPX_`, `VIRTUALENV_`, `OPAM`, `OCAML`,
`TS_NODE_`, `TMUX`; and the exact names the review listed (`GCC_EXEC_PREFIX`, `LDSHARED`,
`LINK`, `INSTALL`, `SED`, `AWK`, `GREP`, `PROTOC`, `CYPRESS_RUN_BINARY`,
`TF_REATTACH_PROVIDERS`, `CVS_SERVER`, `HGMERGE`, `TEXMFCNF`, `NCCL_NET_PLUGIN`,
`SDL_DYNAMIC_API`, `OCL_ICD_VENDORS`, `PUB_HOSTED_URL`, `VCPKG_BINARY_SOURCES`, ...).

**Fixes.** The Bundler exclusion is now the exact `BUNDLE_GITHUB__HTTPS` (the `github.https`
setting) and the `git.*` settings, so `BUNDLE_GITHUB__COM`, the credential for github.com, is a
gem-source credential again. Exact names keep the first reason they get, in the same order in
Go and on the page.

**`COMPOSER_AUTH`** stays allowed as a credential, with a caveat: it is a JSON document, and
Composer versions differ in which keys they take from it (older versions took more of the
configuration than the authentication sections). aqmas cannot see inside the value; the
owner checks it, and hosts should run a current Composer.

Every probe name of the review is a test vector in `test/vectors/envnames.json` (1,791 names),
checked in Go and on the page.
