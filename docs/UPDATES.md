# Releases and self-update

A release PR changes the single line in `VERSION` to a higher stable `MAJOR.MINOR.PATCH` (first release: `0.1.0`). Review the **source**, including CI, dependency locks, migrations and build scripts. Publishing a release does not install it.

## Release sources: GitHub, and optionally a second one

| | Published sources compared | What installs a release |
|---|---|---|
| **Default (nothing configured)** | **1**: the public GitHub repository's release (`SHA256SUMS`) | The bastion rebuilds the tag from source in a sandbox; all four binaries must have exactly the published hashes. |
| **With a second source configured** | **2**: GitHub and a second, independent builder (a Forgejo/Gitea-compatible forge) | Both manifests must be identical, and the bastion's own rebuild must match them. |

GitHub is the only source every installation has, and it needs no token, deploy key or host key while the repository is public: discovery is an anonymous `git fetch` over HTTPS, the diff on the approval card comes from those fetched objects, and the hashes come from the release's public download address (`https://github.com/OWNER/NAME/releases/download/vX.Y.Z/SHA256SUMS`, 0.14.1). Only with a `token_file` (a private repository) is the GitHub release API used: it allows 60 anonymous calls an hour per address, shared by every machine behind it, and a check costs two calls per checksum file, so a broker checking every five minutes for a release not yet installed used most of it by itself ("release API: HTTP 403"). Downloads are not counted against that limit. The same holds for the bastion's install and for every CLI's own comparison. A used-up API limit is reported as such, with the time it resets. One published source plus the local rebuild is the minimum, never less.

A second source is optional and exists **only in configuration**: no host name of one is in the code, the tests, the examples or the workflows. Once it is configured it is part of every check for good. If it disagrees, or cannot be reached, updates and "Enable self-update" stop with an error naming it. There is **no fallback to fewer sources**: otherwise whoever can make the second source unreachable could downgrade the check. To stop using it, remove it from the configuration.

The approval card and the Setup page say how many published sources were compared and name them: `GitHub`, and `second source (HOST)` with the host taken from the configuration.

### Configuration (`/etc/aqmas/config.toml`, root-owned)

```toml
[updates]
# The git remote releases are fetched and rebuilt from. Setting it turns discovery on;
# "Enable self-update" writes it. https:// is anonymous (a public repository). An ssh://
# remote needs deploy_key and the forge's host keys in /etc/aqmas/known_hosts.
repo = "https://github.com/aquarat/agent-quartermaster.git"
# deploy_key = "/etc/aqmas/repo-key"      # only for an ssh:// repo
# check_minutes = 5                        # 1–1440

[updates.github]
# Compiled default: https://api.github.com/repos/aquarat/agent-quartermaster. Override both
# this and repo for a fork.
api = "https://api.github.com/repos/aquarat/agent-quartermaster"
# token_file = "/etc/aqmas/github-read-token"   # only while the repository is private

# Optional second source. Leave the whole table out for GitHub only.
[updates.second]
api = "https://forge.example.com/api/v1/repos/example/agent-quartermaster"
# token_file = "/etc/aqmas/second-read-token"   # only if that repository is private
```

| Key | Meaning |
|---|---|
| `updates.repo` | Git remote: `https://HOST/OWNER/NAME.git` or `ssh://git@HOST[:PORT]/OWNER/NAME.git`. No password in the URL; plain `http` is refused. With a second source this may be that forge's SSH remote (as up to 0.8.1) or stay GitHub's. |
| `updates.deploy_key` | Read-only SSH key, required for an `ssh://` remote only. |
| `updates.github.api` | GitHub release API of the repository. Optional; the compiled default is `github.com/aquarat/agent-quartermaster`. |
| `updates.github.token_file` | Optional read token, needed only while the GitHub repository is private. |
| `updates.second.api` | Release API base of the second source, repository path included: `https://HOST/api/v1/repos/OWNER/NAME`. Setting it is what configures a second source. |
| `updates.second.token_file` | Optional read token for the second source. |

Addresses must be `https`, without credentials, query or fragment, at most 512 characters; the broker refuses to start otherwise. `[updates.forgejo]` is accepted as the old name of `[updates.second]` (see [Upgrading from 0.8.1](#upgrading-from-081)). A token file under `[updates.second]` (or `[updates.forgejo]`) without `api` is refused at start, with the two lines to add in the error: it looks like a second source and would configure none. Plain `http` is refused everywhere, loopback included; only test builds accept it.

### A second source cannot disappear by itself

Dropping a second source is a decision for the owner at the machine, never a side effect of an edit, a lost line or an upgrade:

- If the sources pinned at the machine (`maint-init`, `/etc/aqmas/maint-sources.json`) name a second source, the configuration must name exactly the same one. Otherwise the broker fetches and offers nothing, and the root runner refuses to install.
- If the installed release (`latest.json`) was verified against two sources and the configuration names one, the same applies ("no fewer sources than before"), and "Enable self-update" refuses too.
- The Setup page shows this as a blocking problem under "Enable self-update" and on "Upgrade aqmas", with the fix: add the two lines back (`[updates.second]` and its `api`), or decide at the machine to compare GitHub alone: `sudo aqmasd maint-init --repo URL --github-only`.
- `maint-init --repo URL` without `--second-api` is refused on a machine whose pin, configuration or installed release has a second source; `--github-only` says it is intended.

## Rebuild a release

Use a clean checkout of the exact tag, a clean environment, Go 1.27.5 and Bun 1.4.4 (releases up to 0.27.0: Go 1.27.4; the tag's own `ci/toolchains.sh` and `make pins` say which). `bash ci/toolchains.sh /path/to/new-directory` installs the pinned Linux distributions after checking their archive SHA-256. Add its `go/bin` and `bin` to `PATH`. The version comes from `VERSION`; the separate commit stamp identifies the source for diffs. Go targets are explicit (`CGO_ENABLED=0`, baseline ISA, `-trimpath -buildvcs=false`, stripped symbols). The release web build has no runtime npm dependencies and uses the frozen lockfile in production/offline mode. Development/web tests need `cd web && bun install --frozen-lockfile`.

```sh
make release
make verify-release VERSION=0.1.0 SUMS=/path/to/downloaded/SHA256SUMS
```

`dist/` contains `aqmasd-linux-arm64`, `aqmas-linux-{amd64,arm64,arm}`, `aqmas-darwin-{arm64,amd64}`, the sorted `SHA256SUMS` (the four of 0.9.0), `SHA256SUMS.extra` (`aqmas-darwin-amd64`) and `SHA256SUMS.more` (`aqmas-linux-arm`; see [Checksum files](#checksum-files)). `aqmas-linux-arm` is built with `GOARM=6` (hard-float; ARMv6 and later). `verify-release` also compares `SUMS.extra` and `SUMS.more` when they exist beside `SUMS`. To check reproducibility, build two fresh checkouts in different directories; compare `web/dist` recursively and compare the manifests. GitHub builds on AMD64; a second builder may build on another architecture (the Forgejo workflow builds natively on ARM64) and must produce the same bytes. A mismatch, including web bundler or toolchain drift, makes the release unusable. Do not repair a mismatch by copying the good manifest to the other host.

## Checksum files

A release publishes three manifests. `SHA256SUMS` lists exactly `aqmas-darwin-arm64`,
`aqmas-linux-amd64`, `aqmas-linux-arm64` and `aqmasd-linux-arm64`, and never changes shape:
brokers and CLIs of 0.9.0 to 0.9.2 parse it strictly and refuse an unknown or missing name,
so one more line would stop every older bastion's self-update. Builds added since are listed
in `SHA256SUMS.extra` instead (from 0.9.3: `aqmas-darwin-amd64`, the macOS x86-64 CLI), in
the same format. Older versions never fetch it.

Current versions fetch `SHA256SUMS.extra` from every configured source next to
`SHA256SUMS`. A release before 0.9.3 has none and no extra builds; from 0.9.3 on it is
required, so a source that leaves it out is refused rather than read as "no extra builds".
A source that publishes it while another does not, or a different one, is a disagreement
and refuses the check like any other. The agreed digests are recorded in `latest.json` under
`extra`, which older readers ignore. The installer rebuilds `aqmas-darwin-amd64` too and
requires the recorded digest; a rebuilt tree that produces `SHA256SUMS.extra` while the
approved metadata has no `extra`, or a different one, is refused. The owner's update approval names the four `SHA256SUMS` digests as before;
the extra build is covered by the source comparison and the bastion's own rebuild.

A bastion upgraded from 0.9.2 was installed by 0.9.2's installer, which records no `extra`.
Until its next update (or “Enable self-update” run again), its Help page has no recorded hash
for macOS x86-64 and checks that one build against the published `SHA256SUMS.extra`, and
`aqmas upgrade` on such a Mac says the bastion has no record of it yet. A macOS x86-64 CLI
compares the bastion's `extra` with GitHub's `SHA256SUMS.extra` as other CLIs compare
`SHA256SUMS`.

`SHA256SUMS.extra` cannot gain a line either: every broker up to 0.17.1 parses it as strictly
as `SHA256SUMS` (exactly `aqmas-darwin-amd64`). Builds added from 0.18.0 on are listed in
`SHA256SUMS.more` (from 0.18.0: `aqmas-linux-arm`, the 32-bit ARM Linux CLI), in the same
format, and that file is read differently so that a third file is never needed:

- Every line is `<sha256>  <name>`, with a lowercase 64-hex digest and a plain file name (a
  letter or digit, then up to 127 letters, digits, `.`, `_`, `+` or `-`) that is not in
  `SHA256SUMS` or `SHA256SUMS.extra`; no name twice, at least one line, at most 4096 bytes in
  all. A malformed line refuses the whole file, so does a known name with a bad digest.
- A reader records the names it knows (0.18.0: `aqmas-linux-arm`) and skips other well-formed
  names. A later release adds a build as one more line: brokers and CLIs that do not know it
  keep working and only do not learn about it.
- From 0.18.0 on the file is required, as `SHA256SUMS.extra` is from 0.9.3: a source that
  leaves it out is refused. Every configured source must publish the same entries, every line
  of it (names the reader does not know included), or the check fails as a disagreement.
- The digests of the known builds are recorded in `latest.json` under `more`, which older
  readers ignore. A record may hold names the reader does not know (a newer bastion's);
  they are valid and unused. The installer rebuilds the known builds, requires the recorded
  digest of each one the rebuilt `SHA256SUMS.more` lists, and refuses a rebuilt tree that
  lists a known build the approved metadata has no digest for. The bastion's cache serves a
  `SHA256SUMS.more` with the known builds only.

Brokers up to 0.17.1 never fetch `SHA256SUMS.more`, so they upgrade to 0.18.0 as before: their
installer checks the files it knows and ignores the new build and file. A bastion upgraded
from 0.17.x was installed by that version's installer, which records no `more`: until its
next update (or “Enable self-update” run again) its Help page checks the 32-bit ARM build
against the published `SHA256SUMS.more`, and `aqmas upgrade` on such a machine says the
bastion has no record of it yet. A 32-bit ARM CLI compares its own line of GitHub's
`SHA256SUMS.more` with the bastion's `more`; other lines are not compared there. As with
`extra`, the owner's update approval does not name these digests.

## CI

**GitHub** (`.github/workflows/release.yml`): on a `v*` tag it tests, builds and publishes the six binaries, `SHA256SUMS`, `SHA256SUMS.extra` and `SHA256SUMS.more` as a GitHub release. Protect `main`, restrict who can push release tags and require review of workflow changes.

Its last job, `compare`, checks the published manifest against a second source **when one is configured for the repository**, and passes with a notice when none is:

| Actions secret | Value |
|---|---|
| `SECOND_SOURCE_RELEASES_URL` | The second source's release-download base, e.g. `https://forge.example.com/OWNER/NAME/releases/download`. The job fetches `<base>/<tag>/SHA256SUMS`, `<base>/<tag>/SHA256SUMS.extra` and (from 0.18.0) `<base>/<tag>/SHA256SUMS.more`, following the forge's redirect to the attachment (https only). |

It is read from a **secret only**: GitHub prints repository *variables* in the job log, which is public for a public repository, while secrets are masked. The job prints nothing but the final HTTP status. A second source the runner cannot reach (private network, an access policy) is a notice, not a failure: the checks at install time are what count. A manifest that was served and differs fails the job, and so does a second source that serves `SHA256SUMS` but answers 404 for `SHA256SUMS.extra` (releases from 0.9.3).

**Private names (`make check-private`), in both workflows.** The check that keeps an installation's own names (hosts, domains, projects) out of the tree needs patterns that are private themselves, so a workflow can only get them from its repository's settings:

| Actions secret | Value |
|---|---|
| `AQMAS_PRIVATE_PATTERNS` | One extended regular expression per line (what the untracked `.private-patterns` file holds on a developer's machine). Blank lines are ignored. |

Without the secret **nothing is checked**: the step says so (a notice on GitHub) and passes, so a fork or an installation with no such names builds as before. With it, a match fails the build before anything is published, and so does a line git cannot use as a pattern. The step prints only the names of the files that match, never the matching text or a pattern (`AQMAS_PRIVATE_QUIET`): run `make check-private` locally for the lines. Set the secret at each forge that builds; neither workflow passes it to the tests or the build. By the time a release build runs, the commit is already pushed (and mirrored), so this stops a release, not a publication: run `make vet` before pushing.

Both workflows install the web dependencies without running any package script (`--ignore-scripts`) and then run the Go tests with `AQMAS_WEB_DIR` set, so the tests that drive the broker with the approval page's own code (`TestUIFlows`, `TestUIFlowsCloudflare`, `TestUIFlowsVetting`) run instead of being skipped. `make test` does the same once `web/node_modules` exists.

**A second builder** (`.forgejo/workflows/release.yml`, optional): the generic workflow for a Forgejo/Gitea instance that hosts a copy of the repository. It names no host (it uses the instance it runs on). Its `linux-arm64` Docker job runs tests on a `VERSION` change on main, skips an existing tag, then creates the tag/release for the event commit and uploads the assets. Use the repository job token with `contents: write`. If release creation is denied, use the `RELEASE_TOKEN` Actions secret restricted to **this repository** with `write:repository`, and expire/rotate it. A failed upload leaves a draft; inspect it, verify the tag and assets, then complete it manually. Do not move a published tag.

Its tests, interop run and build start as an unprivileged user with an empty environment (`env -i`, then `HOME` and `PATH` only), so nothing the runner puts into a job's environment (its tokens and addresses) reaches the tests or the dependencies they load. A runner that needs more there, proxy variables for instance, must have them added to that line. The release token is given to the last step of the `publish` job only, which runs no repository code. The job's container image, `node:24-bookworm`, is named **by tag, not by digest**: whoever can change what that tag resolves to for the runner runs code in both jobs, the one with the release token included. Pin it for your runner by writing `node:24-bookworm@sha256:<digest>` in both `container:` lines, with the digest read from the registry (`docker buildx imagetools inspect node:24-bookworm`), and renew it when the image should be updated. The image is not an input of the reproducible build (the toolchains come from `ci/toolchains.sh`), and a second build that differs from GitHub's blocks installs instead of being accepted; what the pin protects is the job and its token.

If that forge is where development happens, mirror it to GitHub with an SSH **push** mirror to `ssh://git@github.com/aquarat/agent-quartermaster.git`, branch filter `main` (tags are mirrored too), sync-on-commit plus an interval for catch-up. Select *use SSH* so the forge generates and retains the private key. Add **only the generated public key** on GitHub:

```sh
gh repo deploy-key add mirror.pub -R aquarat/agent-quartermaster --allow-write --title aqmas-push-mirror
```

Verify GitHub's SSH host key at the forge. Check mirror status after syncing. This key can write code and tags in one repository. It is not a cross-account PAT and must never enter a job, the broker, or the bastion. On tag push, GitHub independently builds and publishes all nine files (the six binaries and the three checksum files).

## Bastion: one-time setup by the owner

Start on a known-good bastion with an enrolled owner passkey, a merged-`/usr` Linux/arm64
host and the maintenance runner installed (`sudo aqmasd maint-init`, [SETUP.md](SETUP.md)).

**Where releases come from is decided at the machine, never by a request.** "Enable
self-update" signs and uses exactly one set of sources, in this order of precedence:

1. sources pinned from a terminal: `sudo aqmasd maint-init --repo URL [--github-api URL] [--second-api URL | --github-only]`
   (`/etc/aqmas/maint-sources.json`);
2. else the `[updates]` table of the root-owned configuration, as it stands;
3. else, with nothing configured, the public GitHub repository alone.

The page shows them and where they come from; it cannot choose, add or drop one.

Then use **Settings → Setup → Enable self-update**. One approval does all of this as root, with
nothing taken from the request but the values you see and sign:

1. Installs the build tools (bubblewrap, git, jq, make, a C compiler for the Go tests, unzip,
   curl, OpenSSH client; `dnf` on Fedora) and the pinned toolchains under `/opt/aqmas-tools`
   with the digest-checking `ci/toolchains.sh` that ships inside the release. Creates the
   locked `aqmas-build` account. Allow several GiB of temporary space for a rebuild.
2. **Only for an `ssh://` repository:** creates the dedicated SSH key `/etc/aqmas/repo-key`
   (root:aqmas 0440) if it does not exist. Its public half is shown on the page: register it
   as a **read-only** deploy key of the repository on the forge. Appends the forge host key
   lines you signed to `/etc/aqmas/known_hosts` (consulted only by the broker's and the
   builder's `git fetch`); the page can fetch them and shows fingerprints it computed itself
   for you to compare. With the default HTTPS repository there is no key and no host key:
   the system's certificate authorities apply.
3. Stores the release-reading tokens you pasted, if any, as `/etc/aqmas/github-read-token`
   and `/etc/aqmas/second-read-token` (root:aqmas 0440: the broker reads them to discover
   releases). They travel sealed to the runner. **No token is needed for public
   repositories.** While GitHub is private use a fine-grained token with **Contents: read**
   for this repository only, and an `ssh://` repo with a deploy key (an anonymous HTTPS
   fetch of a private repository fails); remove both once public.
4. **Seeds the installed identity.** Downloads `SHA256SUMS` of the running version from
   every configured source (GitHub; the second source too when there is one), requires
   them to agree and to match the SHA-256 of the installed `/usr/local/bin/aqmasd`,
   downloads the CLI binaries (with `SHA256SUMS.extra` and `SHA256SUMS.more` when the release
   has them), checks
   each against the manifest, and fills
   `/var/lib/aqmas-releases/VERSION/` and `latest.json`. A broker that is not the published
   binary is refused: self-update never starts from a PR build.
5. Writes `[updates]` into `/etc/aqmas/config.toml` (the tables above; `[updates.second]`
   only when a second source is configured) and restarts the broker (a sealed broker comes
   back locked). If the broker does not come back, the previous configuration is restored.

The passkeys that may approve updates are the maintenance pins
(`/etc/aqmas/update-passkeys.json`, root 0600). `maint-init` takes the first set from the
passkeys registered at that moment; afterwards they change only by the signed **Sync
maintenance passkeys** task or `maint-init --repin` on the machine. **Rotation/removal is
two operations:** update the broker's passkeys, then sync the pins.
On a store sealed in per-credential buckets (format 2) there is no lock: a pinned passkey
that is approve-only (no PRF wraps) can approve an update whenever it is signed in, where
format 1 refused update approval until an unlock ([BUCKETS.md](BUCKETS.md) §4.4). A compromised broker
can ignore its own credential revocation; it cannot change the pins.

Only root may modify `/usr/local/bin/aqmasd`, `/usr/local/bin/aqmasd.prev`, the release
cache or the pins. Give `/var/lib/aqmas/update.git` its own size-limited filesystem or
project quota so remote git objects cannot fill the credential database volume. Rehearse an
update and rollback on a disposable bastion before relying on it. A failed build or check
needs a fresh approval; `journalctl -u aqmas-maint.service` has the detail. A pinned
toolchain bump or a changed unit file is still a manual change on the machine
(for the toolchains: [the next section](#a-release-that-changes-the-pinned-toolchains)).

### A release that changes the pinned toolchains

The installer builds with the toolchains that are already on the machine: `/opt/aqmas-tools`,
mounted read-only into the sandbox, with `GOTOOLCHAIN=local` and no network while it builds.
"Enable self-update" put them there from the pins compiled into the broker that ran it. An
update does not touch them, and the installer never takes a toolchain from the release it is
building: that would be the candidate choosing its own compiler.

A release whose `ci/toolchains.sh` names another Go or Bun can therefore not be installed
until the machine has that toolchain. The attempt stops before anything is changed and the
page reports "Update refused or build failed"; the journal has the reason: for a newer Go,
`go: go.mod requires go >= X (running go Y; GOTOOLCHAIN=local)` at the dependency step,
otherwise `need Go X and Bun Y` from `make pins`. (Built with another toolchain, the binaries
would not have the published hashes anyway.)

**Releases up to 0.27.0 pin Go 1.27.4; later releases pin Go 1.27.5** (six standard-library
advisories fixed; Bun stays 1.4.4). Before approving the first upgrade across a pin change, on
the bastion:

1. Take `ci/toolchains.sh` from a clean checkout of the tag you are about to install and
   read its change: the upgrade card's diff shows it, and it should be the version in the
   download address and one archive checksum per architecture, nothing else. Go publishes
   its checksums at <https://go.dev/dl/>. The script runs as root in the next step, outside
   any sandbox, as it does in "Enable self-update".
2. Replace the toolchains (the last line is what "Enable self-update" does after installing:
   the unprivileged builder must be able to read them, and only root to write):

   ```sh
   sudo mv /opt/aqmas-tools /opt/aqmas-tools.before-upgrade
   sudo bash ci/toolchains.sh /opt/aqmas-tools
   sudo chmod -R a+rX,go-w /opt/aqmas-tools
   ```

3. Approve the upgrade. Do not run "Enable self-update" in between: the broker still running
   would put its own pins back. Once the new release runs and is healthy, remove
   `/opt/aqmas-tools.before-upgrade`; its "Enable self-update" finds its pins installed and
   leaves them.

An upgrade approved before this was done fails as described and changes nothing; replace the
toolchains and approve again. The automatic rollback right after an install is unaffected,
and the toolchains need not go back with the binary: they are used only to build newer
releases. Fleet CLIs build nothing and need nothing.

### Upgrading from 0.8.1

Up to 0.8.1 a second source was mandatory and its address had a compiled default. From
this version it is optional and comes only from configuration. What an existing
installation has on disk keeps its meaning:

| On the bastion | Written by 0.8.1 as | Read now as |
|---|---|---|
| `/etc/aqmas/config.toml` | `[updates.forgejo]` (`api`, `token_file`) | `[updates.second]` (old name still accepted) |
| `/etc/aqmas/maint-sources.json` | `"forgejo_api"` | `"second_api"` (old key still read) |
| `/etc/aqmas/forgejo-read-token` | second-source token | used as long as `token_file` points at it; the next "Enable self-update" stores `second-read-token` and removes it |
| `/var/lib/aqmas-releases/latest.json`, the rollback journal | `{"forgejo":…,"github":…}` | a record of two agreeing sources; the installer reads the digests from `"github"`, present in both forms |
| the spool, the updater's environment | no source address | unchanged |

Nothing on disk refers to the removed compiled address. Where the installed runner can
follow the published history to the new release, it installs the upgrade itself, with its
two-source check. An installation whose published history was rewritten in between cannot be
upgraded that way (the runner refuses a release its running commit is not an ancestor of):
it is reinstalled from a release as described in [SETUP.md](SETUP.md).

**Before upgrading, check `[updates.forgejo]` in `/etc/aqmas/config.toml`.** "Enable
self-update" of 0.8.1 wrote the second source's `api` line explicitly; then nothing needs to
change and both sources stay in use (renaming the table to `[updates.second]` is optional).

If the table has a `token_file` but **no `api` line** (0.8.1 then used its compiled address),
add the line first. 0.8.1 accepts it too, so this is safe to do before the upgrade
(placeholders: your forge's host, the repository's owner and name):

```toml
[updates.forgejo]            # or [updates.second] once the new version runs
api = "https://<FORGE_HOST>/api/v1/repos/<OWNER>/<NAME>"
token_file = "/etc/aqmas/forgejo-read-token"   # the existing line; omit if that repository is public
```

Without it the new broker **refuses to start** (its error names these lines) and the 0.8.1
installer restores 0.8.1. It does not start as a GitHub-only broker.

If there is **no second-source table at all** while `maint-sources.json` or `latest.json`
records a second source, the new broker starts and serves credentials, but updates are
blocked and the Setup page says why and shows the two lines to add
(see [A second source cannot disappear by itself](#a-second-source-cannot-disappear-by-itself)).

`[updates] repo`, `deploy_key` and `[updates.github]` stay as they are. Settings → Setup →
Enable self-update then shows "Two published sources are compared: GitHub and second source
(<FORGE_HOST>)".

To drop the second source instead: `sudo aqmasd maint-init --repo https://github.com/aquarat/agent-quartermaster.git --github-only`,
remove its table from the configuration, restart, and run "Enable self-update" again.

## Approval, install and recovery

Every 5 minutes (`[updates] check_minutes`, 1–1440) the daemon fetches main and tag refs (anonymous HTTPS with the system's certificate authorities, no redirects and no credential helper; or SSH with strict host checking and the read-only key), verifies fetched object integrity, resolves the latest version tag to a full commit, checks `VERSION` at both refs, and checks ancestry from the running commit through the tag to main. These are **content/ancestry checks, not a maintainer signature**. It computes stat and patch from local objects. Git decides by content what is binary (one NUL byte among a file's first 8000 is enough, and a shell still runs such a script) and leaves a binary file's content out of a patch, so the card treats those files separately (decision `261224-203611-01`): each is named above the diff with what it was and is (text, binary, absent); the change of every one that is not an image is in the patch as text, ahead of the other files, with unprintable bytes written as escapes (`\x00`); and a file that changed between text and binary gets a warning of its own and its part of the diff is open, not collapsed. Only an image (`.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.ico`) that is text in neither release is listed by size and not inlined. A patch over 4 MiB, or more than 100 files git treats as binary, blocks approval. The signed `update` binds both versions, both commits and four digests ([API.md](API.md)). Only a release whose hashes every configured source publishes identically is offered; the card says how many sources were compared and names them. The audit records the signed description; the spool carries that description and the original assertion.

The maintenance runner (`aqmasd maint-run` as root, [SETUP.md](SETUP.md)) independently verifies the WebAuthn signature against its pins, UV, RP/origin, signed issuance time, replay record and installed identity, then re-fetches the manifest from **every configured source** (GitHub, and the second source when one is configured; an unreachable or disagreeing configured source refuses the install) and hands them to the installer embedded in the release. The installer checks the running binary against the root-owned installed record. Git fetch is sandboxed, with only the read-only deploy key for an SSH remote and nothing at all for an HTTPS one; it independently checks the latest stable tag, main VERSION, both ancestry relationships and exact target commit. Module fetch uses the Go proxy/checksum database, `-mod=readonly`, no `GONOSUMDB`, and checks that dependency files did not change. Build and tests have **no external network**, broker sockets, keys or writable host paths beyond their private workspace. Only bounded copies of four fixed outputs are extracted, unprivileged, for hashing in root-owned staging.

Verified executables install by rename, preserving the old inode. A synced root-owned rollback journal precedes activation. An unhealthy restart restores `aqmasd.prev`; the path unit also recovers an interrupted activation after boot. Cache publication follows process-identity and database health checks. Binary rollback does not reverse database migrations: require backwards-compatible migrations for self-update. For a breaking migration, take a consistent SQLite backup and perform a supervised manual upgrade.

**When the rollback fails too** (the previous binary is not healthy within 20 seconds either, or `aqmasd.prev` is not the recorded binary), the installer writes `URGENT: automatic rollback failed; inspect aqmasd and its database.`, exits with an error and keeps its journal (`/var/lib/aqmas-maint/pending-rollback.json`). The journal starts the runner again, and every attempt restarts aqmasd, so the runner counts them: after six failed attempts it renames the journal to `pending-rollback.json.stuck`, which ends the restarts, ends the Upgrade task as failed with "Automatic retries stopped" and the command below, and refuses every new task until a person has dealt with it. A journal that is still there after a pass is a failed restore whatever the installer's exit status was. At the machine: inspect aqmasd (`journalctl -u aqmasd -u aqmas-maint`), the journal and the hashes of `/usr/local/bin/aqmasd` and `aqmasd.prev`, and restore the compatible database backup if necessary. Then either have the runner restore the previous broker once more (`sudo mv /var/lib/aqmas-maint/pending-rollback.json.stuck /var/lib/aqmas-maint/pending-rollback.json`; one attempt for each time the file is put back), or, once the installed binary is the one `/var/lib/aqmas-releases/latest.json` names and aqmasd is healthy, remove the `.stuck` file.

**Rolling back from 0.10.0 to an earlier release.** The 0.10.0 additions are tables and
columns an earlier binary ignores, so it starts and serves. Three things it does not know,
to re-check after a rollback (and again after returning to 0.10.0):

- **Policy switches.** "Hosts may list what they can ask for" and the `aqmas get` switch
  live in `org_flags`, per policy revision. An earlier binary that replaces an
  organisation's policy writes no row for the new revision: both switches are off again
  for that organisation (listing off, `get` allowed). Set them again under Settings.
- **Don't-ask-again rules.** An earlier binary never applies them (every release asks),
  but it also does not end them: its recovery, in particular, leaves `env_standing` rows
  live. After a recovery done by an earlier binary, revoke the rules listed on Approvals
  once 0.10.0 runs again, before approving anything for those items.
- **Secrets** are one-key env sets to an earlier binary: `aqmas run` works, `aqmas get`
  does not exist, and its Vault shows them as env sets (do not add a second key there).

**Rolling back from 0.11.0 to an earlier release.** Again only tables and one nullable
column were added (`ssh_keys`, `deleted_sets`, `sign_requests.use`), so an earlier binary
starts and serves:

- **SSH keys** are signers with a scheme an earlier binary does not know: its Vault lists
  them as signing keys, and it signs nothing with them and hands nothing out. Hosts get
  them back when 0.11.0 runs again.
- **Deleted items** stay deleted: a binned item is an archived set, which every earlier
  release already hides from hosts and from the Vault. An earlier binary has no Deleted
  list, cannot restore, and does not purge: the seven days keep running, and the purge
  happens on the first sweep after 0.11.0 is back. Until then the item's bucket shows in
  Security → Buckets under a name that starts with `zz-deleted-`.

**Rolling back from 0.12.0 to an earlier release.** The automatic rollback right after an
install (an unhealthy restart restores `aqmasd.prev`) is unaffected: it happens before
anything below can exist. A rollback chosen later, by hand, needs preparation, because
0.12.0's tables are new but some of what they lead to is not invisible to 0.11.0:

- **Configuration keys.** 0.11.0 refuses a configuration with keys it does not know:
  `source_address`, `exec_helper`, `exec_ca_file`, `exec_state_dir`,
  `exec_helper_user_owned` and the `[vetting]` table. Remove them first (and stop
  `aqmas-vet` if it runs; 0.11.0 sends it nothing).
- **A configuration re-pin** (Settings → Configuration) moves the pin. A sealed store's
  activation names the pin it was activated with, and 0.11.0 accepts only that one: after any
  re-pin, **0.11.0 refuses to start a sealed store** ("fail-closed", by design). An unsealed
  store starts as long as the file matches the latest pin. Roll back a sealed broker only to
  a backup taken before the first re-pin, or stay on 0.12.0.
- **Exec rows.** 0.11.0 does not know request kind `exec`: while exec requests, grants or
  "don't ask again for exactly this command" rules are live, its Approvals page fails to
  load. Before downgrading: let pending exec requests be decided or expire (the pending
  expiry, ten minutes by default), revoke every exec rule listed under Approvals → "don't ask
  again" (they would otherwise live up to their end), and wait a minute for issued exec
  certificates to expire. Command templates stay stored and unused.
- **GitHub items** are signer rows of a scheme 0.11.0 does not know: its Vault lists them as
  signing keys it cannot use, and `aqmas gh` gets 404 until 0.12.0 runs again. End GitHub
  grants first if a host should not find them alive on return.
- **Web Push** subscriptions and **vetting** tables are ignored by 0.11.0 (ntfy keeps
  working); they are used again after returning to 0.12.0.

### Trust limits

**Organisation inventory and rollback:** The read-only `organisations-plan` preview
([procedure](ORGANISATIONS.md#inventory-preview-in-this-branch)) leaves the live `user_version`
at 5. v0.1.1 rejects versions above 5, so do not install catalogue DDL on binary startup,
lower `user_version` by hand, or treat installing `.prev` as undoing a signed cutover. After
a future activation, fix forward unless the matching pre-activation recovery point can be
restored without losing an intervening revocation, enrollment, passkey or grant change.

Opening an already activated (schema 6) store stages an additive, empty relaxation table.
The first signed catalogue change sets `user_version=7` in the same transaction: an
older daemon that does not enforce signed duration policies must refuse to serve that DB.
Ordinary installation/restart alone does not advance the version.

* The runner and its installer are part of `aqmasd`: an approved release replaces the code that will verify later approvals (before v0.3.0 the verifier was installed once and never updated). The pins, units and toolchains are not touched by an update.
* A compromised **aqmasd** controls its DB/audit, spool, discovery and what its web UI displays. It can cause denial of service or deceive an owner into signing a real update. It cannot synthesize a valid assertion for a root-pinned key or choose unverified installer bytes. A passkey is not a trusted display. For high-risk changes, independently inspect the source and compare hashes outside the UI.
* **One published source or two:** with GitHub alone, the protection against a substituted artifact is the bastion's rebuild from the reviewed source plus your exact approval; a second source adds an independent builder that must have produced the same bytes. Neither is a source review.
* A compromised **forge where the source is written** (GitHub, or a second forge that mirrors to it) can publish malicious **source/workflows**; the other builder can honestly rebuild it, so agreement is not an independent source review. Likewise, compromise of a runner with repository-write permission may extend from one forged artifact to changing future source releases. Restrict/protect main, tags, workflow edits and job tokens. The bastion rebuild plus exact owner approval protect against substitution by a single artifact producer.
* A compromised release host alone (GitHub's, or the second source's), or a build-only runner alone, can withhold releases or supply mismatched bytes and block installation. Neither supplies the root WebAuthn key. Common compromised dependencies, a compromised toolchain or kernel, collusion, and the owner's approval of malicious source are outside this guarantee. Isolate the mirror key; it permits repository writes even though it cannot operate on other repositories.

## Upgrade a fleet CLI

Install `aqmas` with the single command under Help → “Install aqmas and enroll a machine” on the approval page (it picks the build for the machine; per-platform blocks are under “Manual steps”) (it installs `~/.local/bin/aqmas`, which upgrades without sudo), or system-wide at `/usr/local/bin/aqmas`. Use `aqmas upgrade --check`; `aqmas upgrade` (alias `update`) displays the version and digest, downloads and verifies the executable over mTLS, then prompts. For a deliberate non-interactive install supply **both** `--yes` and `--expect-sha256 HEX`. For a system-wide install (the executable in a root-owned directory such as `/usr/local/bin`) run `sudo aqmas upgrade`: plain `aqmas upgrade` says so before it downloads anything. Under sudo the CLI takes the identity of the user who ran sudo (from `SUDO_UID`/`SUDO_GID`, with none of root's groups) for everything except the last step: it reads that user's enrolment in `~/.config/aqmas` with the usual ownership and permission checks, talks to the bastion and to GitHub, and reads a configured token file as that user. It takes root back only to replace the executable, which still requires the install directory and all its parents to be root-controlled: owned by root and writable by nobody else. A group-writable directory such as a `root:staff` mode-2775 `/usr/local/bin` is refused with that reason; install `aqmas` in `~/.local/bin` there and upgrade it without sudo. Root therefore never reads a file on the configuration's say-so, and never writes or re-owns anything in the user's directories. If the user's configuration lives elsewhere, name it: `sudo AQMAS_CONFIG_DIR=/path/to/aqmas aqmas upgrade` (sudo passes a variable given on its command line only where the sudoers rule allows it, `SETENV` or a full `ALL` rule; where it does not, keep the configuration in `~/.config/aqmas`). If that user has no enrolment at all, root's own enrolled configuration is used as before, found from root's account entry and not from `HOME` (which sudo may have kept); an enrolment directory owned by anyone other than the invoking user is refused. What this accepts: whoever may run sudo decides, through their own enrolment, what root installs, as they could with sudo anyway. Do not give a narrowly scoped sudo rule for `aqmas upgrade` to an account you would not give root. GitHub uses a separate system-CA HTTPS client, never the mTLS client identity. The CLI's `[github]` table (in the host's `~/.config/aqmas/config.toml`) accepts the same optional `api` and `token_file` settings as `[updates.github]` above; without it the CLI asks the public repository. The CLI never talks to a second source and no credential for one goes on fleet hosts: the bastion has already compared it (the CLI prints whether the bastion compared one published source or two), and the CLI then checks the bastion's digests against GitHub itself.

The only degraded mode is an explicit `--allow-single-source` when GitHub is unreachable from that host; it warns loudly and trusts the previously verified cache on the broker alone. It never overrides a malformed manifest or a mismatch. Without that exception, failure to verify is fatal. Interactive runs check the enrolled API for a one-line notice at most daily; no implicit install or prompt, except on a host whose owner opted in to automatic fleet upgrades (below). **CLI and bastion of different versions** keep working in both directions: a bastion of this version repeats its verified digests under the key a 0.8.1 CLI reads (`forgejo`), and a CLI of this version reads a 0.8.1 bastion's two-source record. That repeat is GitHub's digests even when the bastion compared GitHub alone, so a 0.8.1 CLI believes two sources agreed where there was one plus the bastion's rebuild; it still fetches GitHub's manifest itself and refuses a mismatch. Roll back with a rename of `aqmas.prev` over `aqmas` in the install directory. On macOS Go's arm64 linker already ad-hoc signs release binaries. The installer clears quarantine on its staged file if present and checks the signature. Invalid signatures require a corrected release; re-signing bytes locally after verification would invalidate the approved digest.

### Automatic fleet upgrades

One action in the web UI upgrades every host that opted in: **Hosts → aqmas on each host →
Upgrade fleet CLIs to X…** (one passkey tap). Decisions `261130-213545-01` (pull, not push),
`-02` (a standing order), `-03` (what hosts report) and `-04` (the installer offers it).

**Pull, not push.** The bastion gains no SSH, no root and no other way into a host. A host takes
part once its owner runs, on that host, with the new CLI:

| Install | Command | Timer |
|---|---|---|
| `~/.local/bin/aqmas` (the Help installer's) | `aqmas autoupgrade enable` | Linux: systemd user units `~/.config/systemd/user/aqmas-autoupgrade.{service,timer}`; macOS: launchd agent `~/Library/LaunchAgents/aqmas-autoupgrade.plist` (log `~/Library/Logs/aqmas-autoupgrade.log`) |
| `/usr/local/bin/aqmas` (root-controlled; needed for `aqmas exec-helper` targets) | `sudo aqmas autoupgrade enable` | Linux: `/etc/systemd/system/aqmas-autoupgrade.{service,timer}`; macOS: launchd daemon `/Library/LaunchDaemons/aqmas-autoupgrade.plist` (log `/Library/Logs/aqmas-autoupgrade.log`) |

`--print` shows the files without installing anything. A timer sees neither the shell's
`AQMAS_CONFIG_DIR` nor (for root) the HOME sudo kept, so every timer names its enrolment
directory (`--config-dir DIR`). User units always go to `~/.config/systemd/user`, which the user
manager reads whatever a shell sets `XDG_CONFIG_HOME` to. The timer runs `aqmas autoupgrade run`
about every 5 minutes (systemd: 1 minute after enabling, then every 5 minutes plus up to 4
minutes of jitter, so hosts behind one address do not call GitHub in the same minute; launchd:
at load and every 300 s). A user timer runs only while the user is
logged in unless lingering is on (`loginctl enable-linger USER`; `enable` says so); a launchd
agent runs while the user is logged in. A machine without systemd gets an error with a cron line
to use instead (`*/5 * * * * ~/.local/bin/aqmas autoupgrade run`). An install in any other
directory (group-writable, or owned by someone else) cannot be enabled: install in
`~/.local/bin` instead. `aqmas autoupgrade status` shows the install, the timer and the owner's
order; `aqmas autoupgrade disable` (with sudo for the system timer) stops and removes it.

**What a run does.** It checks in with the host's own mTLS enrolment (`POST /v1/fleet/checkin`,
[API.md](API.md) "Fleet CLI upgrades"), reporting its version, platform, install kind and timer.
When the owner's order is on and the bastion's verified release is newer than the running CLI,
it runs exactly the verified path of `aqmas upgrade --yes --expect-sha256 <the digest the
bastion vouches for this platform>`: the bastion's verified record and download over mTLS,
GitHub's `SHA256SUMS` (and `SHA256SUMS.extra` or `SHA256SUMS.more`) fetched and compared by the host itself, the
install directory checks, the old executable kept as `aqmas.prev`. It never downgrades (only a
strictly newer release is installed) and never uses `--allow-single-source`: when GitHub is
unreachable from the host, the attempt fails and is retried. It then checks in again with the
outcome, which the Hosts page shows with the error text of a failure. A failed release waits 5
minutes before the next attempt, then twice as long each time up to 6 hours, so a release that
cannot be installed is not downloaded every five minutes (and a fleet behind one address does
not exhaust GitHub's anonymous rate limit); a run that finds the host at the target (upgraded
by hand, say) forgets old failures. The outcome report names the version now installed, so the
Hosts page is current at once. Runs with nothing to do print nothing (`--verbose` says why). An
unreachable bastion, or one that is in maintenance, is not the host's failure: the run ends
with exit 0, logs it once and keeps it for `status`, and stays quiet until the bastion answers
again (so a bastion outage neither marks the unit failed every five minutes nor fills the
launchd log).

**System-wide installs.** The system timer runs as root and takes the identity of the user who
enabled it for everything but the final replacement, but it does **not** trust that user's
configuration the way `sudo aqmas upgrade` does (decision `261130-221734-01`). Anything running
as that user, an agent for example, can rewrite `~/.config/aqmas/config.toml`; a timer that
followed its `server`, CA pin or `[github]` would let such a process point root at a bastion and
a "GitHub" of its own and have root install and then run any binary. So `sudo aqmas
autoupgrade enable` writes into the root-owned unit everything the timer trusts: `aqmas
autoupgrade run --uid N --gid G --config-dir DIR --server URL --ca-pin sha256:HEX`, the
bastion address and CA pin taken from the enrolment at that moment; it prints both and asks
before installing (`--yes` for scripts). It also requires the executable itself to be a
regular file owned by root and writable by nobody else (it is what root will run), not only
its directory. An enrolment with a
`[github]` table is refused for a root timer, which always checks the public GitHub API. Each
run then takes the user's identity (no supplementary groups of root's), requires the
enrolment directory to still belong to that uid, and uses from it only the client certificate
and key; it talks only to the pinned bastion with the pinned CA. If the user's configuration
no longer names the same server and CA pin, or has gained a `[github]` table, the run installs
nothing and reports the mismatch to the pinned bastion (the Hosts page shows it). After
re-enrolling with another bastion, run `sudo aqmas autoupgrade enable` again. If the enrolment
is gone, the run fails; root's own enrolment is never used instead. It takes root back only to
replace the executable, which still requires a root-controlled install directory and a
root-owned executable; to check GitHub's checksums (which reads nothing of the user's, so it
uses root's environment and, on macOS, the system's certificate trust; no proxy from the
environment); and to start `systemctl` or `launchctl`, which it finds only at their absolute
system paths and never starts while it holds the user's identity (a child would inherit a real
uid of root). A certificate failure (the bastion's certificate is not the pinned CA's, or the
bastion refuses the host's) is a failure, logged once and shown by `status`, not a quiet
outage. A run takes at most 10 minutes. Enabling a
user install under sudo is refused, so root never writes into a user's directories, and `sudo
aqmas autoupgrade disable` reads nobody's enrolment.

**The owner's order** is a standing setting, decided once: **on** means "keep opted-in hosts at
the bastion's verified release". The passkey signs object `fleet` with the release the bastion
holds at that moment (`{"mode":"follow","version":"0.13.0"}`); hosts upgrade within minutes.
While it stays on, each later release follows the bastion: the per-version confirmation is the
bastion upgrade you approve anyway (Settings → Setup → Upgrade aqmas), whose signed text already
names the CLI digests, and hosts then follow without another tap. **Turn automatic upgrades
off** needs no passkey (it only stops something); hosts keep what they run. The order needs a
verified release record (self-update set up); without one there is nothing to offer.

**What the Hosts page shows.** Every active enrolment with the aqmas version it last reported,
platform and install kind, whether it upgrades itself, when it was last seen and checked in,
and the last automatic upgrade (from, to, error). Hosts behind the bastion's release are marked;
a host without the timer shows the command that opts it in; a CLI before 0.13.0 shows its
version (from its User-Agent) and "not reported" for the rest.

**Trust.** Turning the order on is a passkey action so that a stolen web session or an agent
cannot start fleet-wide installs. A host does not verify the owner's passkey itself (it holds
no copy of the owner's keys), so a compromised aqmasd could claim the order is on. The bound,
for each kind of timer:

- **Root timer (system-wide install):** it installs only a release strictly newer than the
  running one, that the bastion pinned in its unit names in its verified record, with the
  digest that the public GitHub release's `SHA256SUMS` lists for this platform. Neither the
  enrolling user nor anything running as that user can change the bastion, the CA or the GitHub
  API it uses; they can only make it fail (by changing or breaking the enrolment). The pin
  itself is trust on first use: it is read from the user's configuration when `sudo aqmas
  autoupgrade enable` runs, so it is only as good as that file was at that moment. `enable`
  prints the server and CA pin and asks before installing; compare the pin with the one in the
  enrolment command on the bastion's Help page (or the `server_ca_sha256` you enrolled with)
  before you confirm. If the configuration may have been tampered with, re-enrol first.
- **User timer (`~/.local/bin`):** the same checks, but with the bastion, CA and `[github]` of
  the user's own configuration, as `aqmas upgrade` uses them. Whoever can write that
  configuration can already replace the user's executable directly; the timer gives them no
  more.

A compromised bastion therefore cannot install anything GitHub does not publish. A host that
must never change without its owner at the keyboard simply does not enable the timer.

**Mixed versions.** A CLI before 0.13.0 keeps working with a new bastion and is listed with its
version; it upgrades only by hand. A 0.13.0 CLI against an older bastion: the header is ignored
and `autoupgrade run` gets 404 and does nothing (no error). Upgrade the bastion first, then each
host once by hand (`aqmas upgrade`, or `sudo aqmas upgrade`), then run `aqmas autoupgrade enable`
there; from then on the fleet follows.

**Rolling back from 0.13.0 to an earlier release.** The automatic rollback right after an
install is unaffected. By hand:

- **Fleet upgrades:** the two new tables (`fleet_clients`, `fleet_order`) are ignored by 0.12.0;
  enabled timers then get 404 and do nothing. Back on 0.13.0 the order is as it was left.
- **GitHub:** the new table `github_expiry_notices` is ignored by 0.12.0 (it sends no expiry
  notices); the item itself is unchanged, and "Check again" simply does not exist there.
- **LLM vetting set up from the web UI:** 0.12.0's runner has no `vetting-setup` or
  `vetting-remove` task and its `aqmasd vet` does not take a socket from systemd nor know the
  `operator_socket` key, so after a rollback `aqmas-vet` fails to start (votes stop; nothing
  else depends on them). Run **Remove LLM vetting** before rolling back, or afterwards stop and
  disable `aqmas-vet.service`, `aqmas-vet.socket` and `aqmas-vet-operator.socket` by hand and
  remove `[vetting] socket` from the broker's configuration ([LLM-VETTING.md](LLM-VETTING.md) §1).
  A ChatGPT sign-in left in `/var/lib/aqmas-vet` stays valid at OpenAI until revoked: sign out
  first if it should not outlive the rollback.
- **Env names:** 0.12.0 accepts only its own name rule. A set that holds a name 0.13.0
  allowed (such as `GOOGLE_API_KEY`, `RAILS_ENV` or `BUNDLE_GEMS__EXAMPLE__COM`) is refused
  by 0.12.0 when it is delivered or edited (as a damaged revision or a result that does not
  fit), until it is imported again without those names. A key the owner renamed at review or
  in the Vault keeps the ciphertext it was sealed with, bound to its old name (record field
  `s`), which 0.12.0 does not read: delivering that set fails authentication on 0.12.0 until
  the key is stored again. Proposals waiting at the rollback with such names cannot be
  committed. Nothing else is stored differently ([API.md](API.md) "Env names").

**The tunnel unit of a bastion installed with 0.27.0 or earlier: a change by hand** (decision
`261224-204036-01`). Up to 0.27.0 the shipped `cloudflared-aqmas.service` had no `User=`:
cloudflared ran as root with its capabilities dropped, which does not keep a process of uid 0
from reading root's files or from having systemd start a unit as root. The unit now runs it
as an unprivileged dynamic account and hands it its two files as systemd credentials. An
upgrade never replaces unit files, so an existing installation keeps the old unit until this
is done on the machine, from a root shell that does not depend on the tunnel (the approval
page is unreachable while the tunnel is down):

1. Keep the old unit: `cp /etc/systemd/system/cloudflared-aqmas.service /root/cloudflared-aqmas.service.old`.
2. Give the tunnel credentials their fixed name, root-only:
   `install -o root -g root -m 0600 /etc/cloudflared/<TUNNEL-UUID>.json /etc/cloudflared/aqmas.json`.
3. In `/etc/cloudflared/aqmas.yml` (root:root 0600) set
   `credentials-file: /run/credentials/cloudflared-aqmas.service/credentials.json`: the path
   the service sees, not a file on disk.
4. Install `deploy/bastion/cloudflared-aqmas.service` of the new release as
   `/etc/systemd/system/cloudflared-aqmas.service` (root:root 0644). A tunnel run from a token
   changes two lines, as the unit's header says.
5. `systemctl daemon-reload`, then `systemctl restart cloudflared-aqmas`. Check
   `systemctl is-active cloudflared-aqmas`, that
   `ps -o uid= -p "$(systemctl show -p MainPID --value cloudflared-aqmas)"` prints a number
   other than 0, and that the approval page loads.

If the tunnel does not come up, `journalctl -u cloudflared-aqmas -n 50` says why (a
credential file that is missing stops the unit before cloudflared starts). To go back, put
the old `credentials-file` line and the old unit back, reload and restart. A bastion that
runs the tunnel from `cloudflared.service`, the unit cloudflared's own
`cloudflared service install` writes, runs it as root as well: move it to this unit the same
way (`systemctl disable --now cloudflared`, then steps 2 to 5 and `systemctl enable
cloudflared-aqmas`). Nothing in aqmasd depends on which unit runs the tunnel: the new unit
works with every release, a rollback of aqmasd leaves it alone, and "Restart cloudflared"
restarts whichever is installed.

**Rolling back from 0.27.0 to 0.26.0.** The automatic rollback right after an
install is unaffected. Going further back, to 0.25.0, also needs the 0.26.0 notes below.
Nothing needs doing first.

- **GitHub: gh's commands through `aqmas gh` (Forgejo #28, #30; the decision records of
  2026-12-23).** Nothing is stored differently: the changes are in the route catalogue, the
  proxy's body limits and forwarded headers, and the wording of the `account` capability.
  After a rollback the calls 0.26.0 refused are refused again: attachment uploads
  (`gh ... --attach`), `gh pr edit` and the default `gh pr view` and `gh issue view` (field
  merging), gh's feature detection (`__type`), limited GraphQL searches read in full and
  advanced issue search, `--reviewer` and `--assignee`, `gh pr checks`, `%2F` in REST paths,
  and repository metadata in `gh repo list` under `account`. Grants keep their repositories,
  level and capabilities; open ones just allow less. Some refusals go away with the rollback:
  `POST`/`PUT` on `/repos/{owner}/{repo}`, and other write methods than `POST` on `forks`,
  `generate`, `pulls` and a pull request's `reviews`, are a plain write again; a write to
  `branches/{name with slashes}/protection` needs only `write` again; `agentAssignment` is
  passed on again in `createIssue`, `updateIssue` and `addAssigneesToAssignable`; a tab
  separates the terms of a search query again. A fleet CLI newer than
  the broker keeps working: the broker drops the headers the newer local proxy passes on.

**Rolling back from 0.26.0 to 0.25.0.** The automatic rollback right after an
install is unaffected. Going further back, to 0.24.0, also needs the 0.25.0 notes below.
Nothing needs doing first.

- **cf.read and cf.read.private read the account's configuration (Forgejo #27, decision
  `261218-160157-01`).** Nothing is stored differently: the change is in the route tables, the
  response redaction and the token check. After a rollback, cf.read no longer reads account
  rulesets, lists, a Worker's cron triggers or service metadata, Worker and Pages custom
  domains by id, or a Turnstile widget, and cf.read.private no longer reads members,
  notification policies or webhook destinations: those calls are `no_grant` again with
  `cf.admin` as the hint (the widget: `cf.call` only). Grants keep their scope; open ones just
  allow less. The Look up's probe list loses its last four rows. An `extra_deny` entry an
  owner added for one of the new paths is still accepted by 0.25.0 (it names a path, which
  0.25.0 checks only for its form).

**Rolling back from 0.25.0 to 0.24.0.** The automatic rollback right after an
install is unaffected. Going further back, to 0.23.0, also needs the 0.24.0 notes below. By
hand, the short list first; each change's note follows.

- If `[ttl] rule_max_hours` is above 24: lower to 24 hours first every GitHub, Forgejo and
  Linear item's "longest don't ask again" that is longer (Vault → the item → bounds), if its
  bounds must stay editable after the rollback.
- If a Cloudflare configuration sets `deny`, `deny_preset`, `exact_call_only`,
  `no_builtin_exact_call_only`, `admin_guard_rails`, `exact_call_only_shapes` or
  `guards_not_requestable`: take them out first (Configure on the item's page; in the
  configuration file delete the lines, which 0.24.0 refuses as unknown keys). Copy each `deny`
  entry that must stay refused into the extra deny entries of every scope (0.24.0 reads those).
- If a Cloudflare configuration has scope limits for `cf.call` (`[cloudflare.scopes."cf.call"]`
  in the file, or a `cf.call` row of the item's scope limits on its page): take them out first.
  0.24.0 refuses an unknown scope there: with such a personal configuration aqmasd does not
  start, and another item is held ("its configuration cannot be served").
  Nothing else needs doing first.

The notes, change by change:

- **Every kind of "don't ask again" follows `[ttl] rule_max_hours` above 24 hours (decision
  `261217-163555-01`).** Nothing changes unless `rule_max_hours` was set above 24, and
  `rule_max_hours` itself means the same on 0.24.0 (0.23.0 refuses it: see the 0.24.0 notes).
  - **Env sets and secrets.** A limit above 24 hours is kept in the new table
    `set_standing_long` (with triggers `set_standing_long_end_insert`, `_end_update`,
    `_end_delete` on `set_standing`), and `set_standing` holds 24 hours for that set, a value
    0.24.0's and 0.23.0's `CHECK` accept. While rolled back the set's limit is 24 hours; the
    table and triggers stay and are ignored, except that the triggers remove a long limit as
    soon as the earlier release changes the set's limit (or purges the set), so the owner's
    later choice wins. Back on this release, a long limit nobody changed is in force again.
    Rules already made run to their own end (an earlier release does not shorten them).
  - **GitHub, Forgejo and Linear.** The limit is in the item's signed bounds and may now be up
    to 720 hours. 0.24.0 reads such bounds and honours them (it still checks `rule_max_hours`
    where a rule is made; 0.23.0 has no such check, and its card offers 24 hours at most), but
    refuses to sign them again: a bounds change on that item, or a data-tree write that
    narrows its bounds, is refused (`standing_cap_seconds is 0 to 86400`) until the limit is
    lowered to 24 hours. Lower it first (the short list) to avoid that; 0.23.0 has no Linear
    items (see the 0.24.0 notes).
  - **Tree reads.** A read rule longer than 24 hours made under this release is honoured by
    0.24.0 until its end; 0.24.0's page and canonical check offer and accept 24 hours at most
    for new ones. 0.23.0 has no data tree.
- **Cloudflare: no built-in deny-list; agents may ask for any call (Forgejo #25, decision
  `261217-213025-01`).**
  - **At the upgrade nothing is lost silently.** The former built-in deny-list is now a preset
    (`deny_preset`). A broker upgraded from an earlier release keeps it on for every
    Cloudflare configuration that does not set `deny_preset`: the first start of this release
    records, once, that the database was already in use (table `cf_deny_legacy`: one row,
    legacy when the audit log already had rows). Each item's Cloudflare page then shows the old
    list once, with **Keep it as the preset** (`deny_preset = "on"`) and **Turn it off**
    (`"off"`), one tap each; for the configuration file, set `deny_preset` there. Either
    choice is a configuration change, so it ends that item's grants, rules and requests as
    every Configure does. A broker installed with this release starts with an empty list.
  - **What changes once the preset is off**: `cf.admin` (a tap, one hour) may make the calls
    the list refused, the writes in shapes the guard rails do not check included (DNS batch and
    import, page rules, custom hostnames, load balancers, deleting a whole ruleset, ...),
    except the exact-call-only ones (CLOUDFLARE.md 2.2: calls that create or return a
    credential usable outside aqmas, and GraphQL), which only a `cf.call` grant for that exact
    call may make, on a red card of its own. The named scopes cover nothing new.
  - **Guard rails (the owner's answers, comment 441)**: **`cf.admin` runs without them** from
    this release, on every installation, upgraded ones included: a `cf.admin` write that a
    guard rail refused before now goes through, audited and pushed with `OVERRIDE
    all-guard-rails`. Set `admin_guard_rails = true` to keep them for `cf.admin` (overridable
    ones with `X-Aqmas-Override` as before), and `exact_call_only_shapes = true` to keep the
    unguarded shapes for a card of their own. Every guard rail, the never-overridable ones and
    the two ruleset-creation checks included, can be passed for one write on a red card of its
    own (`cf.call ... override=GUARD`, at most 15 minutes); `guards_not_requestable` lists
    guards no card may pass (`"*"`: none). The ruleset-creation checks now answer `guard_rail`
    (`ruleset-create-kind`, `ruleset-create-first`) instead of `denied`. Calls that create or
    return a credential and were never on any list (Stream and Images signing keys, upload
    URLs, live-input stream keys, TURN keys, WARP override codes, IPsec pre-shared keys, TSIG
    secrets, client certificates, registry passwords, ...) are now exact-call only: `cf.admin`
    could make them in 0.24.0 and no longer can.
  - **New**: `cf.call` (one exact call; it also honours `cf.admin`'s `extra_deny`, so an
    existing entry there keeps the call from every break-glass grant), the owner's `deny`
    entries, `exact_call_only`, `no_builtin_exact_call_only`, `admin_guard_rails`,
    `exact_call_only_shapes`, `guards_not_requestable`, and `cf.call`'s `override` parameter.
    Refusals say which kind they are (`no_grant`: "no grant
    covers it: ask with …"; `denied`: "the owner's deny-list has this: entry …"). The
    catalogue's scope list and every pinned fingerprint are unchanged (`cf.call` is answered
    beside it, as `call`); configurations without the new keys keep their form.
  - **Rolling back** to 0.24.0 brings the built-in list back for every item, `cf.admin`
    included, whatever `deny_preset` said. 0.24.0 does not read the new keys: an item's
    configuration chain still verifies but its `deny` entries are ignored, and the personal
    item's pin with them can differ from what 0.24.0 derives, and Cloudflare then waits for a review in
    Settings → Configuration (hence the short list). `cf.call` grants stop working, and
    pending `cf.call` requests can no longer be approved. `cf.admin` runs the guard rails
    again, and the credential calls added to the exact-call-only list are `cf.admin`'s again. The table `cf_deny_legacy` stays and
    is ignored; back on this release, it still says the broker was upgraded.
- **An item created through the data tree is titled with its name (decision
  `261215-150000-02`, item 12).** Nothing is stored differently. 0.24.0 accepts a creation
  whose title differs from its name again; items created meanwhile are ordinary ones.

**Rolling back from 0.24.0 to 0.23.0.** The automatic rollback right after an
install is unaffected. By hand, the short list first; each change's note follows.

- Delete every Linear item (Vault → the item → Delete), and revoke its key in Linear if it
  should not outlive the rollback.
- End what must not outlive the rollback and that 0.23.0 has no page to end: live tree read
  grants (Hosts → Agents reading and changing aqmas → End) and Forgejo registry grants.
- Turn off automatic workload approvals (Hosts → Workloads → Turn off) if they should not be
  in force again after returning.
- **Remove the `[linear]` table** (`host_calls_per_hour`, `host_points_per_hour`) from
  `/etc/aqmas/config.toml` if you added one: 0.23.0 refuses unknown keys and would not start.
- Remove `rule_max_hours`, `signing_rule_per_hour` and `auto_approval_hours` from `[ttl]`:
  0.23.0 refuses keys it does not know.
- Turn off in their policy the automatic approvals (Cloudflare scopes, auto exec templates)
  that must not run without a time limit: 0.23.0 has none.

The notes, change by change:

- **Per-host hourly cap on Linear calls (issue #11, decision `261215-140000-02`).** New
  optional configuration `[linear] host_calls_per_hour` and `host_points_per_hour`. **0.23.0
  refuses a configuration with them** ("unknown keys") and does not start: delete the whole
  `[linear]` table before rolling back (it is not in the pinned configuration fingerprint, so
  removing it needs no configuration review). Nothing is stored: the counts live in memory
  and end with the process. 0.23.0 has no Linear access at all (see "Linear access" below), so
  nothing else changes back.

- **cf.read zone reads (issue #19, decision `261215-133527-01`).** No schema or configuration
  change. 0.23.0 refuses the new cf.read routes again (`no_grant`): a zone snapshot under
  cf.read stops at DNSSEC, certificate packs, custom hostnames and the other routes the
  release added.
- **A phase's first zone ruleset (issue #24, decision `261215-141500-01`).** No schema or
  configuration change. 0.23.0 denies the POST that creates one again and compares every rule
  with every protected name again.
- **Ruleset rules paired by ref, dry runs, origin and redirect targets (issue #24, decision
  `261217-112314-01`).** No schema or configuration change. 0.23.0 pairs rules by id only
  again, so `ruleset-keep-rules` refuses OpenTofu's updates (`PUT …/rulesets/{id}` without
  rule ids) again; it refuses cf.read's ruleset dry runs (`no_grant`, a plan then needs
  cf.rulesets); it no longer marks dry runs in audit rows, pushes and `aqmas cf env` lines;
  and it no longer refuses origin rules or redirects that send requests to a protected
  hostname. An `extra_deny` entry for cf.read that turned the dry runs off is valid on
  0.23.0 too. The CLI's marking needs nothing from the broker.
- **Cloudflare items offer everything their token reaches (issue #21, decision
  `261215-140000-01`).** No schema or configuration change. 0.23.0 ignores the new discovery
  fields (`new`, `gone`, `partial`); items and configurations signed meanwhile are read and
  served as before.
- **`aqmas cf end` (issue #20).** No schema change. 0.23.0 has no
  `POST /v1/cf/grants/{id}/end`: `aqmas cf end` says the broker is older and asks for the
  grants to be revoked on the approval page.
- **Workload and tree requests on the Approvals page (issue #17).** Nothing is stored. On
  0.23.0's page, workload proposals and grant requests are decided on Hosts → Workloads only.
- **Container images through `aqmas fj registry` (issue #18, decision `261215-142624-01`).**
  Nothing needs preparation and the schema is unchanged. 0.23.0 has no `/fj/v2/` route, so
  registry calls stop (404) and `aqmas fj registry` fails. End live registry grants first if
  they should not outlive the rollback; 0.23.0 cannot use them, but returning would. Bounds
  keep `registry_url` and the capability `registry`. 0.23.0 ignores `registry_url`, lists
  `registry` among the capabilities, and drops both when the owner saves the bounds there. A
  waiting registry request cannot be approved on 0.23.0 (unknown capability), only denied.
  Other grants and bounds are signed and stored exactly as before.
- **Linear access (issue #11, decision `261215-140000-02`).** Delete every Linear item first
  (Vault → the item → Delete), so that its grants and rules end and nothing lists it. 0.23.0
  does not know the kind: it would list the item as a signing key that cannot sign (its scheme
  `linear-key` is unknown to it; signing and SSH routes answer `not_found`), which only
  confuses. The new tables (`linear_items`, `lin_requests`) and their triggers
  (`lin_end_admission`, `lin_end_policy`, `lin_end_set`) stay and are ignored; the triggers
  write only to `lin_requests`. A Linear request waiting at the rollback can no longer be
  decided (0.23.0 has no such vault action; a challenge prepared before is refused) and lapses;
  hosts' `aqmas linear` gets 404 from the broker and stops with an error. Revoke the key in
  Linear (Settings → Account → Security & access) if it should not outlive the rollback;
  deleting the item does not revoke it at Linear.
- **"Don't ask again" (issue #23, decisions `261215-150000-01` and `261217-120000-01`).**
  Nothing the upgrade does needs undoing: no rule is ended or shortened at the upgrade (an
  earlier build of this release did that; the owner chose to keep the long rules), and stored
  policies and configurations are not rewritten. What changes while rolled back:
  - **Configuration.** 0.23.0 refuses the new `[ttl]` keys `rule_max_hours`,
    `signing_rule_per_hour` and `auto_approval_hours`: remove them from the file first. If the
    owner had reviewed a configuration with them, 0.23.0 cannot read that pin back (it does
    not know the keys, so the pin's fingerprint does not verify): it holds every SSH target
    and Cloudflare until the owner reviews the configuration in Settings (one tap), and that
    review revises every item of the configuration, which ends their grants and "don't ask
    again" rules. To avoid that, leave the keys unset on 0.24.0 if a rollback is likely.
    `owner_max_standing_hours`, `max_standing_hours` and
    `standing_indefinite` mean on 0.23.0 what they mean on this release.
  - **Key rules (SSH logins and signing).** The tables `sign_standing` and `key_standing`, the
    triggers `sign_standing_end_admission`, `_end_policy`, `_end_set`, and the columns
    `sign_requests.rule` and `sign_standing.per_hour` stay; 0.23.0 ignores them, so neither
    SSH logins nor signing are approved by a rule while rolled back (every request is a card)
    and grants they approved run to their own end. After returning, rules still within their
    time are paused until a tap on the key re-arms them, as after any restart; Revoke them on
    Approvals before the rollback if they should not come back. A purge on 0.23.0 of a key
    that has rows in these tables keeps the emptied rows as tombstones, as for item deletions
    below. A pre-release build of this release kept an SSH key's limit in
    `ssh_keys.standing_cap`; that column, where it exists, stays and is no longer read.
  - **Automatic approvals.** The table `auto_approvals` stays and 0.23.0 ignores it: while
    rolled back, Cloudflare scopes marked automatic and auto exec templates approve with **no
    time limit**, as they did on 0.23.0. Turn off the ones that must not run unattended in
    their policy before rolling back. After returning, each keeps the limit it had (a lapsed
    one stays lapsed until renewed); one turned on for the first time under 0.23.0 gets the
    full time from the first start; one turned off and on again under 0.23.0 keeps its old
    limit and may need Renew. A renewal challenge prepared before the rollback is refused
    (0.23.0 does not know the `auto_approval` object).
- **aqmas's own data tree (issue #22, decision `261215-150000-02`, [TREE.md](TREE.md)).** No
  preparation is needed for safety. The table `tree_requests` and its trigger `tree_end_host`
  (on `hosts`) stay; 0.23.0 ignores the table and the trigger writes only to it. 0.23.0 has no
  `/v2/tree…` routes: `aqmas tree` gets 404 and says the bastion does not serve the tree, so
  live read grants and "don't ask again" rules for reads stop working while rolled back;
  requests waiting at the rollback are not shown and lapse, and a challenge prepared before is
  refused (0.23.0 does not know the `tree` object). Writes already applied stay applied: they
  were ordinary changes of their own actions (`fleet_upgrade_off`, `org_policy_replace`, the
  Vault's `policy`, `standing-cap`, `ssh-key-handout`, `github-bounds`, `forgejo-bounds`,
  `window_policy`, revocations, Close all, empty services and env sets), each audited as such;
  an empty service or env set a batch created is an ordinary one on 0.23.0, deleted in the
  Vault like any other. 0.23.0 has no panel to
  end a read grant, so end the ones that must not outlive the rollback first (Hosts → Agents
  reading and changing aqmas → End); a grant left is usable again after returning, until its
  own end, and a "don't ask again" rule left is paused (as after any restart) until the owner
  approves a read with "don't ask again" again.
- **Workload grants, second increment (issue #16, decision `261215-160000-01`,
  [WORKLOADS.md](WORKLOADS.md)).** Nothing needs preparation for the rollback to start; three
  additive tables stay and are ignored by 0.23.0: `wl_automatic` and `wl_auto_grants`
  (automatic approval) and `item_tags` (project tags on Vault items). The schema version is
  unchanged and no existing table or trigger changed. What changes back:
  - **Automatic approval stops.** 0.23.0 does not read `wl_automatic`: every grant request waits
    for the owner's tap again. Grants approved automatically before the rollback are ordinary
    approved rows (passkey 0) and stay usable until they end; 0.23.0's panel lists and revokes
    them like any grant (without the "automatic" mark). Turn automatic approval off first if
    that matters for when you return: an automatic approval still on (not past its end) is in
    force again after returning, unless its launcher was revoked meanwhile (0.24.0 reads an
    automatic approval only for an active launcher).
  - **Grants longer than 8 hours** approved before the rollback run to their end (0.23.0 checks a
    grant's own end, not the limit). A ceiling approved with more than 8 hours keeps working in
    0.23.0 too (it compares a request with the ceiling); only new proposals are held to 8 hours.
  - **Organisation approvers**: 0.23.0 lets only the owner decide workload cards, and shows any
    session the whole panel and lets it revoke anything on it.
  - **Project tags** are not shown or edited, and 0.23.0 approves a launcher whatever its
    projects. 0.23.0 does not know `item_tags` when it purges a binned item: a tagged item's
    purge destroys its sealed records as always but keeps the emptied row as a tombstone (audited
    `tombstone=kept`); 0.24.0 removes an item's tags when it purges it.
  - **`aqmas workload` and the MCP tools** need `GET /v2/workloads` only for `status`, which gets
    404 on 0.23.0 (the other subcommands use 0.23.0's routes and keep working). Key files in
    `~/.config/aqmas/workload` are unaffected.

**Rolling back from 0.23.0 (Apple alerts) to 0.22.0.** By hand (decision
`261213-205557-01`): remove the `[apns]` table from the broker's configuration first, and
restart once on the new release to check it starts without it. 0.22.0 refuses a configuration
key it does not know, so a rollback that keeps `[apns]` does not start at all. The automatic
rollback right after an install is unaffected as long as `[apns]` is added only after the new
release runs. The tables `apple_devices` and `apple_sent` stay and are ignored; the schema
version is unchanged. Apple alerts stop; the web console, Web Push and ntfy are unchanged.
Revoke the provider key at Apple if it should not outlive the rollback.

**Rolling back from 0.23.0 (item deletion requests) to 0.22.0** (decision
`261213-210811-01`). Nothing needs preparation. The table `item_deletions` and its triggers
(`item_del_end_set`, `item_del_end_admission`) stay: 0.22.0 never reads the table, and the
triggers only mark a waiting request `expired` when its item or the host's admission changes.
A request waiting at the rollback can no longer be decided (0.22.0 has no such vault action;
a challenge prepared before is refused) and nothing is deleted; the host's `aqmas item delete`
stops with an error. An item deleted on request is an ordinary item in the bin: restore and
purge work as for any other. A purge on 0.22.0 of an item that a deletion request names (for
30 days after the request ended) destroys its sealed records and bucket as usual but keeps
the emptied, archived row as a tombstone, because 0.22.0's purge does not know the table that
still names it (its audit row says `tombstone=kept`).

**Rolling back from 0.23.0 (workload grants) to 0.22.0.** By hand (decision
`261213-235700-01`, [WORKLOADS.md](WORKLOADS.md)). The tables `wl_principals`, `wl_workloads`,
`wl_grants` and `wl_nonces` and the triggers `wl_end_host` (on `hosts`) and `wl_end_admission`
(on `org_hosts`) stay. 0.22.0 ignores the tables; the triggers write only to them, so revoking a
host or changing an admission on 0.22.0 still ends the workloads and grants it covers, and
nothing else is stored differently. 0.22.0 has no `/v2/workload…` routes: a launcher gets 404,
and so does a resource service's check, which `workload.Checker` treats as no decision: every
request is refused while rolled back (fails closed). Proposals and grant requests waiting at the
rollback are not shown and lapse. 0.22.0 has no Workloads panel, so a live grant cannot be
revoked there: revoke the grants, workloads or launchers that must not outlive the rollback
first; anything left is usable again after returning, until its own end.

**Rolling back from 0.22.0 to 0.21.0.** By hand: delete any Forgejo item first (Vault →
the item → Delete). An older broker does not know the kind: it would list the item as a
signing key that cannot sign (its scheme is unknown to it), which only confuses. Forgejo grants and issue requests end
with the item. The new tables (`forgejo_items`, `fj_requests`, `fj_issues`, `owner_notes`) stay
and are ignored; reasons typed for refusals are no longer shown to agents. Nothing else
needs preparation.

**Rolling back from 0.21.0 to an earlier release.** By hand (decision `261210-190000-01`):
if "Who may ask for root" is set to any host admitted to Personal, set it back to a list (or
nobody) first. An older broker reads that file as empty (nobody may ask for root: safe), but
an older runner does not know the form and leaves the admin principals line without an
address list until the task runs again. A root session approved once and not confirmed is
left waiting by an older broker (its first approval row is ignored); approve it again. The
table `bastion_first_approvals` and `/etc/aqmas/installed-by` stay and are ignored.

**Rolling back from 0.20.0 to 0.19.0.** Nothing new is stored and the schema is unchanged:
0.20.0 changes the approval page (the waiting list oldest first, approvals ready on the card,
the notifications offer) and adds one signed form, an enrolment approval that also admits the
host (decision `261210-160000-01`), which exists only as a challenge until it is applied. A
rollback needs no preparation: a challenge prepared by 0.20.0 expires unused, and a host that
joined and was admitted is an ordinary admitted host to 0.19.0. The browser's
`aqmas.push.offered` flag stays and is ignored.

**Rolling back from 0.19.0 to an earlier release.** The automatic rollback right after an
install is unaffected. By hand (decision `261208-130000-01`):

- **File entries:** a set holding one cannot be delivered or edited by 0.18.0: its file records
  are sealed under role `env-file`, which 0.18.0 opens as an ordinary value and fails
  (authentication), so it refuses the release; nothing is ever delivered wrongly. Remove the
  file keys (or the set) first if the rest of the set must keep working after a rollback. Do not edit
  such a set on 0.18.0 (a Vault merge or rename there rewrites the records without their file
  names, and the files then open on neither version).
- **Releases of some keys only:** the new columns `env_releases.only`/`files` and
  `env_standing.only` are ignored by 0.18.0, which would deliver a release approved for some
  keys **in full** when it is collected and treat a "don't ask again" rule made for some keys
  as one for the whole set. Before rolling back, let releases made with `--only` be collected
  or expire (ten minutes pending, their TTL once approved) and revoke every "don't ask again"
  rule made from such an approval (Approvals → don't ask again).

**Vault tables (web form, reveal policy, signers):** additive tables and triggers created on a
sealed start (`signer_keys`, `org_vault`, `sign_requests`), with no schema-version change. A
previous binary ignores them. A signer set is stored as an application set at revision 0 with no
env revision, so a previous binary sees an empty env set: nothing to request, deliver or check
in its recovery inventory. Its key record uses a seal role the previous binary does not open. Reveal-policy rows and
signing grants are simply not consulted by a previous binary, which has no reveal or signing
route.

**Sealed format:** activating schema 8 is a supervised import, never an
on-start migration. The root seal-required config and active manifest must
agree; pre-seal binaries are not valid rollback candidates. A compatible
update or rollback starts locked. Health is process/database readiness, not
permission to issue. Use a distinct owner unlock after reconnecting. See
[the operator procedure](SEAL-OPERATIONS.md).
