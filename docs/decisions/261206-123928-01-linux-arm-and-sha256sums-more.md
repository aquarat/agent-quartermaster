# A 32-bit ARM Linux CLI, listed in a third checksum file that tolerates new builds

- Date: 2026-12-06
- Decided by: an AI agent (`linux-arm` workstream) at the owner's request ("allow 32 bit arm
  linux as a build target for older ssh targets")
- Status: built (0.18.0)

1. **The build.** Releases from 0.18.0 carry `aqmas-linux-arm`, the CLI (not aqmasd) built with
   `GOOS=linux GOARCH=arm GOARM=6`: hard-float, so it runs on ARMv6 (Raspberry Pi Zero and 1)
   and every later 32-bit ARM, including ARMv7 boards such as older photo frames. `GOARM` is
   named in the Makefile because its default depends on the build host, and the release must be
   reproducible on GitHub's AMD64 runner and the second builder's ARM64 one alike. The name is
   `"aqmas-" + GOOS + "-" + GOARCH`, which `aqmas upgrade` already computes, so the exec helper,
   `aqmas upgrade` and the fleet timer need no platform code of their own.
2. **Not in `SHA256SUMS`, not in `SHA256SUMS.extra`.** Brokers 0.9.0 to 0.9.2 refuse any line
   in `SHA256SUMS` other than its four names; every broker up to 0.17.1 (`ParseExtra`) refuses
   any name in `SHA256SUMS.extra` other than `aqmas-darwin-amd64`. A line in either would stop
   those bastions from discovering and installing 0.18.0.
3. **A third file, `SHA256SUMS.more`, and the last one.** Same format. Unlike the other two, a
   reader records the names it knows (in 0.18.0: `aqmas-linux-arm`) and skips other well-formed
   names, so the next build is one more line there and needs no fourth file. Well-formed is
   strict: `<64 lowercase hex>  <name>`, the name matching `^aqmasd?-[a-z0-9]+-[a-z0-9]+(\.exe)?$`
   (at most 64 characters) and not a `SHA256SUMS` or `SHA256SUMS.extra` name, no name twice, at
   least one line. Anything else refuses the whole file, as does a known name with a bad
   digest. The pattern admits a future broker build (`aqmasd-…`) and a Windows one (`.exe`) so
   that neither needs another file.
4. **Required from 0.18.0 (`MoreSince`, `NeedsMore`)**, as `SHA256SUMS.extra` is from 0.9.3: a
   source that leaves it out of a release ≥ 0.18.0 is refused rather than read as "no more
   builds". Every configured source must publish the same entries, all of them (unknown names
   included, since a forged unknown line is still a disagreement), or none.
5. **The record.** `latest.json` gains `more`, the known builds' digests; older readers ignore
   it. A record may hold names its reader does not know (written by a newer bastion): it is
   still valid, and those names are not used. `Hash(asset)` reads `more` for a known build.
   A record without `more` (made before 0.18.0, or by an installer that did not know the file)
   stays valid.
6. **Completeness is not required.** A file that does not list a known build is accepted; the
   build then simply has no verified digest, and a CLI on that platform refuses to upgrade
   ("no verified record"). This fails closed and lets a later release drop a build without
   breaking older readers.
7. **The installer** (`updater.sh`, check-assets) copies and checks the known builds whose
   digests the metadata carries, compares each with its line in the rebuilt tree's own
   `SHA256SUMS.more` (exactly one line, the approved digest), refuses a rebuilt tree that lists
   a known build the metadata has no digest for, and skips unknown lines. The bastion's cache
   gets a `SHA256SUMS.more` of the known builds only.
8. **The CLI's own check.** A 32-bit ARM CLI compares its own line of GitHub's
   `SHA256SUMS.more` with the bastion's `more`, as a macOS x86-64 CLI compares `extra`. It does
   not compare other lines: the bastion records only the builds it knows.
9. **Not in the owner's update approval**, like `aqmas-darwin-amd64`: the approval text names the
   four `SHA256SUMS` digests and changing it would change the signed canonical form. The new
   build is covered by the source comparison and the bastion's rebuild.
10. **Upgrade path.** A 0.17.1 bastion never fetches `SHA256SUMS.more`; its installer checks the
    files it knows and ignores the new binary and file, so it upgrades to 0.18.0 as before. Its
    record of 0.18.0 has no `more` (0.17.1's installer made it), so until the bastion's next
    update the Help page checks the ARM build against the published `SHA256SUMS.more` and says
    so, and an ARM CLI's `aqmas upgrade` says the bastion has no record of it yet.
11. **Install.** The Help page's command maps `uname -sm` `Linux/armv6l`, `Linux/armv7l` and
    `Linux/armv8l` (a 64-bit CPU running a 32-bit system) to `aqmas-linux-arm`. A 64-bit kernel
    with a 32-bit userland reports `aarch64` and gets `aqmas-linux-arm64`, a static binary that
    runs there too. `aqmas autoupgrade enable` needs systemd; a target without it (Alpine's
    OpenRC) upgrades by hand.

**Review fixes (same day, an independent review of the branch).** The name pattern and the
4096-byte cap of `SHA256SUMS.more` can never be widened (every reader refuses a file outside
them), so the pattern is now any plain file name (`[A-Za-z0-9][A-Za-z0-9._+-]{0,127}`: variants,
signatures and SBOMs fit), and a record's `more` is checked for the builds this version knows
only; other names are neither checked nor used. `make vet` also vets the CLI's packages for
32-bit ARM. The Help page says the install command needs curl (busybox systems: `apk add
curl`).
