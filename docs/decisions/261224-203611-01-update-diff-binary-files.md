# The update card shows the change of every file git treats as binary, except images

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a review of the update card; points 2 and 4 are
  choices the owner may want to make differently and await the owner's confirmation
- Status: built, not released
- Changes: `docs/UPDATES.md` "Approval, install and recovery", `docs/API.md` (`GET
  /api/ui/updates`)

**What was wrong.** The card's diff is the owner's review of a release, and the release
carries scripts that root runs (the installer, the toolchain installer, the host-trust
installer). The broker computed the diff with `git diff --stat` and `--patch`. Git decides by
content whether a file is binary: one NUL byte among its first 8000 is enough. For such a file
the patch says only "Binary files a/… and b/… differ", inside a collapsed block, and the stat
says `Bin 21 -> 38 bytes`, while a shell runs the file all the same. UPDATES.md promised that
only binary files are "listed, not inlined".

1. **The change of a file git treats as binary is in the diff as text.** The broker asks git
   which changed files it treats as binary (`--numstat -z`), and for those which side is binary
   (each commit against the empty tree). It then takes their patch with `--text` and puts it
   ahead of the patch of the other files, each file once. Every line is escaped as before, so
   a NUL byte reads `\x00`.
2. **Images stay out, by name.** A file named `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp` or
   `.ico` that is text in neither release keeps git's one line and its sizes in the stat.
   Why not `--text` for everything: the repository's screenshots are about 400 KiB each, and a
   release that renews a few would exceed the 4 MiB patch limit and could not be approved from
   the card at all. What this accepts: the content of a file with an image's name is not
   reviewed on the card. Something would have to run it, and the line that does (an embed
   directive, a Makefile rule, a workflow step) is text and is in the diff. An image name on a
   file that is or was text does not qualify: that file is shown.
3. **The card names them outside the collapsed blocks.** New field `binary` in `GET
   /api/ui/updates`: path, what the file was and is (`text`, `binary`, `absent`), and whether
   its change is shown. The page lists files that changed between text and binary in a
   warning above the stat and opens their part of the diff; other non-image binary files are
   listed below that; images are counted. A client that does not know the field still gets
   the content in `diff`, without the warning.
4. **Shown, not refused.** A release with such a file can still be approved: the owner now
   sees the change, first and marked. The alternative is to refuse to offer a release in
   which a file changes between text and binary (no real file does that), which would leave
   a manual upgrade as the only way to install such a release; the owner may prefer it.
5. **Limits fail closed.** The two parts of the patch together stay under the 4 MiB limit, and
   more than 100 files git treats as binary block the candidate ("cannot display complete
   diff"), as an oversized patch always did.

**Not changed.** The stat is git's own, so a shown file still reads `Bin … bytes` there. The
signed `update` text is unchanged: it binds versions, commits and digests, not the diff. A NUL
byte after a file's first 8000 bytes never made git treat it as binary; such a line was and
is shown with its escape.

**Tests.** `TestReleaseDiffShowsFilesGitTakesForBinary`, `TestReleaseDiffLimits`,
`TestUpdateDiscoveryGitHubOnly` (a release whose script gains a NUL byte, through discovery
and the API), and `updatecard.dom.test.ts` for the page.
