# Exec classification: interpreters, shells and editors under their packaged names

- Date: 2026-12-24
- Decided by: a contributor (AI agent), on a finding of an independent security review
- Status: built on branch `fix/exec-risk`; awaiting review
- Builds on: `261130-140158-01-exec-command-positions.md`
- Changes: `docs/EXEC.md` §5

The broker classifies the name a request asks for; the exec helper adds the name the program
resolves to. A request that names the resolved file directly passed both when that name was
not listed, and distributions install shells, interpreters and editors under more names than
the plain one: `vim.basic` and `vim.tiny` (what `vi` points at on Debian), `emacs-nox`,
`emacs-29.1`, `bash-static`, `zsh-5.9`, `busybox.static`, `python3.11-dbg`,
`perl5.36-x86_64-linux-gnu`.

**Decided.** As data in `classify.json`, so that the page classifies the same way without new
code: three more `interpreter_patterns` (a version after a shell's, awk's, sed's, emacs's,
expect's or gdb's name, with or without a dash; a build suffix `basic`, `tiny`, `nox`, `gtk`,
`gtk3`, `athena`, `lucid`, `motif`, `static`, `dbg`, `debug`, `minimal` after `.` or `-`; a
GNU or musl target triplet after a versioned interpreter), and the names `hush`, `sash`,
`git-shell`, `micropython`, `qjs`, `java`, `original-awk`, `goawk`, `rnano`, the pagers
`zless`, `zmore`, `bzless`, `bzmore`, `xzless`, `xzmore`, `lzless`, `lzmore`, `zstdless`,
`ftp`, `lftp`, `gnuplot`, `octave`, `octave-cli`, `swipl`. The patterns name the programs
they extend (no generic "any program with a suffix"), so `sha256sum`, `dashboard` and
`ed25519` stay what they are. The analysis strips the same build suffixes before its own
rules, so `bash-static -c SCRIPT` has its script read.

`java` is new as an interpreter: `java -version` on a target now costs a tap.

**Still a false negative**: an interpreter under a name of the site's own choosing that is
not a symbolic link (EXEC.md §9).

**Tests.** `internal/cmdcheck` `TestPackagedProgramNames`; the shared vectors
(`test/vectors/execflags.json`).
