# Checkout files: bare by default, single-quoted with `--quote`, the rest needs `aqmas run`

- Date: 2026-12-01
- Decided by: a contributor (AI agent), from Forgejo issue #6 (filed by an agent on another host)
- Status: built on branch `env-deliverability`, not released (documented as 0.15.0)
- Replaces: "File values must be portable literal tokens" (API.md, `envset.FileBytes`): the
  bare subset stays the default; `--quote` is added.

**The problem.** `aqmas set check` advises single quotes for a value a bare dotenv value
cannot hold, and the import accepts `NAME='literal'`. `aqmas checkout --file` then wrote only
the "portable literal subset" (`[A-Za-z0-9_./:@%+,=-]`) and refused anything else, after the
owner had approved and the values had been collected: a wasted tap, and a format the import
accepted that the writer would not produce.

**Why the subset existed.** ORGANISATIONS.md ("File-only tool"): restrict file mode to a
documented literal dotenv subset that the selected tool can read without expansion, and
refuse values it cannot round-trip safely. The design names no reader. Readers disagree, so
the bare subset was the one form all of them read alike.

**What the readers do with `NAME='value'`** (tried on 2026-12-01 with Node `dotenv` 16.6.1 and
17.4.2, Bun 1.4.4 `--env-file`, systemd 259 `EnvironmentFile=`, `bash` `set -a; .`, docker
compose v5.8.1 `env_file`, `python-dotenv` (current, in a container) and docker 29.10.1
`docker run --env-file`; Ruby's `dotenv` from its documentation only, not run here):

- `docker run --env-file` does not parse quotes: the value becomes `'value'`, quotes included.
  This is the one reader the default must not break silently, because agents use it often.
- Every other reader takes a single-quoted value literally when it holds no `'`, no `\`, no
  `$`, no line break and no control character other than tab: spaces (also leading and
  trailing), `#`, `"`, backticks, `;&|<>(){}[]*?!~^`, `=`, non-ASCII text.
- `$` is expanded even inside single quotes by Bun and `python-dotenv` (its default
  `interpolate=True`); Next.js and Vite add `dotenv-expand` to Node's.
- A backslash: `python-dotenv` decodes `\\` to `\`; a trailing backslash swallows the closing
  quote in Bun, `python-dotenv` and docker compose.
- A line break inside quotes: docker compose refuses the file; Node's `dotenv` before 15 reads
  one line. A carriage return is turned into a line break by Node's and Ruby's `dotenv`;
  systemd refuses control characters.

**Decision.**

1. Three classes per value (`envset.FileClass`): `bare` (the old subset, written
   `NAME=value`), `quote` (anything else without `'`, `\`, `$`, a line break or a control
   character other than tab, written `NAME='value'`) and `process` (no file form).
2. **Quoting is opt-in: `aqmas checkout --file .env --quote`.** Without it a set holding a
   `quote` value is refused, with a message that names the keys, says which readers take the
   quoted form and that `docker run --env-file` does not. The promise "every reader reads the
   file alike" stays true for the default file, and `--quote` is a statement by the agent
   that its reader parses dotenv quotes. Writing quotes by default (the issue's first
   suggestion) was rejected: a `docker run --env-file` user would get credentials with
   quotes in them and no error.
3. With `--quote`, only the values that need it are quoted; bare values stay bare.
4. `process` values (PEM keys, JSON, passwords with `$` or `\`) need `aqmas run` or
   `aqmas checkout-shell` (which quotes for Bash and delivers every value). Multi-line values
   stay out of files deliberately: the readers that take them inside quotes are not all of
   them (docker compose, older Node `dotenv`).
5. Import, check and writer agree: `envset.FileNotes` (what `set check` and `set import` print)
   and `FileBytes` share `FileClass`; a test writes every class and reads it back with the
   import parser (`ParseFile`), which returns the same entries.
6. "Never tell the user to source the file" stands: a shell reads the quoted form correctly,
   but the docs name dotenv readers, not shells.

**Consequences.** An agent learns before the tap whether it needs `--quote` or `aqmas run`
(decision `261201-234500-02`). A set with a value that needs quotes costs one more flag, not a
wasted approval. Revisit if a common reader turns out to differ on the `quote` class.
