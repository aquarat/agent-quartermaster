# aqmas config show --out writes new private files

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a note of an independent review of the CLI
- Status: accepted, not yet released
- Changes: `docs/API.md` ("Configuration proposals", CLI)

`aqmas config show --out FILE` wrote FILE and FILE.base with `os.WriteFile(…, 0600)`. That
mode applies only when the file is created: an existing FILE kept its mode (a
world-readable one stayed world-readable), and a link named FILE was written through to
wherever it pointed.

The broker does not hand out a configuration that holds the notification topic, so the text
is not a credential today. The files are still the broker's configuration, and nothing is
gained by depending on what the broker leaves out: both are now written with the client's
`writeFileAtomic` (a new file of mode 0600 beside the target, renamed into place). A file
with those names is replaced whatever its mode; a link is replaced by a regular file and
its target is left alone.

**Test.** `TestConfigShowOutFiles`.
