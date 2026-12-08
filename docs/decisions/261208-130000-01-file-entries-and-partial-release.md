# File entries in env sets, and releasing only some keys of a set

- Date: 2026-12-08
- Decided by: the owner (Forgejo issue #9; "file entries in sets", 64 KiB per file and 256 KiB
  per set, release as 0.19.0, chosen from the options offered); the design is an AI agent's
  (`files` workstream)
- Status: built on branch `files`, for 0.19.0
- Builds on: the env-set record format (docs/SEALED.md §3.2), checkout files (docs/API.md
  "Checkout files"), the Vault reveal (docs/API.md "Vault: web form, reveal…")

**What.** An env set entry can be a *file*: exact bytes (binary too), with a file name. Tools
that take paths (`curl --cert`, `heroku certs:add cert.pem cert.key`, a kubeconfig, a
service-account JSON) get a RAM-backed file, mode 600, that is removed at check-in, at expiry or
when the command ends. Any release can name the keys it wants (`--only NAME[,NAME]`): only those
are released, and the owner's card says so. The Vault page stores a file from the browser and,
after a passkey tap, downloads it back byte for byte.

1. **A file is an entry, not a new item kind.** Certificate and key pairs live in one set; one
   bucket, one approval card, the same standing rules, revisions, proposals and bin. A set may
   mix text values and files.
2. **The file name and the fact that it is a file are sealed.** A file entry is sealed under its
   own record role, `env-file`, whose context fields are the set, the entry ID, the name and the
   file name. A database edit cannot turn a file into an environment value, change its file
   name, or swap it with a text entry: it no longer opens. A broker older than 0.19.0 cannot
   open a file record and refuses the release (fails closed).
3. **Limits.** A file holds 1 byte to 64 KiB of any bytes. File names match
   `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, are not `.` or `..`, and are unique within the set
   (they are written into one directory). Text values keep their limits (8192 bytes of UTF-8
   without NUL, 24 KiB of names and text values together); the set holds at most 256 KiB in all
   and at most 64 keys. Uploads, proposals and the Vault form accept bodies up to 512 KiB to
   carry that.
4. **Wire form.** JSON carries a file entry as `{"name","file","data"}` with the bytes in
   standard base64 and no `value`; a text entry is unchanged (`{"name","value"}`). An edit's
   commitment (`aqmas-env-edit-v1`) adds, for a file entry only, a field `"\x00file"` and the
   file name between the name and the bytes; text values cannot contain NUL, so the encoding
   stays unambiguous and every existing commitment is unchanged. An older broker ignores the
   new fields, computes another commitment and refuses the upload.
5. **Files are only delivered as files, and only to a client that asks.** A release that would
   include a file entry must be requested with `files: true` (`--files`); otherwise the broker
   refuses before the owner is asked (`needs_files`), naming the file entries and suggesting
   `--files` or `--only`. An older CLI never sends the flag, so it can never receive a file as
   an empty or binary environment value. Delivery:
   - `aqmas run PATH --files -- CMD`: each file is written to a private RAM directory and its
     variable holds the path; the command runs as a child (not `exec`), and the directory is
     removed when it ends, when the grant ends, or by `aqmas reap-checkouts` after a crash.
   - `aqmas checkout PATH --files` (and `checkout-shell`): the files sit beside the checkout's
     `.env` in its RAM grant directory; the `.env` (or the shell exports) carries the paths;
     the holder removes them at check-in or expiry like the `.env` today.
   - `aqmas get PATH [--only NAME]` of a file writes its bytes exactly, with no newline added.
   Multi-set releases refuse a set holding file entries for now (release it on its own).
6. **`--only` is part of what the owner signs.** The release record gains `only` (sorted, every
   name in the revision, at least one) and `files` (the released names that are files). Both are
   absent when not used, so an ordinary release signs the same text as before. The broker
   delivers exactly the names in `only`; the CLI checks that it received exactly those. A
   standing ("don't ask again") rule remembers its `only`; a later request matches it only if it
   asks for a subset of what the rule released. A page older than 0.19.0 refuses a card with
   the new keys (it checks the exact key list), so nothing is approved unseen.
7. **`aqmas get` of one key.** `get PATH --only NAME` releases one key of any set, under the
   same organisation policy that already allows `get` for a secret.
8. **Vault page.** The editor's "Add file" stores a file chosen in the browser (name, file name,
   size shown; the bytes go in the sealed packet). Entries list a file's file name and size.
   Reveal of a file entry offers "Download" (a Blob, never shown as text) instead of the text box.

**Not done (yet).** Group releases with files or `--only`; dotenv import of files; editing a
file's file name in place (store it again under the new file name).
