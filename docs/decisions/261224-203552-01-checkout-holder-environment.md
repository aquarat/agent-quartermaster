# The checkout holder starts with six variables, not with the caller's environment

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of an independent review of the CLI
- Status: accepted, not yet released
- Changes: `docs/API.md` ("Env sets", `aqmas checkout`)

`aqmas checkout` (of one set or several, and `checkout-shell --files`) starts a detached
holder, the hidden command `aqmas _env-holder`, that removes the files when the grant ends.
It was started with the whole environment of the command that ran the checkout and lives as
long as the checkout, up to `--ttl indefinite`. Whatever was exported in that shell stayed
readable in the holder (`/proc/PID/environ` for the same user, a core dump) for that long:
the values of an earlier `eval "$(aqmas checkout-shell ...)"` among it, also after
`checkin-shell` had unset them and after the shell had ended. The documents say that exports
cannot be taken back from a shell's children; they did not say that aqmas itself kept a
detached copy.

The holder is now started with `HOME`, `USER`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`,
`AQMAS_CONFIG_DIR` and `AQMAS_CACHE_DIR`, each only when set, and nothing else. These are
what `DefaultPaths` and `ramRoot` read to find the configuration, the cache and the RAM
directory, plus the two a Go program reads for the user's home and name. The holder makes
no request that carries the requester's context and starts no program, so it needs nothing
of the rest (no `PATH`, no proxy or TLS variables: the broker is reached without a proxy and
verified against the pinned CA).

**Not exercised in unit tests.** No unit test starts a real holder (the test binary is not
`aqmas`); the list is tested as a function, and the release's interop run starts real
holders through `aqmas checkout`.

**Test.** `TestHolderEnvironment`.
