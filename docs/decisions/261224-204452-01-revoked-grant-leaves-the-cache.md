# A cached SSH grant the server reports as revoked is removed from the cache

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a note of an independent review of the CLI
- Status: accepted, not yet released
- Changes: `docs/DESIGN.md` ("Cached certificates after revoke"), `docs/API.md` section 3

Before it reuses a cached certificate the CLI asks the server whether the grant's request is
still approved. When the answer was "revoked" it asked for a new grant and left the old
directory (private key, certificate, known_hosts) where it was; that directory went away
only when a later grant for the same target was stored and the old certificate had expired.
A grant that was revoked and never replaced kept its key on the host until then.

The CLI now removes the grant's directory, and the `current` link when it points there, the
moment the server reports the grant as anything but approved (`aqmas ssh`, `aqmas cert`, the
bastion's inspect session; under the target directory's lock, which both callers hold).

This changes nothing about what revocation can do: a certificate works until it expires
wherever a copy exists, and a hostile process on the host could have copied the files.
`docs/DESIGN.md` says so and still does.

**Not done.** Expired certificates of targets that are never asked for again stay in the
cache (with the `~/.cache/aqmas` fallback, on disk) until something asks for the target; a
sweep from `aqmas status` was suggested. It would need a non-blocking variant of the
directory lock (a status command must not wait behind a request that is waiting for the
owner) and rules for removing a target's directory; an expired certificate's key is of no
use to anyone, so this was left.

**Test.** `TestSSHRevokedGrantRemoved`.
