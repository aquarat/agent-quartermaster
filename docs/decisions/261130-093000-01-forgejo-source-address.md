# Certificates for Forgejo: patch the server, and add a per-target opt-out

- Date: 2026-11-30
- Decided by: the owner ("both")
- Status: server patch done outside this repo; aqmas option built on a branch, not released

Stock Forgejo (built-in SSH server) refuses every certificate that carries the `source-address`
critical option: it calls `CertChecker.CheckCert` with no `SupportedCriticalOptions`, and every
aqmas certificate is bound to the requesting host's address. Two fixes, both chosen:

1. Patch Forgejo to accept `source-address` and enforce it against the client address (the
   owner's deployment runs that build).
2. A per-target `source_address = false` in aqmas for SSH servers that cannot be patched: the
   certificate then carries no address binding, the card says so, TTL at most one hour, and such
   targets are treated as high risk (a tap per certificate).

Why: keep certificates bound to the host wherever the server can enforce it, and still support
servers that cannot.

Known limit: on a broker that has cut over to organisations, a changed target makes the
configuration fingerprint differ and the broker refuses to start; see
`261130-103833-03-config-change-review.md`.
