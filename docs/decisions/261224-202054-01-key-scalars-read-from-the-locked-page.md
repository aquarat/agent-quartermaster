# Scope, bucket and wrapping keys are used from their locked page; the documents say what a wipe does not reach

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review. Two points,
  marked below, await the owner's confirmation
- Status: built, not released
- Changes: `docs/BUCKETS.md` §1 (row "Memory dump / brief root while running") and §5 ("What a
  wipe reaches"), `docs/SEALED.md` ("Memory on the bastion", Appendix A),
  `docs/SEAL-OPERATIONS.md` ("Restart alert and memory"), `docs/BASTION-ACCESS.md` §4 rule 5

**The problem.** A scope key, a bucket key and a KEK live in a `seal.Key`: one locked page
(`mlock`, `MADV_DONTDUMP`) that `Destroy` wipes at the end of the tap, when the last hold goes
and at Close all. But every use of a P-256 scalar went through `crypto/ecdh`, whose
`NewPrivateKey` keeps two clones of the scalar on the ordinary heap, generating a key pair
left one more, and every wrap or unwrap under a KEK left a copy of the KEK in the
XChaCha20-Poly1305 object. Nothing wiped those copies and no garbage collection removes
them: they stay until the allocator happens to reuse the memory. Measured by scanning the
process's memory in a test: one unwrap check and two opens left six copies of the scalar
outside its page, three wraps and unwraps six copies of the KEK, all still there after
`Destroy` and two collections. With a copy of the database one such copy opens the whole
scope, including values stored later, until the scope is rekeyed. The documents said "Scope
keys live only for the length of a tap" and "Scope keys and KEKs are wiped at the end of the
tap".

**What.**

1. **The curve is handed the page.** `crypto/elliptic`'s P-256 takes a scalar as a byte slice
   and passes a 32-byte one unchanged to the constant-time code `crypto/ecdh` itself uses.
   The public point of a key (`Key.Public`, `Matches`) and the one multiplication of an HPKE
   decapsulation read the scalar from its page that way. HPKE stays the standard library's:
   `crypto/hpke` accepts any `ecdh.KeyExchanger`, so only the Diffie-Hellman step is
   supplied (the x coordinate of scalar × peer point, the peer validated by `crypto/ecdh`),
   and the KEM, the key schedule and the AEAD are unchanged. The check `0 < d < n` that
   `crypto/ecdh` made on every private key is made here, in constant time; a scalar outside
   the range is refused as before.
2. **A key pair is generated in the page.** `NewKeyPair` draws 32 uniform bytes into the
   page and draws again unless `0 < d < n` (what `crypto/ecdh` does, without its copies).
3. **The cipher object's copy of a key is cleared after its one use** (`wipeCipher`). The
   object is private to `golang.org/x/crypto`; it is cleared through `reflect` and `unsafe`
   only when it has the shape it has today (a pointer to a struct of one byte array).
   Another shape is left alone, and a test fails.
4. **No format changes.** Wraps, records, context strings and derivations are byte for byte
   what they were; the shared vectors and the migration of a store sealed by v0.4.1 pass
   unchanged.

After this a scan finds no copy of a scope key, a bucket key or a KEK outside its page at
the points checked: after generating, wrapping, unwrapping, opening and wiping.

**Why a deprecated interface.** No dependency may be added (`filippo.io/nistec` is the same
code as a module), the standard library's own copy is internal, and `crypto/ecdh` has no way
to use a private key without cloning it. `crypto/elliptic`'s `ScalarMult` is deprecated
because it is easy to misuse: it panics on a point that is not on the curve, generic curves
are not constant time, and `big.Int` values are not. Here the point is validated by
`crypto/ecdh` before the call, P-256 is the assembly or constant-time implementation, and
the `big.Int`s hold public coordinates and one shared secret (cleared). The interface is
covered by the Go 1 compatibility promise.

**What is still not wiped.** The Go runtime and its libraries allocate while they work, and
the broker has no handle on those allocations:

- the values `crypto/hpke` derives for one message (shared secret, key, nonce, the AES key
  schedule), for every bucket wrap, record and tap packet opened. Measured: one copy of the
  message's shared secret per open, still present after two collections;
- a key in another representation on the goroutine's stack during a multiplication or a
  decryption (the limbs of a scalar, the XChaCha20 subkey of one wrap), until later calls
  overwrite the frames;
- a tap's packet as received and the single-use transport key it was sealed to (released,
  not wiped), and the same for a Vault upload;
- decrypted values where they become Go strings or parsed keys (already listed in §1).

With the database, such left-overs open what they opened: those of a bucket wrap give that
bucket's key again, and a packet with its transport key gives that tap's KEKs. So the
precise statement is not "the buckets open at that instant" but "those, plus what the
libraries left behind from opens since the last restart, as far as that memory has not been
reused". The documents now say this, say that Close all and the close before a root session
wipe what the broker holds and do not empty the process, and give the response to a
suspected memory read: restart, rekey the scopes used since the previous start, rotate what
was open.

**Considered and not done.**

- **The runtime's secret mode** (`runtime/secret`, `GOEXPERIMENT=runtimesecret`). `secret.Do`
  erases the stack and registers a function used and, at the next collection, every heap
  allocation it made. Tried in a scratch build: with the opens inside `secret.Do` the HPKE
  left-overs of three opens were gone after a collection (no copy found, against one per
  open without it). It is an experiment in Go 1.27, outside the compatibility promise, for
  linux/amd64 and linux/arm64 only, and adopting it changes how releases are built.
  **Awaits the owner:** it is the one measure found that would make "only what is open at
  that instant" true for the heap; the change would be the build setting and a `secret.Do`
  around the key operations in `internal/server/seal`.
- **Locked pages for transport keys** (a tap's recipient key, a Vault upload's). They would
  not remove what HPKE derives from them, and each pending ceremony would hold a locked page
  against `LimitMEMLOCK` (128 pages of 16 KiB in the shipped 2 MiB).
- **An HPKE or a curve of our own** with buffers we could wipe: not in the sealed store.
- **The root-session card** still reads "Close all open buckets before the certificate is
  issued". Its wording is fixed and selected by signed text, so it is unchanged; what the
  close does and does not do is in `docs/BASTION-ACCESS.md`. **Awaits the owner:** whether
  the card should say it too.

**Tests.** `TestKeyAgreementReadsTheLockedPage` (every multiplication by a key is handed the
key's page, counted over an unwrap and two opens), `TestKeyPairAgreesWithECDH` (the range
check, generated keys, the shared secret and an HPKE open against `crypto/ecdh` and
`crypto/hpke`), `TestCipherKeyIsWiped` (the object's key is zero after the wipe, and the
wipe comes after the use). These assert what the code controls. They cannot see a copy made
inside a library: when the Go toolchain or `golang.org/x/crypto` changes, scan the process's
memory for the keys again (`/proc/self/mem`, as the review did).
