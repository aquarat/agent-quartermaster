# The SSH CA is read before a certificate is requested; no certificate is kept unchecked

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a note of an independent review of the CLI
- Status: accepted, not yet released
- Changes: `docs/API.md` section 1 ("GET /v1/ssh-ca")

`docs/API.md` says "The CLI checks every new grant's certificate signature against" the key
`GET /v1/ssh-ca` publishes. The code fetched that key after the approval and, when the fetch
failed for any reason, printed a warning and saved the certificate without the check
(`aqmas ssh`, `aqmas cert`, the bastion's inspect and root sessions). `aqmas exec` already
did it the strict way: key first, and no request without it.

There is no known way to exploit the gap (certificate and CA key come from the same pinned
server within a minute), so the choice was between making the code do what the sentence
says and correcting the sentence. The code now does what it says:

- `sshCA` returns an error when the key cannot be fetched or read (it used to return
  nothing and warn); the error keeps its cause, so an unreachable server is still exit 5.
- `EnsureSSHCert`, `EnsureBastionInspect` and `BastionRoot` call it **before** they make
  their request. Asking afterwards and failing then would throw away an approval (for a
  root session on the bastion, two taps on a red card) because of one failed GET.
- `storeGrant` refuses to store a certificate without a CA key to check it against.

A cached certificate is reused without asking for the key again: it was checked when it was
stored.

**Mixed versions.** `GET /v1/ssh-ca` is a route of the first API version with the admission
rule of `GET /v1/ssh-target` and of the bastion routes, which these flows have to pass
first, and it answers the public key whether or not the CA's bucket is open. So a broker
that lets the flow get as far as its request also answers it. The GET goes out before the
request instead of after it.

**Test.** `TestSSHCAUnavailable`; `TestSSHWrongCASigner` as before.
