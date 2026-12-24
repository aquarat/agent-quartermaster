# GitHub: a push's detail is read as GitHub will read it, and says when it is not whole

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0; reading
  a gzip-coded push instead of refusing it awaits the owner's confirmation
- Status: accepted
- Changes: `docs/GITHUB.md` §3.4

The audit row and the notice of a push carry its ref updates, read from the start of the body
(`PushDetail`). Two ways the detail could be emptied or cut without a sign:

- A push is exempt from "no content coding beside a body the decision reads" (decision
  `261223-160000-01`: the coding is git's own, and the header is forwarded). The detail was
  read from the bytes as sent, so a gzip-coded body gave no ref update at all, and the push was
  audited and announced with none.
- Ref updates past the first 64 KiB were dropped without the `(+N more)` marker, and a body
  whose list could not be read gave an empty detail.

**Decided.**

1. A push sent with `Content-Encoding: gzip` (or `x-gzip`) is inflated, at most 64 KiB of
   output from the bytes already read, and the ref updates are read from that. The body is
   forwarded as it was sent. Alternative, which the review suggested: refuse any content
   coding on a push. It was not taken because the earlier decision keeps the coding for git
   clients: refusing would break the pushes of any client that compresses its requests, where
   reading keeps them working and makes the record truthful. Which clients compress a push
   was not surveyed.
2. Any other content coding on a push (`deflate`, `br`, `zstd`, several values) is refused
   with 400: the proxy cannot read it, so it could not say what was pushed.
3. A list of ref updates that does not end in git's flush packet within what was read ends in
   `(ref updates not read in full)`: more updates than 64 KiB hold, a body that is not a
   push's, a header that says gzip over bytes that are not.

**Not addressed.** The detail is what the host sent. git reports a refused ref update inside
a 200 answer, and aqmasd does not read answers, so a push GitHub refused in part or in whole is
still audited and announced with the updates the host asked for. Reading git's report from the
answer would close this; it is a larger change (the answer is streamed, and may be side-band
coded).

**Not known.** Whether GitHub inflates a gzip-coded `git-receive-pack` request was not tried.
If it does not, such a push fails at GitHub and the detail names updates that were not made,
as for any refused push.

**Tests.** `TestPushDetail` (the unread marker; its three "garbage gives nothing" cases now
expect the marker), `TestPushDetailOfACodedBody`.
