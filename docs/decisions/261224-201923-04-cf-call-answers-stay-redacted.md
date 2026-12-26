# cf.call: the answer keeps the response redaction, and the documents say so

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a review of 0.27.0. Whether a card for a
  credential call should pass the secret through awaits the owner's decision.
- Status: accepted (the wording); open (the behaviour)
- Follows: `261217-213025-01-cloudflare-request-anything.md` (calls that create or return a
  credential only by `cf.call`) and `261218-160157-01-cf-read-account-reads.md` ("a cf.call
  grant for it gets the global redaction", of the Turnstile widget)
- Changes: `docs/CLOUDFLARE.md` §2 (deferred scopes), §2.2; the approval page's text for
  `cf.call` (`web/src/cfscopes.ts`)

**What was found.** The response redaction of §3.3 applies to every grant, `cf.call` included.
For a call on the credential list this means the call is made, the credential is created at
Cloudflare, and its secret comes back as `[redacted by aqmas]` when Cloudflare answers it in
one of the fields the global set replaces: an Access service token's `client_secret`, a new
tunnel's `token`, `credentials_file` and `tunnel_secret`, a rotated Turnstile `secret`, a
Calls app's or TSIG key's `secret`. What is left is a credential upstream whose secret nobody
holds. A credential answered under another name or as a bare value comes through (an API
token's `value`, a tunnel's run token). §2 said that creating a service token "needs a
`cf.call` grant for that call", which does not work.

**Decision.** The behaviour is not changed here; the words are. §2 no longer points to
`cf.call` for a service token, §2.2 says which credentials arrive redacted and which come
through, and the page's "cannot" list for `cf.call` says that a secret answered in a field
aqmas always hides comes back hidden although the credential then exists.

**Why not pass the secret through.** A `cf.call` card for a credential call already tells the
owner that the call "creates or returns a credential that works outside aqmas". Passing the
secret would make the documented path work, and would be the first place where aqmas hands a
long-lived Cloudflare secret to an agent on purpose; decision `261218-160157-01` states the
opposite for the Turnstile secret ("nobody gets the secret through aqmas"). Refusing such a
request before the card is shown is the other consistent answer. Either is the owner's
choice.

**Rollback.** Nothing to roll back: documents and page text only.

**Tests.** `TestCallGrantAnswerKeepsRedaction` (cfproxy) holds the behaviour as described;
"the card says that a secret in a field aqmas always hides still comes back hidden"
(`web/test/cloudflare.test.ts`).
