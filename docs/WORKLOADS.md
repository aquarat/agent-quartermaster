# Workload grants: one job's access, checked by the resource it uses

**Design · 2026-12-13, first increment.** Decision
[`261213-235700-01`](decisions/261213-235700-01-workload-grants.md) (Forgejo issue #16). Wire
contract: [API.md, "Workload grants"](API.md#workload-grants). Go implementation of the
callers: `internal/workload`.

Everything else aqmas grants is granted to a **host**. A workload grant is granted to **one
workload**: one run of one job that a trusted *launcher* started on an enrolled host. The job
never holds a credential or a key. A trusted *resource service* (for example a model gateway
that holds its own upstream key) asks aqmas, for every request, whether the proof attached to
it is good for exactly that request.

```
  enrolled worker host                                         bastion
 ┌───────────────────────────────────────────┐             ┌──────────┐
 │ launcher ──(launcher key + host cert)──────┼────────────▶│  aqmasd  │◀── owner's passkey
 │   │ makes a proof key per workload         │             │          │    (cards)
 │   ├─ helper A (proof key A) ◀── job A      │             │          │
 │   └─ helper B (proof key B) ◀── job B      │             │          │
 └───────┬───────────────────────────────────┘             │          │
         │ request + Aqmas-Workload-Proof                   │          │
         ▼                                                  │          │
   resource service ──(resource key + its host cert)───────▶│  check   │
   (model gateway; its own upstream key)                    └──────────┘
```

## 1. Who is trusted with what

| Party | Holds | Trusted to | Cannot |
|---|---|---|---|
| Owner | passkeys | approve each principal and each grant | — |
| aqmasd | principals' public keys, workloads' public proof keys, grants, spent nonces | decide every use | — |
| **Launcher** (on an enrolled host) | the host's client certificate, its own Ed25519 key, every workload's proof key | make a fresh proof key for each workload, keep it out of the job, attach proofs only to that job's requests, end the workload when the job ends | ask for anything outside its signed ceiling; approve anything; use a host's grants |
| Launcher's helper (per job, outside the job's sandbox) | that workload's proof key | sign that job's requests | — |
| **Job** | nothing | nothing | use another job's grant, its own grant for anything else, or any grant after it ended |
| **Resource service** (on an enrolled host) | its host's client certificate, its own Ed25519 key, its own upstream credential | read the resource, operation and body of each request itself, check before serving, refuse when the check fails or cannot be made | approve a use; consume a proof meant for another audience |

A compromised launcher can use every grant of every workload it started and ask for more
within its ceiling: the ceiling, a passkey tap per grant, short lifetimes and use budgets
bound it. Root on the launcher's host is that launcher (as root on any host is that host).
A compromised resource service can do whatever its own credential allows; aqmas adds nothing
to that and takes nothing away.

## 2. Principals

A **launcher** or a **resource** is a principal: a name, an Ed25519 key, the enrolment it
must call from, and for a launcher a **ceiling**, for a resource an **audience** (the name
proofs and grants use for it).

The host it runs on proposes it, signed with the new key (`POST /v2/workload/principals`). The
owner sees a card on the **Approvals** page, in the one list with every other request (and on
**Hosts → Workloads**), with the host, the address, the key's fingerprint
and the ceiling or audience, and approves or refuses it with a passkey (canonical object
`workload`, actions `principal-approve` and `principal-deny`, the record in `params`). A key is
used for one principal or one workload, ever. Two live principals of one role cannot share a
name.

A **ceiling** lists organisations (by slug), projects, audiences, resources and operations
(each 1 to 32 names, compared exactly) and the longest grant (60 s to 8 h) and the most uses a
grant (1 to 100,000). The broker sorts the lists; the card shows them sorted.

Every call a principal makes carries the host's client certificate **and**
`Aqmas-Workload-Auth`, a signature by its own key over the method, the request URI, the time
(within a minute of the broker's clock), a nonce used once, and the body's SHA-256. The
broker remembers nonces until they are stale (also across restarts), so a captured call
cannot be replayed. A principal's key works only from its own enrolment; the host's
certificate without the key does nothing here. A launcher is not a resource and a resource not
a launcher.

## 3. Workloads and grants

For each job the launcher makes a **fresh** proof key and creates a workload
(`POST /v2/workloads`): organisation and project (in its ceiling, and its host admitted to the
organisation), a **label** (display only: it is never looked up and confers nothing) and the
proof key with its signature over the launcher, the key and this call's nonce. aqmas answers a
random workload ID. A key that was ever bound is refused, so a new run of a session is a new
workload with no grants, whatever its label.

The launcher asks for a **grant** for one workload (`POST /v2/workloads/{id}/grants`): one
audience, one resource, one operation, a lifetime and a number of uses within the ceiling, and
a reason. Anything outside the ceiling is refused before a card and audited
(`workload_grant_refused`). The owner's card (on Approvals, as every request, and on Hosts →
Workloads) shows the launcher and its host, the workload and
its label (unverified), the organisation and project, audience, resource, operation, uses,
the lifetime, the proof key's fingerprint and the reason (unverified). The passkey signs the
record (`grant-approve` or `grant-deny`) without the label and the reason: free text a host
wrote is never signed. A grant runs from approval for its lifetime. There is no "don't ask
again" and no standing approval for workload grants, and nothing a host was granted is ever
consulted for a workload. Requests nobody decides lapse after ten minutes; a launcher may have
ten waiting.

Proposals and grant requests reach the owner as every request does: a notice on ntfy that
opens the card (`/#r=ID`), a browser or phone notification with the kind (`workload-principal`,
`workload-grant`) and the host only, and the count on the Approvals tab. They are never in an
approval window or a batch. While workloads are not served (maintenance) none is counted.

## 4. Using a grant

For each request its job makes, the launcher's helper attaches
`Aqmas-Workload-Proof: PAYLOAD.SIG`, where PAYLOAD is base64url JSON with exactly the keys
`v` (1), `grant`, `aud`, `res`, `op`, `iat` (Unix seconds), `jti` (16 to 64 random bytes,
base64url) and `bsh` (the lowercase hex SHA-256 of the request body), and SIG the proof key's
Ed25519 signature over `aqmas-workload-proof/1\n` + PAYLOAD.

The resource service sends the proof with **its own reading** of the request (resource,
operation, body hash) to `POST /v2/workload/check`. aqmasd answers allow or deny in one
transaction:

1. the proof is well formed and signed by the proof key of the workload the grant belongs to
   (`invalid_proof` otherwise; an unknown grant is the same answer);
2. `iat` is within a minute (`stale_proof`);
3. the proof and the grant are for the calling resource's audience (`wrong_audience`; the
   `jti` is not spent, so one resource cannot use up another's proof);
4. proof, grant and the resource's reading agree on resource, operation and body
   (`out_of_scope`; the `jti` is not spent either, so whoever saw a proof but not its
   request cannot burn it by sending it with another body);
5. the `jti` was never presented for this workload (`replay`; then it is spent);
6. the grant is approved (`not_approved`), not past its end (`expired`), not revoked, and its
   workload, its launcher and the launcher's host are all still live (`revoked`);
7. the launcher's host is still admitted to the grant's organisation (`not_admitted`);
8. a use is left (`exhausted`); one is spent.

An allow carries the grant, workload, launcher, organisation, project, resource, operation,
end time and uses. Every allow is audited (`workload_use`). Refusals (`workload_check_denied`)
are audited up to 60 a minute for each resource service: a job can make the resource ask
about garbage or a captured proof as fast as it likes, so past that a refusal is still
answered but only counted, and the next one audited says how many were not (`suppressed=N`).
Each check is also a write on the bastion: a resource service should limit how fast each of
its clients may call it.

**The check is online, and fails closed.** A resource must check every request, must not
cache an allow, and must refuse whenever it gets no well-formed answer (aqmasd down, a network
error, its own principal revoked). A stale allow cannot authorise anything new anyway: every
request carries a fresh single-use proof that only aqmasd can accept. `workload.Checker` in
`internal/workload` does exactly this.

## 5. Ending access

* The **launcher** ends a workload when its job ends (`POST /v2/workloads/{id}/end`): every
  grant of the workload ends.
* The **owner**, on Hosts → Workloads, revokes a grant, ends a workload or revokes a principal
  (a launcher's workloads and grants end with it). Revoking only takes access away, so the
  session is enough, as turning fleet upgrades off is; it is audited (`workload_revoke`) and
  announced on ntfy.
* Revoking the **host** ends its principals at once. Any change to the host's admission to an
  organisation (removing it, or admitting it again) ends the workloads its launchers run for
  that organisation and their grants, as it ends every other grant scoped to an admission:
  admitting the host again later revives none of them. (The check also refuses a grant whose
  launcher's host is not admitted at that moment, `not_admitted`.)

Each takes effect at the **next check**. **An operation the resource already accepted runs to
completion**: aqmas never reaches into a resource service and cannot stop a model call
mid-stream. A resource service should bound how long one operation may run.

## 6. Audit and what never leaves the bastion

Proposals, decisions (with the signed record, the signer and the nonce), workloads, grant
requests and refusals, uses, check refusals, ends and revocations are in the audit log with the
binding: principal, host, workload, organisation, project, audience, resource, operation, uses
and expiry, plus the body hash the resource computed. Never in the audit log or the logs: a
proof, a signature, a nonce or `jti`, a public key (only fingerprints), or anything of a request
body (it never reaches aqmas). Labels and reasons are cut to one line of 200 bytes and quoted.

## 7. Limits of the first increment

No CLI or MCP tool (a launcher and a resource are programs: the protocol is above and in
`internal/workload`); the owner cannot narrow a grant on the card or edit a ceiling (refuse and
ask again); only the owner approves; one check per request (no batching); proofs are not bound
to the connection they travel on. See the decision record for the owner's open questions.
