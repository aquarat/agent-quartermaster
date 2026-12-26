# Workload grants: one job's access, checked by the resource it uses

**Design · 2026-12-13, first increment (0.23.0); 2026-12-15, second increment.** Decisions
[`261213-235700-01`](decisions/261213-235700-01-workload-grants.md) and
[`261215-160000-01`](decisions/261215-160000-01-workload-grants-automatic-approvers-projects.md)
(Forgejo issue #16). Wire contract: [API.md, "Workload grants"](API.md#workload-grants). Go
implementation of the callers: `internal/workload`; for a launcher run by an agent,
`aqmas workload` and the `aqmas_workload_*` MCP tools (§7).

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
| Owner | passkeys | approve each principal and each grant, or sign part of a launcher's ceiling as automatic (§3.1) | — |
| Organisation approver (0.24.0) | their own passkeys | approve or refuse the grants of workloads in their organisation, end those grants and workloads | decide principals, ceilings or automatic approval; see other organisations' grants |
| aqmasd | principals' public keys, workloads' public proof keys, grants, spent nonces | decide every use | — |
| **Launcher** (on an enrolled host) | the host's client certificate, its own Ed25519 key, every workload's proof key | make a fresh proof key for each workload, keep it out of the job, attach proofs only to that job's requests, end the workload when the job ends; **within an automatic subset, decide which grants its jobs get** | ask for anything outside its signed ceiling; approve anything outside the automatic subset, past its hourly cap or after it ends; use a host's grants |
| Launcher's helper (per job, outside the job's sandbox; Simple Harness: its egress launcher) | that workload's proof key | sign that job's requests | — |
| **Job** | nothing | nothing | use another job's grant, its own grant for anything else, or any grant after it ended |
| **Resource service** (on an enrolled host) | its host's client certificate, its own Ed25519 key, its own upstream credential | read the resource, operation and body of each request itself, check before serving, refuse when the check fails or cannot be made | approve a use; consume a proof meant for another audience |

A compromised launcher can use every grant of every workload it started and ask for more
within its ceiling: the ceiling, a passkey tap per grant, short lifetimes and use budgets
bound it. **Where the owner made part of the ceiling automatic, a compromised launcher also
gets, without a tap, any grant inside that subset, up to its hourly cap, until the automatic
approval ends** (at most `[ttl] auto_approval_hours` after the tap, 24 hours unless set, or
earlier when the owner turns it off): the
subset, the cap and the duration are then the bound, not the owner's eye on each card.
Root on the launcher's host is that launcher (as root on any host is that host).

**Where the proof keys live (confirmed by the owner, 2026-12-15).** The proof keys are held by
the launcher or the per-job helper (in Simple Harness, the egress launcher) **outside the
job's sandbox**; the job never holds one. The boundary is therefore the launcher, as described
here, not the job's sandbox.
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
(each 1 to 32 names, compared exactly) and the longest grant (60 s to 24 h; 8 h until 0.24.0)
and the most uses a grant (1 to 100,000). The broker sorts the lists; the card shows them
sorted.

**Projects are tags on Vault items (0.24.0).** The owner tags Vault items with the projects
they belong to (Vault → an item → Projects; any number of items per project, up to 16 tags
per item; the session is enough, no tap, because a tag grants nothing). The owner can approve
a launcher only when each project of its ceiling is a tag on a live item of one of the
ceiling's organisations; the card shows which are. A host may propose any name (it learns
nothing about which tags exist: the proposal answers the same either way). After approval the
ceiling is what was signed: removing a tag later changes nothing for that launcher, and
launchers approved before 0.24.0 keep their projects whether tagged or not. A tag gives
nothing to anyone: no grant, release, listing or check reads it. (Whether a project tag
should later let a workload grant release the tagged secrets is an open owner question; it is
not built.)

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
wrote is never signed. A grant runs from approval for its lifetime. Nothing a host was
granted, and no host's "don't ask again" rule, is ever consulted for a workload; the one form
of "don't ask again" for workload grants is the automatic approval below. Requests nobody
decides lapse after ten minutes; a launcher may have ten waiting.

**Who approves (0.24.0).** The owner decides every card. A grant's card may also be decided
by a person who approves for the grant's organisation (a membership in `org_approvers`, the
same one every other organisation-scoped decision uses), with a passkey of their own, in their
own session; they see only their organisations' grants and workloads on the panel, and may
end those. Principals, ceilings and automatic approvals span organisations and stay the
owner's. Today aqmas has one person, the owner, who approves for every organisation; the
check is in place for when people are added.

### 3.1 Automatic approval (0.24.0)

The owner may sign, for one active launcher, a **subset of its ceiling as automatic**: on the
launcher's row, *Make automatic…*, choose organisations, projects, audiences, resources and
operations (each inside the ceiling's), the longest automatic grant and the most uses (each at
most the ceiling's), **an hourly cap** on automatic grants (1 to 600) and **how long it stays
on**, and tap. The page offers up to 24 hours; the broker accepts up to `[ttl]
auto_approval_hours` (24 unless set, 1 to 720), the one setting for every automatic approval
(decision `261217-120000-01`). The card states all of it; the passkey signs exactly that
record (canonical action `automatic-on`).

While it is on, a grant request of that launcher that lies entirely inside the subset, and
that fewer than the cap of its grants approved automatically in the last hour precede, is
approved at once: the answer is the grant, `approved`, with `automatic` naming the automatic
approval. Every other request, including one over the cap or after it ended, waits for a
person as before. An automatic grant is an ordinary grant from then on: the same card fields
in the audit (`workload_grant_auto`, with who signed the automatic approval and the use within
the hour), an ntfy notice, a line marked automatic on the panel, the same check, expiry, use
budget, revocation and admission rules.

The owner turns it off on the launcher's row (**no tap**: it only takes access away, audited
`workload_automatic_off`); signing a new one replaces it; revoking the launcher, its host or
its enrolment ends it. Grants it approved stay until they end or the owner revokes them.

This is the workload form of the owner's rule (2026-12-15) that every kind of request may
offer "don't ask again" for up to 24 hours, except bastion access and similar break-glass
grants: a host's "don't ask again" repeats one decision for the same request; an automatic
approval is the owner's decision, in advance, about a signed class of requests of one
launcher, bounded by the subset, the hourly cap and its signed duration (24 hours at most
unless `[ttl] auto_approval_hours` is set higher).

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
* The **owner**, on Hosts → Workloads, revokes a grant, ends a workload, revokes a principal
  (a launcher's workloads, grants and automatic approval end with it) or turns a launcher's
  automatic approval off. Revoking only takes access away, so the session is enough, as
  turning fleet upgrades off is; it is audited (`workload_revoke`, `workload_automatic_off`)
  and announced on ntfy. An organisation's approver may revoke the grants and end the
  workloads of that organisation.
* Revoking the **host** ends its principals at once. Any change to the host's admission to an
  organisation (removing it, or admitting it again) ends the workloads its launchers run for
  that organisation and their grants, as it ends every other grant scoped to an admission:
  admitting the host again later revives none of them. (The check also refuses a grant whose
  launcher's host is not admitted at that moment, `not_admitted`.)

Each takes effect at the **next check**. **An operation the resource already accepted runs to
completion**: aqmas never reaches into a resource service and cannot stop a model call
mid-stream. A resource service should bound how long one operation may run. (The owner
accepted this for the model gateway, 2026-12-15.)

## 6. Audit and what never leaves the bastion

Proposals, decisions (with the signed record, the signer, whether the owner or an
organisation's approver signed, and the nonce), automatic approvals turned on and off,
workloads, grant requests and refusals, automatic grants, uses, check refusals, ends and
revocations are in the audit log with the binding: principal, host, workload, organisation,
project, audience, resource, operation, uses and expiry, plus the body hash the resource
computed. Never in the audit log or the logs: a proof, a signature, a nonce or `jti`, a public
key (only fingerprints), or anything of a request body (it never reaches aqmas). Labels and
reasons are cut to one line of 200 bytes and quoted.

## 7. A launcher run by an agent: `aqmas workload` and MCP (0.24.0)

`aqmas workload propose launcher|resource NAME ...` makes a principal's key and proposes it;
`create` makes a fresh workload with a new proof key; `grant` asks for a grant and waits;
`prove` makes one proof for one request body (for a helper that does not use
`internal/workload`); `end` ends a workload; `status` shows the principals, their ceilings and
automatic approval, workloads and grants (`aqmas workload --help`, `aqmas guide`). The MCP
tools `aqmas_workload_propose`, `_create`, `_grant`, `_end` and `_status` do the same; there is
no MCP tool that makes a proof.

The keys live in `~/.config/aqmas/workload/` (directory 0700): `launcher-NAME.json` or
`resource-NAME.json` (`id`, `public_key`, `private_key` the Ed25519 seed in unpadded base64url,
`fingerprint`) and `workload-ID.json` (`workload`, `launcher_id`, `proof_key` the seed,
`fingerprint`), each 0600 and refused when group- or world-readable. A resource service written
in Go loads its file and uses `workload.Checker`. Commands and MCP results show IDs,
fingerprints and file paths, never a key. `end` removes the workload's file (also once the
launcher is no longer active: the broker ended its workloads then, and `end` only clears the
file). A job must never be able to read this directory: run the job under another user, or in
a sandbox without it.

## 8. Limits

The owner cannot narrow a grant on the card or edit a ceiling (refuse and ask again); a waiting
proposal or grant request cannot be withdrawn by the launcher (it lapses); one check per
request (no batching); proofs are not bound to the connection they travel on. See the decision
records for what the owner decided and what is still open.
