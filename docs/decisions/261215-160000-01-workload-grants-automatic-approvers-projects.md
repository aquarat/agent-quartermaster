# Workload grants, second increment: automatic approval, organisation approvers, projects as tags, a CLI and MCP tools

- Date: 2026-12-15
- Decided by: the owner (answers on Forgejo issue #16, 2026-12-15, to the questions of
  `261213-235700-01`), built by a contributor (AI agent); the readings and safeguards below
  are the contributor's, and question 1 at the end is the owner's
- Status: built on branch `issue-16-increment-2`, for independent review before merge
- Builds on: `261213-235700-01-workload-grants.md` (the first increment, 0.23.0), whose
  question list now points here
- Changes: [WORKLOADS.md](../WORKLOADS.md) §1-3, 5-8; API.md "Workload grants"; the guide
  (`docs/AGENTS.md`, "Workload grants"); `aqmas workload` and five MCP tools; the Workloads
  panel and the Vault's item tags; the canonical action `workload` / `automatic-on`

## The owner's answers

| # | Question (record `261213-235700-01`) | Answer | What it means here |
|---|---|---|---|
| 1 | A tap per grant, or automatic within a ceiling? | **B**: the owner signs part of a launcher's ceiling as automatic | §1 below: the trust change of this increment |
| 2 | Who approves? | "Both is acceptable": the owner and an organisation's approvers | §2: reuses `org_approvers` |
| 3 | Where do proof keys live? | "If the egress launcher sits outside the sandbox then that should be the holder of the proof keys" | The first increment's design, now confirmed: the boundary is the launcher, not the job's sandbox. No change; documented in WORKLOADS.md §1 |
| 4 | Projects? | "Secrets in the vault should be able to be associated with a project - this can be like a tag; multiple secrets can be tagged with a project" | §3: projects are tags on Vault items; what a tag *allows* is asked back (question 1 below) |
| 5 | Accepted operations run to completion? | "Acceptable as built" | No change |
| 6 | Limits? | A grant may last up to **24 hours**; the rest as built | `WorkloadMaxTTLSeconds` 8 h → 24 h; 100,000 uses and ten waiting requests unchanged |
| — | A CLI and an MCP tool | "MCP tool sounds good. I think the CLI tool already exists in aqmas cli?" | It did not (only the Go package). §4 adds both |

## 1. Automatic approval: what changes in the trust placed in a launcher

**Before:** a launcher could only *ask*; a person looked at every grant card. A compromised
launcher could use the grants it had and ask for more within its ceiling, and each new grant
cost it a tap it could not produce.

**Now, only where the owner opts in:** the owner signs, for one launcher, a subset of its
ceiling; inside it, **the launcher decides** which of its workloads get which grants, without a
person seeing each one first. A compromised launcher with automatic approval on can therefore
give any of its jobs, without a tap, any grant inside the subset, as many as the hourly cap
allows, until the automatic approval ends. Everything outside the subset is as before.

What bounds it, and why each piece is there:

| Safeguard | How |
|---|---|
| **The owner opts in, per launcher, with a passkey** | Canonical action `automatic-on` on object `workload`; the record (`api.WorkloadAutomaticRecord`: the launcher's ID, name, host, enrolment and key fingerprint, and the subset) is built by the page from what the card shows, checked byte for byte against the server's challenge, and re-derived from the store at decide (409 if anything moved). Only the owner may sign it: not an organisation's approver, because a subset spans organisations and amounts to many future decisions. |
| **The card states exactly what becomes automatic** | Organisations, projects, audiences, resources, operations, the longest automatic grant, the most uses an automatic grant may have, the hourly cap and how long it stays on. Nothing outside those fields exists in the record. |
| **The subset sits inside the ceiling** | Every list must be a non-empty subset of the ceiling's list; the longest grant and the uses at most the ceiling's (400 at the challenge otherwise). The ceiling cannot change after approval, so the subset stays inside it. A request is automatic only when *all* of organisation, project, audience, resource, operation, TTL and uses lie inside the subset, *and* it already passed every check of the first increment (the ceiling, the host's admission to the organisation, a live workload, a live launcher on a live enrolment). |
| **An hourly cap** (chosen 1 to 600 on the card) | Counted per launcher over a sliding hour, across successive automatic approvals, in the same immediate transaction that approves; over the cap a request waits for a tap like any other (audited `automatic=over_hourly_cap`). This bounds how fast a compromised launcher can mint grants and how many notices the owner gets. |
| **At most 24 hours** | `duration_seconds` 60 s to 24 h, chosen on the card; after it the launcher's requests wait for a tap again. Matches the owner's "don't ask again for up to 24 hours" (§1.1). |
| **Still audited and announced** | `workload_grant_auto` with the full binding, the reason (unverified), the automatic approval's ID, who signed it, the use within the hour and the expiry; an ntfy notice for each; the panel lists it, marked automatic; the launcher's answer carries `automatic`. |
| **Turning it off needs no tap** | It only takes access away (as revocations do): the launcher's row, *Turn off*, session only, audited `workload_automatic_off`, announced. Signing a new subset replaces the old one; revoking the launcher (or its host, or its enrolment) ends it. |
| **Everything outside the subset still needs a tap** | Including a request that is outside by a single field, one over the hourly cap, and any request after it ended or was turned off. Tests: `TestWorkloadAutomatic` ("a grant outside the subset still needs a tap", "an hourly cap", "turning automatic off ...", "lapses after its duration"). |
| **Revocation, expiry, the admission and the fail-closed check still apply** | An automatic grant is an ordinary approved grant row; the check does not know or care how it was approved. Revoking it, ending its workload, a change to the host's admission and its expiry all stop its next use; an unreachable check is still a refusal. Test: "revocation, the end of the workload, expiry and the check still apply". |

**What turning it off does not do:** it does not revoke the grants it already approved. They
are ordinary grants and run out by their TTL and use budget (both within the subset's limits);
the owner revokes any of them on the panel, or the launcher as a whole. Ending them all on
"off" would make "off" a mass revocation the owner may not want while jobs run; the panel
marks them so they are easy to find.

**Rejected:** (C) a time-boxed "approve this launcher's grants for an hour" window like the
per-organisation windows. The owner chose B; a window is B with the subset equal to the whole
ceiling, which the owner can still sign. Auto-approval chosen by the *launcher* (a launcher
asking for its own subset): rejected, the subset is the owner's choice on the card, never
proposed by a host.

### 1.1 How this relates to "don't ask again for up to 24 hours"

The owner's preference (2026-12-15) is that every kind of request offer "don't ask again" for
up to 24 hours, except bastion access and similar break-glass grants. For hosts that is a rule
made on one approval that repeats that decision for the same request. A workload grant is
deliberately never matched against host rules (decision `261213-235700-01`: a fresh run must
get nothing), and the same workload rarely asks twice: each job is a new workload. So the
workload form of "don't ask again" is the automatic approval: the owner decides once, in
advance, for a signed class of requests of one launcher, for at most 24 hours. It shares the
24-hour bound and the "no tap to take it away" rule, and it is narrower in one way (a subset
and an hourly cap, not just "the same request") and wider in another (it covers workloads that
did not exist when the owner tapped). There is no per-grant "don't ask again" for workloads in
addition to it. Workload grants are not break-glass access (they reach a resource service the
owner approved, never the bastion), so the exception does not apply.

## 2. Organisation approvers

aqmas already scopes decisions to organisations: `org_approvers` holds who approves for which
organisation, and every scoped decision checks it with `IsOrgOwner` (the session's person, the
signing passkey's person, and a membership; ORGANISATIONS.md "Approvers are people, not
keys"). Today it is the owner alone, a member of every organisation. This increment reuses that
membership for workload **grants** only:

- A grant card (approve or refuse) may be signed by the owner, or by a person with a
  membership for the grant's organisation who signs with a passkey of their own, in their own
  session (`store.OrgApprover`: like `IsOrgOwner` without the owner flag). The challenge is
  refused (403) before anything is signed when the session's person may not decide it, and the
  decide checks the signer again inside the transaction.
- **Principals and automatic approvals stay the owner's**: they span organisations and decide
  what can be asked at all (ORGANISATIONS.md: "Global owner alone manages catalogues,
  memberships, host admission").
- An approver may revoke the grants and end the workloads of its organisations (session only,
  as for the owner); not principals, not automatic approval.
- The panel (`GET /api/ui/workloads`) shows an approver only its organisations' grants and
  workloads, and no principals or projects: the filter is on the server.
- Audit: the decision's actor is `owner` or `org-approver`, its detail `as=...` and the
  passkey.

This also tightens the first increment, where any session could read the whole panel and
revoke anything: sessions are the owner's today, but an approver's session (possible since
organisations) no longer sees or ends another organisation's workloads.

## 3. Projects are tags on Vault items

- **Storage**: `item_tags(set_id, tag, added)`, additive, created with the Vault tables on a
  sealed start. A tag is a name like the ceiling's (`[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}`); an
  item has up to 16; any number of items share one.
- **Editing**: the owner adds and removes tags on an item in the Vault, **with the session, no
  tap**, audited `vault_tag` / `vault_untag`. Descriptions take a tap because agents read them
  and approval cards show them; a tag is read by nobody but the owner's own approval check
  below and grants nothing, so a tap would protect nothing. (The page follows the pattern of the
  description: shown on the item, edited from it.)
- **What a tag does (reading (a) of the owner's answer)**: it is organisational only. The one
  rule is that the owner can **approve** a launcher only when each project of its ceiling is a
  tag on a live item of one of the ceiling's organisations (409 at the challenge naming the
  project otherwise; the card marks each project tagged or not). Refusing is always possible.
- **Existing ceilings keep working**: the rule is checked only when a launcher is approved.
  Launchers approved before (the live pilot's included) keep their projects whether tagged or
  not, and removing a tag later changes nothing for any approved launcher. Workloads and grants
  never look at tags. No migration is needed.
- **No existence oracle for hosts**: a proposal is accepted whatever projects it names; only
  the owner's approval looks at tags.
- **Not built, and asked**: (b) a tag letting a workload grant release the tagged secrets to the
  resource or the launcher. That would be new credential delivery, outside this feature's
  scope so far. Question 1 below.

## 4. `aqmas workload` and the MCP tools

The owner expected a CLI; there was only `internal/workload`. Added, for a launcher run by an
agent:

- `aqmas workload propose launcher|resource NAME ...`, `create`, `grant`, `end`, `status`,
  `prove` (help in `aqmas workload --help`, `aqmas guide`, `aqmas guide --json`).
- MCP: `aqmas_workload_propose`, `aqmas_workload_create`, `aqmas_workload_grant`,
  `aqmas_workload_end`, `aqmas_workload_status`. No MCP tool makes a proof: a proof is the
  helper's job, outside the job, and an MCP client is an agent that may be closer to the job.
- **Keys**: the principal's private key and each workload's proof key are in files of their own
  under `$CONFIG/workload` (directory 0700, files 0600, refused when group- or world-readable,
  never written anywhere else). The key file is written before the broker sees the public key
  (a proposal never names a key that could be lost); a workload whose key file cannot be written
  is ended at once. Commands and MCP results carry IDs, fingerprints and file paths only; tests
  check that no seed appears on stdout, stderr, in an MCP result or on the wire.
- `end` removes the workload's key file. A launcher cannot withdraw a waiting proposal or grant
  request (no route for it); stopping the wait says so, and the request lapses (an hour, ten
  minutes).
- One new agent route for `status`: `GET /v2/workloads` (launcher-signed), the launcher's
  workloads and its waiting and live grants. Additive.

## 5. Compatibility with 0.23.0 clients

A live pilot runs against 0.23.0. Nothing it sends or verifies changes: headers, call and bind
signatures, proofs, the check's request and answer are byte for byte the same, and existing
principals, workloads and grants keep working. Answers gain optional fields (`automatic` on a
principal and on a grant), and a grant request may be answered `approved` at once, which only
happens after the owner made that launcher automatic. A ceiling may now allow up to 24 hours.
New tables (`wl_automatic`, `wl_auto_grants`, `item_tags`) are additive; readers treat them as
absent until created (`TestWorkloadListAndOlderTables`). Rollback: docs/UPDATES.md.

## Safer readings chosen

- The automatic subset includes organisations and projects too (the task named operations,
  resources and audiences): narrower is safer, and the owner can tick all of them.
- The hourly cap counts per launcher, not per automatic approval: signing a new subset does
  not reset it.
- An automatic grant's lifetime is bounded by the subset's longest grant, not by the end of
  the automatic approval: a grant approved just before the end may outlive it by at most that
  much. The alternative (cutting it short) would hand the launcher a grant shorter than the one
  recorded.
- Only the owner signs automatic approval, even for a single organisation's subset.
- Tags are checked at approval, not at proposal and not at use.

## Questions for the owner

1. **What should a project tag allow?** (a) Organisational only: a ceiling's projects must be
   existing tags, and nothing else reads them *(built)*. (b) Later, a workload grant for a
   project could release that project's tagged secrets to the resource service (or the
   launcher): new credential delivery, with its own design and review. Recommended: (a) now;
   (b) only as its own increment if a resource service needs secrets it does not hold.
