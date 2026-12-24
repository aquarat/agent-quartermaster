# Tree: audit entries about an organisation and an admission come without their detail where listing is off

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. The
  choice between withholding the detail and trimming it (below) awaits the owner's
  confirmation.
- Status: accepted, not yet released
- Changes: [TREE.md](../TREE.md) "Audit" and "Never in the tree"; the guide (AGENTS.md).
  Carries out item 5 of `261215-150000-02` ("items only where the organisation allows listing,
  as elsewhere in the tree") for the details of entries, not only for which entries are
  returned.

**What was wrong.** The audit branch chose entries by their object and returned each entry's
`detail` as written. Entries about an item (`set:SET`) were left out where the organisation
does not let hosts list its items, as the document says. But the entries about the
organisation itself and about the host's own admission were always returned, and their detail
is the change the owner signed: an admission (`org_host_admit`) lists every service and item
of the organisation with ID, name, title and kind, and its automatic scopes; a policy change
(`org_policy_replace`) lists every per-item rule; a window policy names the items a window
covers by path. A host with a read grant on `audit` so learned the item list and rule table
of an organisation whose listing is off. Names and switches only, never values.

**What is decided.**

1. An entry whose object is `organisation:ORG`, `org_policy:ORG` or `org_host:ENROLMENT` is
   returned with its detail only when that organisation admits the host and lets hosts list
   its items at the time of the read. Otherwise the entry is returned with its time, actor,
   action and object, and the detail replaced by one fixed sentence saying it is withheld.
   For an admission the organisation is read from the signed change in the detail; when it
   cannot be read, the detail is withheld.
2. The rule goes by the object, not by the detail's content. *For the owner:* the
   alternative was to keep the detail and remove only the parts that name items (the
   admitted services, the automatic scopes, the rule lists), so that a host in an
   organisation without listing still reads how a policy number changed. It was not chosen:
   three kinds of entry with three formats exist today (the catalogue's signed change, the
   window policy's canonical text, the command templates' summary), a filter per format has
   to be extended for every new one, and an entry it does not know would pass. The policy
   as it is now stays readable under `catalogue/ORG/policy`.
3. Entries the host made itself, and entries about its own requests and grants, are
   unchanged: what they name the host asked for by name.
4. The filter that selects entries (`store.TreeAudit`) is unchanged.

**Compatibility.** No schema, configuration, signed text or field changes: `detail` is still a
string. A host that reads `audit` in an organisation without listing sees the fixed sentence
where it saw the signed change. The owner's own audit page is not affected.

**Tests.** `TestTreeAuditOrganisationEntriesStopAtListing`: the admission and the policy change
are made through the owner's own cards, a window-policy entry is planted; with listing off
none of the item's names or IDs is in the branch and the three entries are there with the
detail withheld; with listing on they are returned as written; after the admission ends the
admission entry is withheld again.
