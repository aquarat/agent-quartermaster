# Tree: the owner's End on a grant a rule approved ends that rule too

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a review note on the change recorded in
  `261224-202545-01`. Whether the host's own `aqmas tree end` should do the same (below)
  awaits the owner's confirmation.
- Status: accepted, not yet released
- Changes: [TREE.md](../TREE.md) "Reading" item 5, API.md "aqmas's own data tree". Replaces
  one sentence of `261224-202545-01` item 1 ("Ending a grant that a rule approved ends that
  grant only"), which now holds for the host's own end only.

**What was wrong.** The owner's list shows the grants a rule approved, each with End. End on
one of them ended that row and left the rule that had approved it armed: the host's next
request for the same path was approved again at once, without a card, so the owner's End
lasted until the host asked again.

**What is decided.**

1. When the owner ends a grant that a rule approved (`POST /api/ui/tree/revoke`), the rule
   that approved it ends too, and with it the other live grants it approved
   (`store.EndTreeRule`). The audit entry names it (`tree_revoke ... rule_ended=ID
   rule_grants_ended=N`). This is the rule the other kinds follow: revoking a grant ends the
   rule it came with and the rule that issued it (ORGANISATIONS.md).
2. The grant the rule came with (the request the owner approved with a tap) is not ended by
   this: it is a grant the owner approved on a card, it is on the owner's list with its own
   End, and ending a GitHub rule likewise leaves the grant it came with alone (API.md).
   Where it is still live and covers the path, the host still reads under it; the page's
   message after End no longer says that the next read is refused.
3. The host's own end of a grant a rule approved (`aqmas tree end`,
   `POST /v2/tree/requests/{id}/end`) ends that grant only, as before. The point of item 1 is
   that the owner's decision is not undone without the owner; a host that ends its own grant
   early has decided nothing for the owner, and ending the rule there would only turn the
   host's next request into a card the owner had asked not to see. *For the owner:* the
   alternative is one rule for both ("ending any grant of a rule ends the rule").

**Compatibility.** No schema, configuration or signed text changes; the rule's row keeps its
status and loses its `standing_until`.

**Tests.** `TestTreeRuleGrants`: the owner ends one grant of a rule; the next request for that
path is a card, the rule's other grant is ended, the grant the rule came with still reads;
the host ending one of its rule's grants leaves the rule approving.
