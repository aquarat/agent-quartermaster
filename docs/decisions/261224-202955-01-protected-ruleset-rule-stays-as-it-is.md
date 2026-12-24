# Cloudflare: a ruleset rule that matches a protected hostname stays as it is

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. What
  such a rule may still change (description, host names, disabling), and the double reading
  of a rule PATCH, await the owner's confirmation.
- Status: accepted, not yet released
- Changes: `docs/CLOUDFLARE.md` §4 (the `ruleset-protected-hostname` row, "Ruleset
  expressions", "A rule that matches a protected hostname")

**Problem.** For a rule that already could match a protected hostname,
`ruleset-protected-hostname` compared `expression`, `action`, `action_parameters` and
`enabled`, and refused a change of the last three. Three changes that deny service to the
hostname passed:

- another field: a rate-limiting rule's `ratelimit` (one request per day, a day's block);
- the expression, as long as it still covered the hostname: a block for one address, with its
  address condition dropped, blocks everyone;
- the order: in a whole-ruleset body a block could be moved in front of the `skip` that
  exempts the hostname.

None redirects the hostname; all three take it away.

**Decision.** A rule that matched a protected hostname and still does is compared whole with
its earlier version (paired as `261217-112314-01` pairs them).

1. **Every field counts**, not a list of known ones: a field aqmasd does not know, or one of
   a later API version, is compared too, and a field the body leaves out counts as changed
   (Cloudflare resets it). Not compared: `id` and `ref` (the pairing read them), `version` and
   `last_updated` (Cloudflare sets them), and `description` (a label). That keeps a body that
   names rules by `ref` only (OpenTofu's) passing its unchanged rules, description edits
   included, which the tests hold as an intended flow.
2. **The expression** may differ only in the names of its `http.host` conditions. The
   documents say that adding or removing unprotected names in such a rule's `http.host in {…}`
   set is allowed, and the tests hold it, so the expression is not frozen: both expressions
   are tokenised, every conjunct the guard reads as a host condition is left out, and the rest
   must be equal token for token (`and` and `&&` are the same). An expression that cannot be
   tokenised must be equal. The names themselves stay under the existing rule (the rule may not
   newly match a protected hostname).
3. **`enabled`** may go from true to false, as before: outside the two protective phases a
   disabled rule no longer touches the hostname, and in them `ruleset-protected-removal`
   (overridable by `cf.admin`) decides. Folding it into the never-overridable guard would have
   taken that override away.
4. **Order.** Among the body's rules that are paired and match one protected hostname before
   and after, the earlier order must hold, per hostname. Rules that never match the hostname
   may move, and new rules may be inserted anywhere: neither can match it.
5. **A rule PATCH is read both ways.** aqmasd merges a PATCH body over the stored rule and
   judges the result. If Cloudflare instead replaces the rule with the body, a field the body
   leaves out is back at its default: a disabled rule that matches a protected hostname would
   be enabled by a body that repeats it without `enabled`, and its `ratelimit` dropped by a
   body without one, while the merged copy looks unchanged. Which of the two Cloudflare does
   was not tried. So when the body has an `expression` and an `action` (without both it cannot
   be a rule) it is judged a second time as the whole rule, by the same guards, and the
   refusal says so. A PATCH's `position` is a field like any other: it is refused on a rule
   that matches a protected hostname.

For the owner: the narrower alternative to 1 and 2 is a longer list of known fields
(`ratelimit`, `logging`, ...) and an unchanged expression check; it would pass whatever field
comes next. The stricter one is to freeze such a rule entirely (description and host names
too), which would refuse OpenTofu updates of any ruleset that holds one.

**What this refuses that passed before.** Changing the rate limit, logging or another field
of a rule that matches a protected hostname; narrowing or widening its other conditions;
reordering such rules; moving one by PATCH; a PATCH that carries `expression` and `action`
but not the rest of such a rule. Each needs a `cf.call` card passing the guard for the one
call, `cf.admin` where it has no guard rails, or the dashboard. Rules that do not match a
protected hostname are judged as before.

**Rollback.** No configuration or schema change. An older aqmasd compares the four fields
again.

**Tests.** `TestRulesetProtectedRuleUnchanged`, `TestSameExprBesideHosts`.
