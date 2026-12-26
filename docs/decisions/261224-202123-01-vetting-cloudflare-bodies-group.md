# LLM vetting: what the field group `cloudflare-bodies` withholds

- Date: 2026-12-24
- Decided by: a contributor (an AI agent), fixing a finding of a security review of 0.27.0;
  the extent of the group (item 2) awaits the owner's confirmation
- Status: built, not yet released
- Refines: `261130-133725-01-llm-vetting-review-fixes.md` item 1 (Cloudflare write bodies by
  allow-list) and `docs/LLM-VETTING.md` §6

**What was wrong.** When write bodies moved from a redacted `action.body` to the allow-listed
`action.fields` (item 1 of the record above), the code that applies a scope's withheld groups
kept replacing `action.body`, a key no input has. A scope that withheld `cloudflare-bodies`
sent the fields all the same, and the input listed the group in `withheld`.

1. **The group withholds what the input takes from the body.** With `cloudflare-bodies`
   withheld, `action.fields` is `"[withheld]"`.
2. **The body's SHA-256 is part of the group**; `action.body_sha256` is `"[withheld]"` too.
   Why: many write bodies are short and drawn from few values (a zone setting, a record's
   proxied flag), so whoever holds the digest can confirm a guess of the body. An owner who
   withholds "Cloudflare request bodies" should not send that. The size stays: it says a body
   existed and how large it was, nothing more. The alternative, withholding the fields only,
   is what `docs/API.md` described before; it is one line to go back to.
3. **The path and the query string are not part of the group.** They name zones by ID and, on
   some routes, scripts, KV keys and R2 objects, but they are not the body, the page labels
   the group "Cloudflare request bodies", and a `cf-write` input without method and path says
   nothing a vetter could judge. They belong to no group today. Withholding them would need
   either a wider meaning of this group or a new group (a new name in `vetapi.Groups`, in the
   page and in the signed setting): left for the owner.
4. **A test covers every group and every kind.** `TestVettingWithheldGroupsEveryKind` makes a
   request of every kind the feeder builds an input for, with distinct text in each field a
   group covers, builds the input with each group withheld and requires that none of that text
   is left anywhere in it (facts, action, claims, history, scope label), and that it was there
   with nothing withheld. A kind without a case, or a group that removes nothing from any
   input, fails the test. A field that moves to another key without the withholding code
   following it fails the same way.

**Stored inputs.** Inputs already in the vetting log were built before this change: those of a
scope that withheld `cloudflare-bodies` list the group in `withheld` and still hold the fields.
A replay trusts that list (`261130-133725-01` item 3), so it would send them again. Where the
group was ever withheld, purging that scope's shadow data (Shadow votes → purge: the scope, all
of it or before the date of the update) removes them. The default withholds nothing, and then
nothing was sent that the settings did not allow.
