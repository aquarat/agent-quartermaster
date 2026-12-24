# GitHub, Forgejo, Linear: revoking a grant ends the rule that approved it

- Date: 2026-12-24
- Decided by: a contributor (AI agent), while checking every revoke path for the gap fixed in
  `261224-202137-01`
- Status: built on branch `fix/vault-rules`, not released
- Changes: `docs/API.md` (GitHub proxy, Vault actions); `docs/GITHUB.md` §2.5;
  `docs/LINEAR.md` §2.5; `docs/FORGEJO.md` §6.4

**What was wrong.** A GitHub, Forgejo or Linear rule lives on the request whose approval made
it, so the owner's Revoke of that grant (`github-revoke`, `forgejo-revoke`, `linear-revoke`)
always ended the rule and the grants it approved. Revoking a grant *that a rule approved* did
not end the rule: the same host's next request was approved again without a tap. The
documents promise both halves ("Grant revoke still ends the standing rule it created and the
one that issued it", `docs/ORGANISATIONS.md`).

**What.** The three revoke actions now also end the rule named by the revoked request's
`rule` (`StopGHStanding`, `StopFJStanding`, `StopLinStanding`: the code behind the
`-standing-revoke` actions), which ends the other grants that rule approved, and drop the
rule's hold. A rule that had already ended is no error. The audit row adds `rule_ended=`.

**Choices.**

- As for keys (`261224-202137-01`): the other grants of the ended rule end with it; the grant
  whose approval made the rule stays until it is revoked itself or ends (it is what
  `-standing-revoke` has always kept); the signed text is unchanged; a grant the host ends
  itself (`/end`) leaves the rule.
- The page's confirmation says "and the “don't ask again” rule that approved it, with that
  rule's other grants" for a grant a rule approved (`decisionWords` in `web/src/github.ts`,
  `forgejo.ts`, `linear.ts`).

**Checked and left as they are.** SSH, exec and Cloudflare grants (`applyQ`, grant revoke) and
env releases (`envFinish`, `revoke`; a multi-set approval's rules have their releases' IDs)
already end both rules. Tree reads have their own record and are not changed here. A workload
grant approved by a launcher's automatic approval is not a rule made on an approval:
revoking the grant leaves the automatic approval, which has its own off switch
(`docs/WORKLOADS.md`); the same holds for policy automatic approvals.

**Compatibility.** No schema, configuration, signed text or API change.

**Tests.** `TestGitHubGrantRevokeEndsTheRuleThatApprovedIt`,
`TestForgejoGrantRevokeEndsTheRuleThatApprovedIt`,
`TestLinearGrantRevokeEndsTheRuleThatApprovedIt`; the page's words in
`web/test/dontaskagain.test.ts`. Not exercised against GitHub, Forgejo or Linear: the change
is in aqmas's own records.
