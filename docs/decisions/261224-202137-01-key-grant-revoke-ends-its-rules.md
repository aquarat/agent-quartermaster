# Revoking a key's grant ends the "don't ask again" rules behind it

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0; the reach of the
  revoke (below) awaits the owner's confirmation
- Status: built on branch `fix/vault-rules`, not released
- Changes: `docs/SSH-KEYS.md` and `docs/SIGNING.md` "Don't ask again"; `docs/API.md` (Vault
  actions, `sign-revoke`)

**What was wrong.** `docs/ORGANISATIONS.md` and `docs/DESIGN.md` say that revoking a grant
also ends the standing rule its approval created and the one that issued it. SSH, exec and
Cloudflare grants and env releases did that. The key rules of 0.24.0 (SSH logins with an SSH
key, signing with a signing key) did not: the owner's Revoke of a login or signing grant
(Vault → the key → Revoke, action `sign-revoke`) ended that one grant, and the rule went on
approving the same host's next request without a tap until its own end.

**What.** `sign-revoke` now also ends, in the same transaction:

- the rule made by the approval of the revoked request (a key rule has the ID of that
  request), and
- the rule that approved the revoked grant (`rule` of the request),

each with the grants it approved that are still live, and drops their holds
(`endSSHStandingOf`, which calls the code behind `ssh-standing-revoke`). The audit row
`vault_sign_revoke` names the rules that were live (`rules_ended=`), and the notice says that
the rule ended.

**Choices.**

- *The other grants of an ended rule end too.* Ending a key rule has always ended the grants
  it approved (`ssh-standing-revoke`, a change of the key's limit), and revoking an env
  release ends the uncollected releases of its rule. A rule that ends because one of its
  grants was revoked does the same: the grants are for the same host, address and key as the
  one the owner just took back. The alternative, ending only the rule, would leave the
  other grants that rule approved (up to 20 an hour for logins) usable after "Revoke".
- *The grant whose approval made the rule is not ended by revoking a grant the rule approved.*
  It is the owner's own tap, it is listed with its own Revoke, and SSH, Cloudflare and env
  behave the same way. This awaits the owner's confirmation: the stricter reading ("revoke
  anything of this host on this key") would end it as well.
- *No new signed field.* The signed text of `sign-revoke` is unchanged, as for an SSH or
  Cloudflare grant revoke: ending a rule only removes access. The page's confirmation says
  that the rule ends when one is live (`revokeEndsRule` in `web/src/vault.ts`); the native
  app's text is its own.
- *A grant the host gives back itself* (`aqmas ssh-agent KEY --end`, `aqmas sign KEY --end`,
  `POST /v2/sign/grants/{id}/end`) leaves the rule as it is, as before and as for GitHub,
  Forgejo and Linear: a host ending its own grant early is ordinary use, not the owner
  withdrawing consent.
- *A hand-out* never has a rule; revoking one is unchanged.

**Compatibility.** No schema, configuration, signed text or API change. An older page shows
its old confirmation text; the broker ends the rule whatever page asked.

**Tests.** `TestKeyGrantRevokeEndsItsRule`, `TestKeyGrantRevokeEndsTheRuleThatApprovedIt`,
`TestSigningGrantRevokeEndsItsRule`; the page and the mock in `web/test/dontaskagain.test.ts`.
