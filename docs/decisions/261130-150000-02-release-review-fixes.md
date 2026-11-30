Superseded in part by `261130-153000-01-templates-ttl-repin.md` (item 1: a `[ttl]`-only re-pin
keeps the command templates; `command_templates` is a list of set paths).

# Release 0.12.0: decisions made fixing the two release reviews

- Date: 2026-11-30
- Decided by: a contributor (AI agent), on the lead's list from two release reviews of
  `release/0.12.0` (no blockers)
- Status: built on branch `release/0.12.0`
- Supersedes in part: `261130-143000-01-release-exec-integration.md` ("Open": command templates
  after a re-pin, now decided below)

1. **A re-pin drops archived and revised SSH sets from command templates** (chosen over moving
   templates to a revision that waits for the owner's re-approval). The re-pin writes a new
   template revision per organisation without those sets; a template left without targets is
   deleted; the row's `plan_sha256` is `config-repin:<new fingerprint>` and the change is audited
   `exec_templates_repin`. Why: it is what the re-pin already does to approval windows and to
   every other auto-approval of those sets (they end), it needs no new template state, and a
   template signed for a target's old definition (or for a set later restored with the same
   deterministic ID) never approves anything on the new one. The owner adds a target back with
   an ordinary signed template change. Revised includes a `[ttl]` change, which revises every
   set. The signed review carries a fixed sentence about it (`command_templates`), and the card
   says that auto-approvals, command templates included, end. Tests: scenario A (an address
   change) and B (remove, then add back) in `TestRepinDropsSetsFromCommandTemplates`.
2. **Config-review card warnings.** `source_address: → false` gets a plain warning
   ("certificates for this target will work from any address, up to 1 h"), and a
   `max_ttl_seconds` of 3600 next to it is labelled as implied by `source_address = false`
   (unless set in the file: the review cannot tell the two apart). `exec_helper_user_owned →
   true` gets a warning that the login account can replace the helper.
3. **Standing re-derived on a revised target** whose high-risk or unbound status changed, in
   both directions, as for an added set (`!high_risk && !unbound`); the rest of the owner's
   policy row (durations) stays. `TestRepinRederivesStanding`.
4. **Unbound is visible after approval too.** The active grant on the Approvals page says the
   certificate is not bound to the requesting address (read from the certificate itself:
   `GrantSummary.not_address_bound`); the ntfy notice of such a request says so, and the Web
   Push names it with its own kind `ssh-unbound`.
5. **Unbound certificates keep `permit-pty` and `permit-port-forwarding`.** A target with
   `source_address = false` may be a general SSH server (any server that refuses the option),
   not only a forge; removing the extensions would make it unusable for a shell, and the
   address binding is the only thing that differs. The risk of a copied certificate is bounded
   by the one-hour cap and the individual tap instead.
6. **Server and page agree on batch eligibility:** an exec request with stdin is never batched
   or confirmed under an approval window (`ordinaryRisk`), as the page already decided.
7. **The push snapshot counts what the Approvals page lists:** Cloudflare requests are left out
   while Cloudflare is held for a configuration review, and maintenance tasks count only while
   the bastion feature serves. Held Cloudflare requests stay undecidable (making them deniable
   would need their card without the scope catalogue that is not set up while held); they
   expire, and revoking the host ends them. Documented in NOTIFICATIONS.md.
8. **A GitHub denial does not need a valid binding;** only an approval does (a denial grants
   nothing). Set, organisation and admission changes already end GitHub requests; a service
   revision change did not, and is the tested case.
9. Search indexes GitHub requests and exec target, user and command; the empty request list no
   longer says "Nothing is waiting" while enrolments or other cards wait.
10. Rolling back from 0.12.0 is documented in UPDATES.md: configuration keys 0.11.0 refuses,
    a re-pin makes 0.11.0 refuse a sealed store, exec rows to clear first (revoke exec rules).
11. Whether `SupplementaryGroups=aqmas-vet` opens the vetting socket under the broker's
    `PrivateUsers=yes` is not stated by systemd.exec(5): checked live when enabling, with a
    documented fallback (`socket_group = "aqmas"`).
