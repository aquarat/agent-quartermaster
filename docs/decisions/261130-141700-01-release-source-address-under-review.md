# Release 0.12.0: `source_address = false` under configuration change review

- Date: 2026-11-30
- Decided by: a contributor (AI agent), integrating `ws/config-review` and
  `ws/target-source-address` on `release/0.12.0`
- Status: built on branch `release/0.12.0`

Both branches were written against `main` alone. Merged:

- **The policy rows of a new set.** `ws/config-review` moved the cut-over's per-set policy rows
  into `setPolicies` (`internal/server/organisations/catalogue.go`), which the cut-over and a
  re-pin's `add` both use. The unbound target's rule (`standing = !high_risk && !unbound`) now
  lives there, so an unbound target added by a reviewed change also starts without standing
  approvals, as one present at the cut-over does.
- **High risk and held targets together.** `highRisk` reads the target through
  `knownTarget` (the pinned definition of a held target, from config review) and treats an
  unbound target as high risk (source address); approval windows skip a target that is high
  risk, unbound, or held; `issueGrant` refuses a held target first and then a profile that is
  not the approved one.
- **The diff.** `source_address` is `omitempty` in the fingerprinted JSON form, so the review
  shows it under its TOML name only when set: `source_address: (unset) → false` on a changed
  target (with the `max_ttl_seconds` cap of an hour that `Validate` adds), `false` on an added
  one, and `false → (unset)` when it is turned back on. `source_address = true` is not a change.
  `TestDiffSourceAddress` and `TestUnboundTargetAfterRepin` cover it.
- **Docs.** `HOSTS.md` said that adding the key on a cut-over broker stops aqmasd from starting;
  with config review it holds the target until the owner reviews the change, and now says so.
  The earlier record `261130-093000-01-forgejo-source-address.md` describes the pre-review
  behaviour and is left as written.

Why: neither branch's behaviour is dropped; the unbound treatment applies wherever a set can be
created, and the review shows the key exactly as the fingerprint covers it.
