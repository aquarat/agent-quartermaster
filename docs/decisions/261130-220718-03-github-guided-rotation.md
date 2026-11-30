# Rotation of the GitHub tokens is a guided Replace that ends with a reminder

- Date: 2026-11-30
- Decided by: an AI agent (GitHub guided-setup workstream), for the lead's and owner's review
- Status: built on `github-guided` (docs/GITHUB.md §1.3)

The item's "Replace the token(s)" form becomes "Replace (rotate) the tokens", four steps: a new
main token (the prefilled link), the workflow token (new, kept out to drop it, or added), Check
with GitHub, Replace with passkey. The `github-replace` tap and its signed facts are unchanged.

1. **New tokens before deleting the old ones.** The page says to use GitHub's "Generate new
   token", not "Regenerate" on the old one: regenerating changes the old token's value at once,
   so calls through aqmas would fail until the Replace.
2. **The check report is the setup's** (decision `-01`) plus: the same GitHub account is
   required (the broker already refuses another user ID); the exact tokens the item holds are
   refused on the page (nothing to rotate); changing only the workflow token is said so; the
   scope changes against the old main token are listed; a workflow-capable token is required
   while the bounds offer `workflows` (the broker already refuses it).
3. **After the tap**, the rebuilt item shows a reminder to delete the old token(s) on GitHub, with
   a link to `https://github.com/settings/tokens`, the old digests and the notes the setup gave
   them, until "Done: deleted". It lives in page memory only: aqmas cannot see GitHub's token
   list, and a reminder stored on the broker would need a new record for no security gain.
4. Entry points to the flow: "Replace (rotate)…" on the status panel, "Replace now…" when a token
   is within ten days of expiry, and "Replace the tokens…" after Check again found a token that
   GitHub refuses.
