Partly superseded by 261205-110102-01-descriptions-review-fixes.md (items 2, 3 and 5).

# Descriptions on Vault items: choices made while building them

- Date: 2026-12-05
- Decided by: an AI agent (`describe` workstream), building items 10 and 11 and the owner's
  answer 2 of `261205-093808-01-cloudflare-items-and-descriptions.md`
- Status: built on branch `describe`
- Builds on: `261205-093808-01-cloudflare-items-and-descriptions.md` (nothing in it is
  superseded); the Cloudflare items of that record are built separately

1. **Signed shape.** The three Vault actions are `describe` (id: the set), `describe-accept`
   and `describe-discard` (id: the proposal). `old`, `proposed` and `new` are nested objects
   `{facts, text, url}` in the metadata (sorted keys at every level, as the rest of the Vault
   metadata), not strings; `old_revision` and `result_revision` count description revisions,
   not the set's. The target fields are the Vault's, with `kind` as descriptions name it:
   the application kinds, `ssh-target` for a set of the personal `fleet` service (its stored
   kind `ssh-ca` would mislead on a card), and the Cloudflare set kinds as stored. The host's
   reason is never signed (as for env proposals).
2. **Limits counted in code points** (1000, 40, 200), the link in bytes (300); "no space or
   line break at either end" is checked on `' '` and `'\n'` only, so Go and the page agree
   exactly (their Unicode trimming differs). A label may not contain `=` because the CLI's
   `--fact "Label=value"` splits at the first one; labels are unique within a description.
3. **A part left out keeps the current one.** A proposal's `text`, `url` and `facts` are each
   optional; the broker merges them with the current description at proposal time, so the
   card always shows a complete new description. `""` and `[]` clear a part; a proposal that
   changes nothing is 400.
4. **Any new revision ends every pending proposal for the item** as `expired`, "the
   description changed meanwhile": an accepted proposal (the record says so) and also the
   owner's own edit, because accepting a proposal made against an older description would
   silently undo the owner's change. Grants, requests and rules are untouched ("nothing ends"
   in the record is about those).
5. **Listing off: `--show` is `not_found`, proposing works.** Showing follows the listing
   switch exactly. Proposing needs admission only, so an admitted host can tell from the
   answer whether a path exists in its own organisation even with listing off: the trade-off
   env proposals already accept. The host's view of its own proposal never carries the current
   description, nor what the owner accepted when edited (`edited: true` says so; `--show`
   prints it where listing is on).
6. **Batch: accept as proposed only.** A Batch item is the exact text the proposal's own card
   would sign with `new` equal to `proposed` and `edited` false; editing and discarding are
   individual taps. Proposals of any host may share a batch (env releases stay one host per
   batch); the batch's one-organisation rule applies. Never under an approval window.
7. **A secret's note.** At every start a secret with a note or link and no description gets
   revision 1 from them (once). Every new revision of a secret's description writes the old
   columns: the note is the text's first line cut to 200 bytes, the link as is. `secret-create`
   writes revision 1 from its signed note and link. `secret-convert` keeps an env set's
   existing description: a note or link that differs from it becomes the next revision (the
   facts kept); with none given, the secret's columns take the description's.
8. **Proposal life.** Ten minutes, as env proposals; ended rows are forgotten a day after they
   would have expired (the hourly limit needs the last hour's rows). The sweeper and every
   decision end a proposal whose item went (binned or archived), whose host's admission
   ended, or whose base revision is no longer current, audited `describe_proposal_expire`
   with the reason. Purging an item deletes its descriptions and proposals.
9. **Audit names.** The owner's edit and an accepted proposal are both `vault_describe` (the
   latter with `host=`, `proposal=`, `edited=`); a discard is `describe_discarded`; a host's
   are `describe_proposed` and `describe_proposal_cancel`.
10. **Not vetted.** A proposal is not given to the vetting feed at all (no `vetAfter`), and no
    vetting input has a field a description could reach; a sentinel test checks both.
