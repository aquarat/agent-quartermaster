Superseded in part by 261201-011454-02-relabelled-records-sealed-again.md (the "Values stay sealed" reasoning; relabelled records are sealed again at the next delivery)
# The owner drops and renames names at review; the passkey signs the outcome

- Date: 2026-12-01
- Decided by: the owner (that the review can deselect and rename), a contributor (AI agent)
  (how)
- Status: built on branch `envset-names`, not released

**A blocked name no longer fails the request.** An import or put (proposal, owner-device
draft, `aqmas_store_env`) may send one; it is sealed as sent and reaches the card marked
blocked, with the reason. The commit can be signed only after the owner drops it or stores it
under an allowed name.

**Any name may be dropped or renamed** on a proposal's or a draft's card: each sent name has a
box (keep or drop) and a "store as" field. The page shows the outcome live and refuses to ask
the broker while it is not committable.

**What the passkey signs** for `proposal-commit` and draft `commit`, always (empty or not),
next to the unchanged record: `drop` (sorted sent names not stored), `rename` (`[from, to]`
pairs sorted by `from`), and the outcome `result_changes`, `result_names`,
`result_withheld`. Flat keys and arrays of strings only: the page compares the canonical
using one list of keys, so nested objects would not be checked. The page computes the outcome
itself (`resolveReview`, its own copy of the blocklist) and the broker's canonical must equal
it; the broker recomputes it at challenge and at finish (`envset.Resolve`) and applies exactly
that. Rules: drop and rename name sent keys; a new name is well-formed, not blocked, not the
same name, not the final name of another kept key; renaming onto a name the set holds replaces
that value and the signed changes say `replace`; something must be left; an unset takes no
review.

**Values stay sealed.** A record's ciphertext is bound to the name it was sealed under. A
renamed record keeps that ciphertext and records the sealed-as name (`s`); it is opened with
that name and delivered under the new one. The broker never needs the bucket open to rename,
and the page never sees a value. (Anyone who can write the database could already seal new
values to the bucket's public key, so binding the label to the ciphertext was consistency,
not authenticity; the relabelling keeps the consistency through `s`.)

**The host learns the outcome.** A committed proposal carries `dropped` and `renamed` (absent
while pending, so the record the owner signs keeps its 0.11 shape, and absent when nothing was
changed). `aqmas set import|put` print them ("use the new names"); `aqmas_store_env` returns
them and the changes as committed.

**The owner's own forms** (Vault form, secret creation) hold the values in the owner's browser,
so dropping and renaming happen there before anything is sealed: a blocked name is shown as a
problem on its row and the save waits. What is signed is the final edit (`changes`), so no
mapping is needed. The broker refuses a form edit or secret with a blocked name (400).
