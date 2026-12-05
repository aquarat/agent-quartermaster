# Descriptions on Vault items: fixes after an independent review

- Date: 2026-12-05
- Decided by: an AI agent (`describe` workstream), on an independent review of the branch
- Status: built on branch `describe`
- Amends: `261205-103715-01-descriptions-build-notes.md` items 2 (the link rule), 3 (what a
  proposal holds) and 5 (what a host learns with listing off); the rest stands

1. **A host's proposal holds only what it sent.** The broker stores the parts sent (`sent`)
   and the base revision; the complete description (`proposed`) is derived for the owner at
   view, review and finish time (the base revision is current whenever a proposal can be
   decided, so it is the same text). The host's answers (propose, poll, cancel) carry `sent`,
   never anything of the current description or of what the owner accepted instead. Before
   this, a host with listing off read the current description back through its proposal.
2. **No answer depends on the current description where the host may not read it.** Only
   the parts sent are checked; the five-pending and hourly limits come before anything else;
   a proposal that changes nothing is refused only where listing is on, and otherwise waits
   (and counts) like any other, so a host cannot probe the stored text, link or facts. A kept
   part stored before today's rules (a migrated note, a link from an earlier rule) never makes
   a proposal fail: the owner's view says `problem`, the card and the item page name it, the
   owner edits it before accepting, and the Batch does not offer such a proposal.
3. **One link rule, one expression.** Go's `url.Parse` and the browser's `URL` disagree on
   ports, escapes and hosts, so both sides now run the same regular expression
   (`describe.LinkRE`, `LINK_RE`) and nothing else: lower-case http(s), a DNS name, IPv4 or
   bracketed IPv6 host, a port 1 to 65535, ASCII URI characters with valid `%XX` escapes. The
   shared vectors carry the edge cases (ports 0 and 99999, `%zz`, `%` in the host, `#%`,
   non-ASCII, user info, trailing dot, ...). Links accepted by the earlier rule that fail
   this one are such stored parts (2).
4. **One proposal per item in a Batch** (accepting one ends the others): the broker refuses
   two up front with 400, and the panel disables the item's other boxes once one is ticked.
5. **Cards redraw for a changed description only when not busy**: a section mid-tap is left
   alone and drawn at the next poll after it settles (it used to be redrawn at once).
6. **The form trims only what the broker refuses at the ends** (a space or a line break), so
   opening the editor and accepting signs the proposal as proposed (`edited: false`).
7. **`--show` answers exactly for what the host catalogue lists**: not an env set with
   nothing stored, a target held for a configuration review, or Cloudflare while it is off
   or held.
8. **Downgrade.** An earlier binary converting an env set that has a description into a
   secret writes its note and link only to the old columns. At every start the broker takes
   such a note or link (columns written after the newest description, and saying something
   else) as the next revision, written by the owner at the conversion's time, facts kept.
   `secret-convert` on this binary audits the proposals it ends. Migrated notes and links
   are not checked against today's rules when stored; they show up as in 2.

## Note after the final review (2026-12-05)

- **The `describe_proposals` column `proposed` became `sent`** inside its `CREATE TABLE IF NOT
  EXISTS` without a migration (commit 8561e79). A store made by the build before that commit
  would keep the old column and fail on every proposal; that build never ran outside tests, so
  no migration was added. A store from it should be recreated, not upgraded.
- **With listing off, a host's proposal answers say nothing about the description**: no
  `base_revision`, and `ended` instead of "the description changed meanwhile" (amends item 1:
  the host's view also left out what changed).
- **Cloudflare items**: described as kind `cloudflare-proxy`; `--show` lists them while the
  item is served; their descriptions and pending proposals go with the item when it is removed
  (`261205-105612-01` item 22).

