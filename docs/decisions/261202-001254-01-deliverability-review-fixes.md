# Checkout files and the ntfy reveal: fixes from the review

- Date: 2026-12-02
- Decided by: a contributor (AI agent), from an independent review of branch
  `env-deliverability`
- Status: built on branch `env-deliverability`, not released (documented as 0.15.0)
- Amends: `261201-234500-02-file-deliverability-before-the-card.md` (item 1),
  `261201-234500-03-ntfy-subscribe-reveal.md` (items 2 and 3)

1. **One host string for the ntfy reveal.** The view showed the URL's host name, the
   challenge and finish compared it with host and port, and the page matched the revealed
   result on the JavaScript `URL().host` (lower case, punycode, with a port). A topic URL with
   a port got 409 every time; one with an upper-case or IDN host was revealed, audited and
   announced, and then not shown. Now one broker helper (`ntfyHost`: the host name as the
   URL writes it) feeds the view, the signed text and the finish check, the page sends back
   the view's string, and it keeps the revealed result for the `host` the finish answered.
   Tests cover a port, upper case, punycode and a Unicode host.
2. **The reveal is bound to the topic, not only its host.** `aqmasd notice-topic` can change
   the topic on the same host between the challenge and the tap. The broker keeps the SHA-256
   of the whole topic URL in the challenge record (its object ID, `ntfy-reveal:HEX`) when it
   issues the challenge, and the finish refuses (409) when the current topic hashes otherwise.
   The signed text names the host only. *Amended the same day after a re-check:* the first
   version put `topic_sha256` into the signed text. The page could not verify it, and any
   owner session (a stolen cookie too) got it with no tap, no audit and no notice, so a short
   or legacy topic could be guessed offline around the tripwire. Nothing about the topic but
   its host now reaches the page before the tap.
   The page also forgets a revealed topic at every reload of the view except the one that
   directly follows the reveal (it keeps it for the host it sent, which the signed text
   names), so a topic rotated on the same host is never shown from memory. The finish reads
   the topic once and derives the host from that value. `aqmasd notice-topic` refuses a URL
   that is not valid UTF-8.
3. **An unrecognised file class is "unknown".** `parseRecords` refused a record list whose
   `f` it did not recognise, and the same parser serves delivery, release and rekey. The
   class is advisory: an unknown value is now read as no class (unknown), and a rewrite of
   the revision drops it.
4. **Smaller.** The file-release card no longer claims what the host asked for ("Written
   single-quoted (NAME='value')", with who reads that); the broker's `needs_quote` message says
   that `--quote` needs aqmas 0.15.0 or later on the host (the CLI's own refusal, from a CLI
   that has `--quote`, does not); the CLI acts on and prints only names of
   the set from `file_delivery` (well-formed, sanitised; `aqmas ls` too); the page names a
   malformed %-escape in a topic URL instead of throwing.
