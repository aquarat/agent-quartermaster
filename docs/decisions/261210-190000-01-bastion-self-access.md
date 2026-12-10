# Root on the bastion from any Personal host, approved twice; the bastion by name or address

- Date: 2026-12-10
- Decided by: the owner ("any enrolled host in personal should be allowed to request access to
  the bastion as aquarat … superior to unlocking the emergency key … aqmas should ask me to
  double approve"; a Setup switch, two taps with any passkey, admin by default under the
  admin account's own name; the admin account configurable at setup, defaulting to the
  user who installed aqmas); a contributor (AI agent) for the form
- Status: built, not released
- Changes: `docs/BASTION-ACCESS.md` §4 rule 1 (who may ask), adds rule 1a (two signatures),
  §9 (the CLI)

**Who may ask.** Root's allowlist (`/etc/aqmas/bastion-allow.json`, written only by the
signed `bastion-allow` Setup task) gains a second form: `{"hosts":[],"any_personal":true}`.
Then any host admitted to the personal organisation at the moment it asks (and again at
the challenge and at apply) may ask for a root session, from its own address. The task
writes the admin account's principals line without `from=` (and root's own exec line
without it), so sshd keeps to the certificate's `source-address`, which the broker sets to
the asking host's address. A list and "any" are exclusive. The old form is unchanged and
still the default; an old allowlist file reads exactly as before.

The trade-off, said on the confirmation: until now root alone held the list of addresses a
root certificate works from, so a broker with its SSH CA open could not mint an admin login
for an address root had not allowed. With "any", the broker's word decides the address. The
CA is not only open for a tap's instant: auto-approval rules, approval windows and a
command's automatic hold keep it open, and while they do a compromised broker needs no tap.
It is root's choice, made with a pinned-passkey tap, reversible the same way.

Limits on "any" (from the security review): commands as root (`aqmas exec` on the bastion,
one tap each) stay with an explicit list, so none are allowed in "any" mode and root's own
principals file is not written; on a broker not switched to organisations, where "admitted
to Personal" means nothing, "any" allows nobody; an expired or revoked enrolment never asks.

**Two signatures.** Approving a root session on the bastion takes two taps, any passkey:
`approve` (the existing text, "Step 1 of 2") records the choice (duration, close first) in
`bastion_first_approvals` and leaves the request waiting; it opens no bucket, issues nothing,
alerts nobody, and is audited `bastion_root_first`. `confirm` (a new action, valid only for a
root session on the bastion, "Step 2 of 2", the red block shown again with the close choice
read-only) must repeat the choice within five minutes and does everything the single
approval did (it is the tap that opens the SSH CA; the page refuses a bucket tap on step 1): opens the SSH CA for the instant, closes buckets,
issues, audits `bastion_root`, alerts. The sheet goes from the first to the second by itself
(reading the request again, so the open-bucket list is the current one); a card approved
once offers "Confirm root session (2 of 2)…". Denying ends both. Inspect sessions and
commands as root keep one tap.

**The bastion by name or address; the level by user.** `aqmas ssh|mosh HOST` where HOST is the
bastion's name or address (as `GET /v1/bastion` reports them) is a bastion session. Without
`--level`, the login user decides: the admin account is root, the inspect account inspect.
With no user typed, an interactive session under the admin account's own name is root, a
command is always inspect (what agents run to read logs: `aqmas ssh bastion --why … -- logs
aqmasd`, which must not turn into a root request on the owner's own machines), and any other
account is inspect. Root is chosen without being named only when stdin is a terminal (a
person): an agent's session stays inspect unless it names the admin account or `--level root`.
`aqmas mosh` works for root sessions (the one-use certificate starts
mosh-server; mosh-server and its UDP ports are the bastion's own business).

**The admin account.** It stays a field of "Allow aqmas access to the bastion". The bastion
installer now records the account that ran it (`SUDO_USER`, not root, an existing account) in
`/etc/aqmas/installed-by` (root:aqmas 0640, never overwritten), and the form defaults to it.
An installation from before has no such file; the field is then empty until typed, or the
file can be written by hand.
