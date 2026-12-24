# SSH target proposals: where the broker's key reading connects, and whose words reach the card

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a security review of 0.27.0. Points 3 and 4 are
  the owner's to confirm
- Status: accepted, not yet released
- Builds on: `261206-130000-01-ssh-target-proposals.md` (items 4, 10 and 13), which stays as
  written
- Changes: `docs/API.md` "SSH target proposals", `docs/HOSTS.md`, `docs/AGENTS.md`

**What was wrong.** A host admitted to the personal organisation chooses the address and port
of a proposed target, so it chooses the machine the broker talks to when the owner opens
**Review…**. Two things followed.

- The rule of item 13 (no loopback, unspecified, link-local or multicast address) looked only
  at an address written as an IP. A name was accepted whatever it resolved to on the bastion,
  and the broker then opened its connection there.
- When the reading failed, the error text went to the card inside the broker's own sentences
  ("The broker could not reach the target (…)"). An SSH error quotes what the other side sent,
  at any length. The text was not signed, so nothing wrong could be pinned by it, but it stood
  in the broker's voice next to the one warning that matters on that card.

**1. The rule is applied to the address of every connection the reader makes.** The reader
checks each address just before the socket connects, after the name was resolved on the
bastion (`net.Dialer.Control`): there is no second lookup that could answer differently. One
refused address refuses the reading, even where another address of the same name would have
answered. Nothing is resolved when a host proposes: item 4 (an admitted host cannot make the
bastion connect anywhere by itself) covers a lookup too. `localhost` and names under
`.localhost` are refused at the proposal, since they are loopback by definition.

**2. A refused address cannot be approved, whatever key the agent gave.** It is a problem on
the card, not a failed reading that leaves the agent's key standing: item 13 says such
addresses are refused. The proposal can name the machine's own address instead. A name that
resolves differently on the bastion and on the hosts (the bastion's own name in its
`/etc/hosts`, split DNS) is refused on the bastion's view, which is the one the broker acts on.

**3. A failed reading is one of a fixed set of the broker's own sentences** (`scan_error`),
with its kind in a new field, `scan_result`: `no_answer`, `answered` or `address`. Nothing the
machine sent is repeated on the card, in the preview answer or in the log. The cost: the
detail of an unusual failure (which algorithms a legacy device offered) is no longer shown;
"no algorithm in common" is its own sentence.
*Alternative for the owner:* keep the machine's text, cut to about 200 bytes and passed
through the filter for a host's reason, shown apart from the broker's sentences and labelled
as the machine's.

**4. The agent's key may still be pinned unchecked when a machine answered without a key**,
and the card now says that this is what happened instead of "could not reach". Item 4 gave
one reason for pinning the agent's key (the bastion may be on another network path); a
machine that answers is not that case, but a device whose SSH the broker's library cannot
negotiate with is a real one, and refusing would send it back to a file edit. Refusing would
also not stop a dishonest proposer, who controls the machine at the address and can have it
present the key it gave.
*Alternative for the owner:* refuse (`supplied` only when nothing answered).

**5. A key the broker reads is held to the RSA floor** an agent's key already had (2048
bits). With no key from the agent, a smaller one is a failed reading (`answered`); with one,
it is a mismatch as before, since the agent's key cannot be that key.

**6. One reading unless a machine answered.** The second reading with the usual key types
(item 10) is made only when the first got an answer without a key. A refused connection, a
timeout or a refused address is not asked twice.

**Compatibility.** `scan_result` is new in `TargetKeyCheck`; `match` keeps its five values and
the signed text is unchanged (`host_key`, `host_key_check`). An older page shows a refused
address as `supplied` with a problem, and cannot approve it. The broker's own `Server.keyscan`
is unchanged in shape.

**Not exercised.** Resolution through a real resolver (the test uses `localhost` from the
hosts file); a real legacy SSH server.

**Tests.** `TestKeyscanRefusesLocalAddresses`, `TestKeyscanFailuresAreTheBrokersWords`,
`TestTargetProposalScanFailures`; `TestKeyscan` now reads its loopback server through the
reader with every address allowed, and expects "connection refused" for a closed port. Web:
"the key box says why the broker read no key".
