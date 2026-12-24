# LLM vetting: a host's Cloudflare writes become inputs only up to a bound

- Date: 2026-12-24
- Decided by: a contributor (an AI agent), fixing a finding of a security review of 0.27.0;
  the numbers (item 2) await the owner's confirmation
- Status: built, not yet released
- Refines: `docs/LLM-VETTING.md` §3 and §4 ("each write through the proxy, forwarded or refused")

**What was wrong.** Every write through the Cloudflare proxy, and every write it refused with
an audit row, became a vetting input. The proxy's own limit is hundreds of calls a minute per
host, and a write that no grant covers is refused with an audit row, so an enrolled host with
no approval at all could produce inputs far faster than the vetters answer them. Each input is
a call per vetter and prompt with text the host chose (path and query). Within minutes the
vetters' queues were full: cloud calls ran without pause (no cap is the default), and every
other host's and organisation's inputs were recorded as stale with no vote. Shadow votes
decide nothing, so this was cost and spoiled study data, and later phases are to be decided
from that data.

1. **The bound is per host and applied before the event is queued** (`vetFeed.admitWrite`,
   called by the proxy's hook). Nothing is built, stored or sent for a write over the bound; it
   is counted with the dropped events the Shadow votes page shows ("by the broker"). The
   proxy's answer, its audit rows and its notices are untouched.
2. **20 forwarded and 20 refused writes per host per ten minutes.** Why these: with the
   default concurrency the vetters answer a few inputs a minute, and a call waits at most
   thirty minutes before it is skipped as stale; one host at its bound (4 inputs a minute for
   as long as it keeps up) cannot fill a queue of 4096 calls by itself, and at a few US cents
   an input it costs at most a few dollars an hour. Twenty writes in a row are enough to
   see a batch of DNS or tunnel changes whole. The numbers are constants (`vetWriteLimit`,
   `vetWriteWindow`), not configuration: a new key would be refused by an older broker.
3. **Refused and forwarded writes are counted apart.** A host could otherwise send refused
   writes first so that the writes it then makes under a grant are never vetted. That changes
   nothing today, and would matter if a later phase used these votes as a tripwire.
4. **Not chosen.** Leaving refused writes without a grant out altogether: they are the writes a
   compromised host is most likely to try, and the study wants them. Sampling: a bound is
   simpler to reason about and keeps the first writes of a burst, which sampling may not. A
   limit across all hosts: one host could then use up every other host's room, which is the
   fault being fixed.
5. **The hook recovers from a panic.** It runs in the proxy's request goroutine after the
   upstream write; with a lock and a map in it now, it gets the same `recover()` as every step
   of the feeder, so that "no error from vetting can reach a handler" holds there too.

**Limits of this.** Several hosts acting together can still add up to more inputs than the
vetters answer; each is bounded, and calls that wait longer than thirty minutes are skipped as
stale, as before. The other kinds are not changed: this is about writes, which need no request.

**Tests.** `TestVettingCloudflareWritesBoundedPerHost`, `TestVettingWriteHookRecovers`.
