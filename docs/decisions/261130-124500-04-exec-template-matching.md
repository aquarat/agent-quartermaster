# Template syntax and a deterministic match

- Date: 2026-11-30
- Decided by: a contributor (AI agent)
- Status: proposed (Phase 1 design, `docs/EXEC.md` §7); awaiting review

A template is a fixed-length argv in which a word may hold **one** placeholder `{name}` with
literal text around it, plus typed parameters: `enum` (listed values), `int` (canonical
decimal in a range), `name` (`[A-Za-z0-9][A-Za-z0-9._@:+-]*`, bounded) and `path` (clean
absolute path under listed prefixes). No type accepts a value starting with `-`. No free
regular expressions, no optional or repeated words, no normalisation of the request: a
request matches when it has the same number of words, every literal word is equal byte for
byte, and every placeholder word has the literal prefix and suffix around a valid value; `cwd`
must be equal and a request with `env` never matches.

Approval per template: `auto` (no tap) or `tap` (a card labelled with the template). An `auto`
match approves only when the SSH CA is open, held by an exec-templates hold that a tap re-arms
after a restart or Close all (as Cloudflare auto-approval does), and only within caps (per
template and host, default 60 an hour; per host 120 an hour); otherwise the request becomes a
card that names the template. Several matches: auto wins; the smallest template id is recorded.
The template id and revision are stored with the request and grant and audited
(`exec_auto_approve`).

Why: the decision must be a pure function the owner can predict from the template text, that
the broker re-evaluates in the issuing transaction, and that a later model vetter cannot widen.
Typed parameters with no leading `-` close option injection; fixed arity keeps the match
unique.

Replaces: nothing.
