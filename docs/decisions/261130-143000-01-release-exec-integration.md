Superseded in part by `261130-150000-02-release-review-fixes.md` (the "Open" question: a re-pin
now drops archived and revised SSH sets from command templates).

# Release 0.12.0: exec next to config review, unbound targets, Web Push and shadow vetting

- Date: 2026-11-30
- Decided by: a contributor (AI agent), integrating `ws/exec-kind` on `release/0.12.0` after
  `ws/web-push`, `ws/config-review`, `ws/target-source-address` and `ws/llm-vetting-study`
- Status: built on branch `release/0.12.0`

**Exec is wired into shadow vetting** as `docs/LLM-VETTING.md` §3 asked of the exec kind:

- `Server.vetExecLookup` (exec.go) is installed as `vetFeed.execLookup` when vetting is
  configured. It returns target, login user, the exact command, reason and requester. The
  command is the canonical argv text the owner signs (a compact JSON array): a space-joined
  string would not be exact for words that contain spaces. `parsed` carries the exec kind's own
  analysis: argv, cwd, env (public values, signed and shown on the card), stdin's size and
  SHA-256 but never its bytes, flags, tier and template. Both fields are withheld with group
  `commands`.
- `handleCreateExec` calls `s.vetEnqueue("exec", id)` after its transaction commits, for every
  exec request (waiting for the owner, or approved by a template or rule), as the SSH handler
  does for SSH requests.
- The vetting side gained what exec needed beyond the lookup: `vetExec.DecidedBy` gives
  `facts.decision_path` (`standing-rule` for an exec or SSH standing rule, `policy-auto` for an
  `auto` template, else `owner`); the label of a template-approved request is `policy-auto`
  (the decision note is "approved by template:NAME", which the labeler did not know); the
  catch-up after delivery failures now rebuilds exec requests too (it listed only ssh,
  cloudflare and bastion rows of `requests`). Test: `TestExecVetting`.

**Config review holds exec with its SSH target.** Exec runs on an SSH target, so a target held
for review gets no exec request (409 `config_review` to admitted hosts, through the same
`resolveTarget`), no exec approval (`bindAction` checks the hold for kind `exec` too), no exec
certificate (`issueExecGrant`) and no delivery of one already issued (`execStatus`). Test:
`TestExecHeldForConfigReview`. Setting `exec_helper` (or the other exec keys) on a cut-over
broker is a target change like any other: the review lists the keys by TOML name; unset keys
are omitted from the fingerprint, so existing pins stay valid (`TestDiffExecKeys`).

**No exec on an unbound target.** Exec certificates always carry `source-address`
(`261130-124500-01-exec-kind.md`); a target with `source_address = false` offers no exec
(`Target.Exec`), and `exec_helper` on such a target is a start-up error, as it is with a
`principal` override.

**Web Push.** A pending exec request goes through `announce` (ntfy as before and a Web Push
snapshot), with push kind `exec` ("to run a command") in `push.go` and `web/src/pushPayload.ts`.
The push snapshot already lists exec rows (they are `requests` rows).

**Merged text and UI.** API.md keeps both new sections (LLM vetting, then Exec), with the
vetting input's `exec` row updated to what is built. The page keeps the unbound SSH checks and
the exec checks side by side (batch/window refusal, certificate profiles); the migration plan's
target shape lists `SourceAddress?` and the four `Exec*?` keys in struct order; the mock serves
both the config review and exec.

**Schema.** None of the five branches moves `PRAGMA user_version`: Web Push
(`push_subscriptions`), vetting, exec (`exec_requests`, `exec_templates`) and config review
(`config_repins`) create their tables idempotently beside the numbered ladder, and exec
replaces the `personal_requests` view once when a cut-over store opens; no other branch
changes that view. No renumbering was needed.

**Open (not changed here):** an `auto` command template keeps naming a target's set when a
re-pin archives that set; if the target is later added back (same deterministic set ID, a
reviewed change) the template applies again, although config review says a restored set
"starts from the default policy". The owner should decide whether a re-pin should also drop
archived sets from command templates (a new template revision) as it does for approval windows.
