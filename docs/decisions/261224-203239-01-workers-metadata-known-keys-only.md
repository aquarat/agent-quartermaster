# Cloudflare: a Workers upload's metadata may have only the keys aqmasd knows

- Date: 2026-12-24
- Decided by: a contributor (AI agent), from a finding of a security review of 0.27.0. The
  list of accepted keys awaits the owner's confirmation.
- Status: accepted, not yet released
- Changes: `docs/CLOUDFLARE.md` §4 ("Data bindings")

**Problem.** The data-bindings check of `cf.workers.deploy` and `cf.pages` read three keys of
a Workers `metadata` (or settings) object: `bindings`, `tail_consumers` and `migrations`.
Every other key passed unread. `streaming_tail_consumers` does what `tail_consumers` does (it
hands the script's logs to another script) and passed; so did the `outbound` Worker of a
dispatch namespace binding, a field of a binding that the check did not read. A deploy grant
for one script is limited to the data the owner listed for it in `worker_bindings`; a key the
check does not know is a way round the list.

**Decision.**

1. **Known keys only.** A `metadata` or settings object checked for a scoped grant (script
   upload, versions upload, settings and script-settings PATCH, the `_worker.bundle` of a
   Pages deployment) may have only these keys; any other is refused (403 `no_grant`, naming
   the key), as unknown Pages configuration keys and unknown binding types already are:
   - checked: `bindings`, `tail_consumers`, `streaming_tail_consumers`, `migrations`;
   - accepted as reaching nothing beyond the script: `main_module`, `body_part`,
     `compatibility_date`, `compatibility_flags`, `usage_model`, `capnp_schema`,
     `keep_bindings`, `keep_assets`, `assets`, `logpush`, `observability`, `placement`,
     `limits`, `containers`, `tags`, `annotations`.
2. **`streaming_tail_consumers`** is checked as `tail_consumers` is: each entry's `service` is
   the script itself or allowed as `service:<script>`. Both must be arrays (or null).
3. **`outbound`** on a binding: its `worker.service` is the script itself or allowed as
   `service:<script>`; an `outbound` without one is refused.
4. `streaming_tail_consumers`, `outbound` and `worker` join the strict-JSON field list, so a
   second spelling is refused.

Why each accepted key reaches nothing else: `keep_bindings` keeps bindings the script already
has (as the `inherit` binding does); `logpush` and `observability` send the script's own logs
to destinations set up on the account, not chosen by the upload; `assets` are the upload's own
files; `containers` names classes of the script; the rest are settings of the script's runtime.

**Where the list comes from, and its risk.** The keys are those of Cloudflare's script upload
and settings API and of wrangler's upload form as the contributor knew them; they were not
compared with a current wrangler or exercised against Cloudflare here. A key missed, or one a
later wrangler adds, makes a deploy that sends it fail with a refusal that names the key: it
fails closed, and the remedy is to add the key here after reading what it does. Wrangler's
`unsafe.metadata` (arbitrary keys) is refused by design. `cf.admin` is not limited, as before.
For the owner: the alternative is to read the further keys known today and let unknown ones
pass, which is what let `streaming_tail_consumers` through.

**Not done.** The fields inside a binding are still read by name per binding type (with the
alias list of `bindingAliases`); an allow-list of fields per binding type would be the same
idea one level down. `observability`'s nested settings are not read.

**Rollback.** No configuration or schema change. An older aqmasd passes unknown keys again.

**Tests.** `TestWorkerMetadataKeys` (it names every accepted key in one upload and fails when
the list and the upload differ in size).
