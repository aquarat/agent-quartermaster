# Decision log

One file per decision, the owner's or a contributor's (human or AI agent), named
`YYMMDD-HHMMSS-NN-title.md` in UTC; `NN` breaks ties when two are written in the same second.
Each record says who decided, what, why, and what it replaces. A record is never rewritten
once committed: when a decision changes, add a new record and mark the old one
`Superseded by <file>` in a line at its top.

Read the log before changing behaviour it covers, and add a record for every decision you make
while working on aqmas (design choices included, not only the owner's). Records before
2026-11-30 were not kept here; the design documents (`DESIGN.md`, `ORGANISATIONS.md`, ...) hold
those decisions in their "owner decisions" sections.

## Cloudflare guard rails: what they read (security review of 0.27.0)

- `261224-202148-01-dns-checks-use-cloudflares-zone-name.md`: the DNS guard rails, the `name`
  glob of `cf.dns.edit`, the `dns-name` snapshot and the purge check compare names with the
  zone's name as Cloudflare reports it, never with the configured name (the owner's label,
  which need not be the DNS name); without Cloudflare's answer, or with a name that is no
  plain ASCII hostname, nothing is written; a `name` glob is written under the configured
  name and means the names below the DNS name (awaits the owner's confirmation, as does
  purge now working in a zone under another name).
- `261224-202430-01-access-app-of-a-protected-hostname.md`: `access-protected-hostname` also
  reads the app being changed: the Access app of a protected hostname is not moved, changed or
  deleted through aqmas, its app-level policies are not written, and a reusable policy or
  group it uses is not changed or deleted (awaits the owner's confirmation: repairing such an
  app now needs the dashboard or a card for the one call).
- `261224-202955-01-protected-ruleset-rule-stays-as-it-is.md`: a rule that matches a
  protected hostname is compared whole with its earlier version, not by four known fields: it
  may change its description and the names in its `http.host` conditions and be disabled,
  nothing else (`ratelimit`, `logging`, a dropped condition, a PATCH's `position`); such rules
  keep their order among themselves; a rule PATCH whose body could be a whole rule is judged
  both as a merge and as the whole rule, since which Cloudflare does was not tried (awaits
  the owner's confirmation).
- `261224-203239-01-workers-metadata-known-keys-only.md`: a Workers `metadata` or settings
  object checked for `cf.workers.deploy` or `cf.pages` may have only the keys aqmasd knows
  (the list is in the record and awaits the owner's confirmation; another key is refused by
  name); `streaming_tail_consumers` is checked as `tail_consumers`, and a binding's
  `outbound.worker.service` as a service.
- `261224-203442-01-guard-rail-card-texts.md`: what a card says `access-protected-hostname`
  and `ruleset-protected-hostname` protect names the two additions above (Go table and the
  page's, word for word); not in the pinned fingerprint, in no signed text.
## Toolchain and release workflows (security review of 0.27.0)

- `261224-202716-01-go-1-27-5-toolchain-pin.md`: Go 1.27.5 is the pinned toolchain (six
  standard-library advisories in 1.27.4) and `go.mod` follows the pin; the installer builds
  with the toolchains already on the bastion and never with the candidate's, so a bastion on
  an earlier release replaces `/opt/aqmas-tools` by hand before it can install a release with
  the new pin (procedure in `UPDATES.md`); a toolchain change through the page is left to the
  owner.
- `261224-202716-02-private-name-check-from-a-secret.md`: both release workflows run
  `make check-private` with patterns from the Actions secret `AQMAS_PRIVATE_PATTERNS`; without
  it the step says that nothing was checked and passes; with it a match, or a pattern git
  cannot use, fails the build; the log gets file names only.
- `261224-202716-03-release-workflow-tests-and-second-builder-environment.md`: both
  workflows run the UI flow tests (`AQMAS_WEB_DIR`) and install web dependencies without
  package scripts; the second builder's tests start with an empty environment (`env -i`); its
  image stays named by tag until the owner pins a digest read from the registry.
## Updates and the bastion's units: review fixes (unreleased)

- `261224-204213-01-agent-port-restriction-is-the-operators.md`: nothing in the installer
  keeps the agent API's port to the LAN (the printed firewalld rule only opens it, the example
  listens on every interface, the shipped nft table is installed by nothing); the installer's
  text, the example and DESIGN.md now say so and give the two ways to do it; the installer
  still performs no network step (the owner's to decide).
- `261224-204036-01-tunnel-unit-unprivileged.md`: `cloudflared-aqmas.service` runs cloudflared
  as an unprivileged dynamic account and hands it its configuration and tunnel credentials as
  systemd credentials (the files stay root's; the credentials file gets a fixed name), with
  the hardening of `aqmasd.service`; existing installations change the unit by hand
  (`docs/UPDATES.md`); not exercised under systemd; answers DESIGN.md's open question.
- `261224-203611-01-update-diff-binary-files.md`: git treats a file with one NUL byte as
  binary and leaves its content out of a patch, while a shell still runs it; the update card
  now has the change of every such file in its diff as text, first, names those files above
  the diff and warns about one that changed between text and binary (new API field `binary`);
  only images, by name, stay listed by size (awaits the owner's confirmation, as does showing
  such a release instead of refusing it).
- `261224-202744-01-failed-rollback-is-a-failure.md`: a rollback that fails ends the
  installer with an error in every pass; the runner takes a rollback journal that is still
  there as a failed restore whatever the exit status, counts the attempts and after six sets
  the journal aside (`pending-rollback.json.stuck`), which ends the restarts of aqmasd; no
  new task runs until a person has dealt with it (that last part awaits the owner's
  confirmation).
## Sealed store: what a wipe reaches, what a database writer is caught by (security review, after 0.27.0)

- `261224-202054-01-key-scalars-read-from-the-locked-page.md`: a scope key, a bucket key and
  a KEK are used from their locked page (the P-256 multiplication through `crypto/elliptic`
  under the standard library's HPKE, key pairs generated in the page, the cipher object's
  copy of a KEK cleared), so wiping the page removes the key; no format change. The
  documents say what is still not wiped (what the libraries derive per message, stack
  copies, a tap's packet and transport key) and that Close all does not empty the process.
  Awaits the owner: building with the runtime's experimental secret mode, which would erase
  those too; whether the root-session card should say it.
- `261224-203218-01-close-all-drops-vault-secrets-in-transit.md`: Close all, the close
  before a root session and shutdown drop the Vault's pending ceremonies (a generated key is
  cleared, an upload's key and packet released); a ceremony in progress starts again.
- `261224-203330-01-substituted-keys-stated-not-detected.md`: a database writer's
  substituted scope key is refused at the next open, a substituted bucket key is not, and a
  writer who restores the row first is seen in neither case; `docs/BUCKETS.md` says so, and
  names the one way a value is delivered under another name of its set (`s`). No code or
  format change. Awaits the owner: a stored tag over each bucket's public key instead.
## CLI and MCP server: fixes from an independent review (after 0.27.0)

- `261224-202252-01-env-groups-paths-and-shell-records.md`: in a multi-set release the CLI
  refuses an approved path that is not `org/service/set` (a regex selector could match one,
  and `aqmas checkout` then stopped with a panic); `aqmas checkout-shell` of several sets
  checks for a shell checkout that was never checked in before the request (sets named
  outright) and before the first collection (every approved set), as the one-set form does.
- `261224-202526-01-mcp-duplicate-request-id.md`: `aqmas mcp` refuses a `tools/call` whose
  id belongs to a call that is still running (`-32600`); it used to replace the first call's
  entry, after which `notifications/cancelled` withdrew neither.
- `261224-202844-01-mcp-command-session-and-timeout.md`: a command an MCP tool runs on the
  host leads a session of its own; `timeout_seconds` and a cancelled call kill its whole
  process group; a command that ended while a process it started holds its output is a
  completed call with a `warning` (that process is left running); an error that comes back
  after the approval deadline is an approval timeout only when the wait itself was ended.
  The session (rather than a group only) and leaving the process running await the owner's
  confirmation.
- `261224-203128-01-enable-updates-stale-token-copies.md`: "Enable self-update" removes
  `.old` copies of release-reading tokens that an earlier run left behind before it stages
  new ones; a run that failed before its own switch used to roll back to them (an older
  token, or none).
- `261224-203350-01-get-to-a-terminal.md`: `aqmas get` refuses a terminal before the owner
  is asked unless `--print` is given, and never writes a value holding control characters
  (escape sequences) to a terminal; captured or redirected output is unchanged. Awaits the
  owner's confirmation.
- `261224-203552-01-checkout-holder-environment.md`: the detached holder of a checkout is
  started with `HOME`, `USER`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `AQMAS_CONFIG_DIR` and
  `AQMAS_CACHE_DIR` only; it used to keep a copy of the caller's whole environment for the
  life of the checkout.
- `261224-203901-01-refused-server-certificate-is-not-an-outage.md`: a server certificate
  the pinned CA does not vouch for is still exit 5 but says so, is not retried while
  waiting, and no cached SSH or inspect certificate is used in its place (an unreachable
  server still allows that). Awaits the owner's confirmation.
- `261224-204321-01-ssh-ca-before-the-request.md`: `aqmas ssh`, `aqmas cert` and a bastion
  session read the SSH CA before they make their request and make none without it, as
  `aqmas exec` does; a certificate is never stored without its signer checked (a failed
  fetch used to be a warning).
- `261224-204452-01-revoked-grant-leaves-the-cache.md`: a cached SSH or inspect grant that
  the server reports as no longer approved is removed from the cache at once, key included;
  expired certificates of targets nobody asks for again are still not swept.
- `261224-204656-01-config-show-out-files.md`: `aqmas config show --out FILE` writes FILE
  and FILE.base as new files of mode 0600 (an existing file's mode is not kept, a link is
  replaced and not written through).
- `261224-204859-01-github-placeholder-token.md`: `aqmas gh` gives the command a per-run
  placeholder as `GH_TOKEN` and `GITHUB_TOKEN`; the local proxy's bearer is in the proxy URL
  only (it used to be both, and a tool that sent or printed its GitHub token gave away what
  opens the proxy).
## Agent API: target key readings and limits (security review of 0.27.0)

- `261224-202706-01-target-key-reading-address-and-words.md`: the broker's own reading of a
  proposed target's host key checks the address of every connection it makes, after the name
  was resolved on the bastion (no loopback, link-local, multicast or unspecified address;
  `localhost` and names under it are refused at the proposal); such an address cannot be
  approved whatever key the agent gave; a failed reading is one of the broker's own fixed
  sentences with its kind in `scan_result`, and nothing the machine sent is repeated; the
  agent's key may still be pinned unchecked when a machine answered without a key, and the
  card says so (the owner's to confirm, with the fixed sentences); a key the broker reads is
  held to the 2048-bit RSA floor; a second reading only when a machine answered.
- `261224-203153-01-per-host-hourly-bounds.md`: one host may make 120 requests an hour that
  wait for the owner (SSH, exec, Cloudflare and bastion together, whatever became of them;
  requests approved as they are made are not counted), have 12 upgrade outcomes an hour
  recorded with its fleet check-ins, and have 60 commands an hour refused by the static
  analysis before the answer is 429; the last two counts are in memory; no configuration key
  and no schema change; the numbers are the owner's to confirm.
- `261224-203647-01-enrolment-limits-by-source.md`: the 3 enrolments of one source are
  counted per IPv4 address or IPv6 /64, and include those denied or lapsed in the last hour
  (a denial does not make room for the same source); the limits are checked in a read before
  the body is read and again in the transaction; at most 4 polls of one enrolment at once;
  seven sources can still hold all 20 places, which only a gate held by the owner (an
  enrolment window or code) would end: not built, the owner's to decide.
## Plain text: one list of characters for every text a host writes (not released)

- `261224-203937-01-plain-text.md`: one list (`internal/plaintext`, the page's `visibleText`
  list: controls, every Unicode format character, private use, line and paragraph separators,
  variation selectors, invisible fillers, the tag block) replaces the differing ones; text a
  host sends (reasons, notes, requester fields, labels, a Forgejo issue's text, a proposed
  description) is refused with the character named; the proxies' audit rows write such a
  character as `⟨U+XXXX⟩` on one line, notices have a space for it and the CLI prints `?`,
  now on every line it logs; emoji written with a joiner or a variation selector are refused
  (awaits the owner's confirmation); the owner's own text, exec commands and configuration
  proposals keep their rules; shared cases in `test/vectors/plaintext.json`.
## Exec: the risk tier after an independent security review (after 0.27.0)

- `261224-203815-01-exec-paths-working-directory.md`: the command analysis is told where the
  command runs (`cmdcheck.AnalyzeIn`; the login user's home without a `cwd`) and reads a
  relative path against it, so `.ssh/id_ed25519`, `.bashrc` and `../../etc/shadow` are judged
  as their absolute spellings are; the `/proc` names of the root and of the working directory
  are replaced by what they name; a path is judged as it resolves and as it is written (never
  lower); under a `cwd` a relative dot path is also read as in a home (awaits the owner);
  wildcards in a relative pattern skip dot files as the shell does.
- `261224-205121-01-exec-unknown-first-word.md`: a new list `plain` (programs that take plain
  arguments and run none of them; its content awaits the owner); after a first word that is
  neither in it nor flagged by its own name, every later word (and the value of
  `-name=value`) is a command position, so a wrapper the lists do not name no longer gives a
  shell, interpreter, privilege tool or wrapper the ordinary tier; the page mirrors the rule
  (shared vectors `test/vectors/execflags.json`); in the argv the analysis reads the command
  behind such a word; the helper classifies the resolved file by its name only
  (`execspec.ResolvedFlags`). Supersedes `261130-140158-01` in part.
- `261224-205121-02-exec-wrappers-added.md`: `setarch` and its common links, `prlimit`,
  `runcon`, `logsave`, `systemd-inhibit`, `systemd-cat`, `dbus-run-session` and others are
  wrappers (flagged, looked through); `split` is `indirect` by its name (`--filter`);
  `compress-program`, `strip-program`, `use-askpass` and `dbus-daemon` are options that take
  a command.
- `261224-205121-03-exec-stored-templates.md`: the list a signed template change replaces is
  not classified again (`execspec.ValidateStoredTemplates`), so a template stored under
  shorter lists cannot make the list impossible to change; it approves nothing that is
  flagged now, and the next change must make it a tap template or remove it.
- `261224-205557-01-exec-wrapper-limit.md`: more than 16 wrappers in front of one command is
  refused (`limits.wrappers`) instead of ending the analysis without a finding.
- `261224-205754-01-exec-packaged-names.md`: shells, interpreters and editors are classified
  under the names distributions install them by (`vim.tiny`, `emacs-nox`, `bash-static`,
  `zsh-5.9`, `python3.11-dbg`, `perl5.36-x86_64-linux-gnu`), as patterns in the shared data;
  the pagers `zless` and friends, `java`, `ftp`, `lftp` and a few more names are interpreters.
- `261224-205934-01-exec-systemctl-rules.md`: `systemctl start|restart` of a shutdown, sleep
  or rescue unit is `service.reboot`; `set-environment` and `import-environment` follow the
  rules of `env NAME=VALUE`; `daemon-reexec` is a warning; `-H` is network egress.
- `261224-210144-01-exec-curl-rules.md`: curl's `--data-urlencode NAME@FILE`, `--url-query`
  and `--variable` are uploads; its proxy is a host of its own; `--unix-socket` to a
  container runtime's socket is high; hosts written as one number, in hexadecimal or octal
  are classified as the address they are.
## LLM vetting: fixes from a security review (after 0.27.0)

- `261224-202123-01-vetting-cloudflare-bodies-group.md`: withholding `cloudflare-bodies` did
  nothing since write bodies became the allow-listed `action.fields`; it now replaces
  `action.fields` and `action.body_sha256` (a short body can be confirmed from its digest),
  keeps the size, and leaves the path and query in no group (for the owner); a test builds
  every kind of input with every group withheld.
- `261224-202433-01-vetting-unanswered-call-cost.md`: a cloud call that timed out or lost its
  connection after carrying the request, and so reports no tokens, is costed at an upper bound
  (a token per request byte, the whole output limit) instead of 0, so caps and a replay's
  limit count it; not `cost_unknown`, which no cap can count (for the owner).
- `261224-202715-01-vetting-cloudflare-writes-per-host.md`: of one host's Cloudflare writes at
  most 20 forwarded and 20 refused ones per ten minutes become vetting inputs (a refused write
  needs no grant, and one host could keep every vetter's queue full); the rest are dropped
  before queueing and counted; the proxy's write hook recovers from a panic; the numbers are
  constants (for the owner).
## What a web session does without a passkey tap (review of 0.27.0)

- `261224-202043-01-sign-out-everywhere.md`: `POST /api/ui/logout/all` (Settings → Sessions)
  ends every web session, the calling one included, and every approval window; a session is
  enough, no passkey tap, because it only takes access away and a signed-out owner signs in
  first (awaits the owner's confirmation); audited `logout_all` and announced with where it
  came from; the notices' "sign out everywhere" now names it.
- `261224-202043-02-config-file-owner-route.md`: `GET /api/ui/config/file` refuses a file
  that holds `[ntfy] topic_url` or does not parse, as `GET /v2/config` does (409, the same
  function); refused, not redacted, since no proposal can be waiting against such a file; an
  answered read is audited `config_file_read` once per session and version of the file.
- `261224-202043-03-setup-host-key-bound.md`: `POST /api/ui/setup/host-key` connects only for
  the repository the machine takes releases from (409 for any other), at most 10 times per 10
  minutes for every session together, and audits each read (`setup_host_key`) before it
  connects; the setup interop script reads the key after pinning the repository.
## Notices of what was applied (security review of 0.27.0)

- `261224-202650-01-applied-notice-text.md`: the notice of an applied decision is built in two
  parts: a fixed part (item, action, what for, host, TTL, the rule, the Ref, `INDEFINITE`,
  `beyond soft cap`) in one order and never cut, then the text the requester chose (Cloudflare
  scope parameters, a command), which alone is shortened; a rule is named in the unit it was
  signed in (`standing 4h`, `standing 3600s`, `standing INDEFINITE`); an ntfy text is at most
  1000 bytes (was 300), cut between characters. Awaits the owner's confirmation.
- `261224-203244-01-github-write-notices.md`: what a GitHub write is announced as (push,
  merge, approval) is set by the rule that recognises the call, not read from the route text,
  so a pull request merged over REST or GraphQL is announced; a pull request set to merge
  automatically or queued to merge is announced too (awaits the owner's confirmation); the
  audit route of a GraphQL mutation names mutations spread from a fragment.
- `261224-203757-01-batch-window-renewal-notices.md`: a batch sends one notice for each member
  and a window click one for its decision, each with what was applied (as a tap's notice) and
  the batch or window; renewing an automatic approval is announced with the time it now ends.
  One notice per member awaits the owner's confirmation.
- `261224-204016-01-github-push-detail.md`: a gzip-coded push is inflated to read its ref
  updates for the audit row and the notice (another content coding on a push is refused); a
  list of ref updates not read to its end says so. Reading instead of refusing gzip awaits
  the owner's confirmation.
## Data tree: a read rule's grants, the audit branch, refused proposals, the owner's routes (security review of 0.27.0)

- `261224-202545-01-tree-rule-grants.md`: ending a "don't ask again" rule for reads ends
  every live grant it approved, and a grant reads only while its rule has not been ended; a
  rule holds one live grant per path (a repeat renews it) and at most 16 at once (`429`
  beyond, no card); the owner's list shows everything the owner approved without a cut,
  before the grants rules approved. No schema change (the `rule` column since 0.24.0).
- `261224-204535-01-tree-revoked-grant-ends-its-rule.md`: the owner's End on a grant that a
  rule approved ends that rule and the other grants it approved (the host's next request is
  a card again), not the grant the rule came with; the host's own end of such a grant ends
  that grant only.
- `261224-202959-01-tree-audit-details-stop-at-listing.md`: in the `audit` branch, the
  entries about an organisation (`organisation:`, `org_policy:`) and about the host's
  admissions (`org_host:`) come with their detail only where that organisation admits the
  host and lets hosts list its items; elsewhere the entry stays and the detail is withheld,
  because it carries the signed change, which names items and per-item rules. By object, not
  by content.
- `261224-203314-01-tree-refused-proposals.md`: a write proposal refused before a card names
  a setting's current value only where a live read grant of the host covers the path, is
  audited (`tree_write_refused`) and counts in the host's tree rate (60 a minute with reads
  and read requests); the yes-or-no answer of the checks themselves stays, on record.
- `261224-203555-01-tree-page-is-the-owners.md`: `/api/ui/tree`, its `challenge` and its
  `revoke` take the owner's session only (an empty view, 403 and 403 for anyone else's);
  what an organisation's approver may see of the tree is left for the owner.
## Key rules: what ends them, and when they are in force (security review of 0.27.0)

- `261224-202137-01-key-grant-revoke-ends-its-rules.md`: the owner's Revoke of an SSH login
  grant or a signing grant (`sign-revoke`) also ends the "don't ask again" rule made by that
  grant's approval and the rule that approved it, each with the grants it approved, as SSH,
  Cloudflare and env already did; the signed text is unchanged, the audit row and the page's
  confirmation name the rule; a grant the host gives back itself leaves the rule; the grant
  whose approval made a rule is not ended by revoking a grant the rule approved (awaits the
  owner's confirmation).
- `261224-202505-01-proxy-grant-revoke-ends-the-rule-that-approved-it.md`: the same for
  GitHub, Forgejo and Linear: revoking a grant that a rule approved (`github-revoke`,
  `forgejo-revoke`, `linear-revoke`) also ends that rule and its other grants (revoking the
  grant a rule came with always did); SSH, exec, Cloudflare and env already ended both; a
  workload launcher's automatic approval and policy automatic approvals are settings with
  their own off switch and are left as they are.
- `261224-202751-01-key-rule-in-force-by-its-own-hold.md`: a key rule (SSH logins, signing)
  approves only while its own hold is on the key's bucket, which the approval that made it,
  a later login or signing approval for the key (its tap says "re-arms") or a reopen puts
  there; approving a hand-out of the same key opens the bucket and re-arms nothing (it used
  to, without the tap saying so). Not taken: listing the re-arm on the hand-out's tap, which
  would make a break-glass delivery switch the key's unattended rules back on. Awaits the
  owner's confirmation.

## Signing keys: one key, one scheme (security review of 0.27.0)

- `261224-203114-01-one-key-one-scheme.md`: creating a signing key or an SSH key with a key
  the broker already holds under another scheme is refused (409), items in the bin included,
  as `docs/SIGNING.md` "Schemes" says; it was accepted, and the same Ed25519 key under
  `ed25519` and `ed25519-sha256` made the two items' signatures interchangeable. Existing
  items are left as they are; the same scheme twice is still accepted.
## Cloudflare: what the owner is told a call or a scope does (security review of 0.27.0)

- `261224-201923-01-dry-run-mark-ruleset-writes-only.md`: a call is reported as a dry run
  (audit rows, push, log, `aqmas cf env`) only when its query asks for one and it is a zone
  ruleset write, where Cloudflare documents `dry_run` and aqmasd compares the snapshots; a
  `dry_run` parameter on any other route is forwarded and the call reported as the write it
  is; aqmasd says which calls it treated as dry runs in `X-Aqmas-Dry-Run`, and the CLI marks
  from that header, not from the query; refusing the parameter elsewhere was not done (an
  account ruleset plan under `cf.admin` sends it), which the owner may reverse.
- `261224-201923-02-r2-admin-objects.md`: `cf.r2.admin` no longer switches a bucket's public
  `r2.dev` address (read only; `cf.admin` or `cf.call` for the switch); lifecycle rules and
  custom domains stay in the scope, and the page's text says that a lifecycle rule deletes
  objects and a custom domain makes a bucket public, on any bucket of the account, instead
  of "no object data"; the pinned description is not reworded (fingerprint); a `bucket`
  parameter, a higher risk tier and taking the two out as well are left to the owner.
- `261224-201923-03-cf-read-pages.md`: the automatic `cf.read` lists Pages projects reduced to
  id, name, subdomain, domains, production branch and creation date (an allow-list,
  R:pages-projects; Cloudflare's list answers whole projects with their plain-text environment
  variables, bindings, build configuration and source); a project's deployments and build
  logs move to `cf.read.private` beside the single project (`cf.pages` keeps its own); the
  page says that cf.read returns configuration as written (people named in Access policies
  and email rules, values typed into rules) and no longer "no personal data"; the other
  cf.read routes are unchanged.
- `261224-201923-04-cf-call-answers-stay-redacted.md`: a `cf.call` grant's answer keeps the
  response redaction, so a credential call is made and a secret answered as `client_secret`,
  `token`, `secret` and the like comes back hidden (an Access service token, a new tunnel, a
  rotated Turnstile secret), while an API token's `value` and a tunnel's run token come
  through; the documents and the page's text now say so and no longer send a service token
  to `cf.call`; passing such a secret through, or refusing the request, is left to the owner.
## Forgejo: scope checks after the review of 0.27.0

- `261224-202523-01-forgejo-ref-sources-by-lookup.md`: what a new branch, tag or release
  starts from (`old_ref_name`, `old_branch_name`, `target`, `target_commitish`) must be a
  branch or tag Forgejo confirms by name, and goes to Forgejo as its full name
  (`refs/heads/NAME`, `refs/tags/NAME`; `old_branch_name` as `old_ref_name`); a name git could
  read as a commit ID (4 or more hex digits, or ending in `-g` and hex digits) is refused
  whatever exists. A contributor's decision; the full name in a release's target and the
  refusal of hex-like names await the owner's confirmation.
- `261224-202807-01-forgejo-account-card.md`: `account` keeps its routes (issue search,
  notifications, activity feeds, tracked time) and its card no longer says "never the content
  of repositories outside the grant": it says that these calls return issues, pull requests,
  comments and commit messages of every repository the bot can read, and no files. Normal
  risk as before. A contributor's decision; narrowing instead (a capability of its own, or
  high risk) awaits the owner.
- `261224-203121-01-forgejo-ids-outside-the-grant.md`: a repository or team named by ID
  that the grant does not cover is refused with the answer for an ID Forgejo does not know,
  and the refusal names nothing.
- `261224-203121-02-forgejo-pull-files-until-an-empty-page.md`: the workflow-file check
  before a merge reads the pull request's files until an empty page (one more lookup), not
  until a page shorter than 50; at most 1000 files or 100 pages.
## GitHub REST search: names resolved (after 0.27.0)

- `261224-202935-01-github-rest-search-resolves-names.md`: a REST search limited by `repo:`
  resolves each name as git and GraphQL do and touches the repository it moved to as well;
  a name that does not resolve is refused; at most 16 names.

## GitHub REST: writes under a repository, a closed list (after 0.27.0)

- `261224-202332-01-github-rest-write-routes-listed.md`: under `/repos/{owner}/{repo}` (and
  by ID) a write that no rule decides passes as a plain `write` only on a route and method in
  a closed list (`plainWrites`: issues, pull requests, commits, git data, files, releases,
  checks, security findings); any other is refused, as a GraphQL mutation outside the table
  is, so a route GitHub adds, another method on a known route and a route word with a suffix
  no longer pass with their bodies unread. Reads stay allowed by default. The capability
  rules are unchanged; `pulls/{n}/update-branch` stays listed and is documented as reaching a
  fork's head branch (for the owner to confirm, with the list itself).
- `261224-201847-01-github-issue-dependencies-and-variant-analyses.md`: writes under
  `issues/{n}/dependencies` (the blocking issue is named by an ID aqmas cannot attribute, as
  for sub-issues) and under `code-scanning/codeql/variant-analyses` (the body names the
  repositories a query runs over) are refused; a variant analysis result read by another
  repository's name touches that repository too; reading dependency lists and an analysis'
  summary stays a read of the path's repository (residual, for the owner to confirm).

## GitHub: settings by PATCH only, the push exemption on the git host only (0.27.0)

- `261223-160000-01-github-settings-method-and-push-exemption.md`: `POST` and `PUT` on
  `/repos/{owner}/{repo}` (and by ID) are refused instead of being a plain write (GitHub has
  taken `POST` for `PATCH`, which needs `admin`); the exemption of a push from "no query
  string, no content coding beside a body the decision reads" applies on the git host only,
  not to an API repository named `git-receive-pack`.

## GitHub: gh's GraphQL calls the catalogue refused (audit of gh 2.103.3, Forgejo #30, 0.27.0)

- `261223-143804-01-github-type-introspection.md`: a query made only of `__type(name:)`
  lookups (gh's feature detection before `pr merge`, `pr checks`, `pr status`, `release
  list`, `issue develop` and search-backed lists) is a call any grant allows and is
  forwarded; at most four lookups, nothing else beside them, each limited to one type's own
  definition (`name`, `kind`, `description`, `fields`, `enumValues`, `inputFields`, type
  references; no `interfaces`, `possibleTypes`, no alias inside); `__schema` stays refused
  (unbounded answer, no caller).
- `261223-143500-01-github-node-selection-ids.md`: ID-typed arguments inside a `node(...)`
  or `nodes(...)` selection (`isRequired(pullRequestId:)` in `gh pr checks`) are collected
  before the one resolution and attributed like every other ID (their repository is touched
  and must be granted; unresolved is refused), as they always were under `repository(...)`;
  the blanket refusal was about the order of resolution and walk, and stays as a
  fail-closed check; attribution of an argument never makes anything own.
- `261223-143202-01-github-reviewers-assignees-by-login.md`: `requestReviewsByLogin` and
  `replaceActorsForAssignable` (gh's `--reviewer` and `--assignee`) are `write` on the
  repository of the pull request or assignable ID, no capability; logins and `ORG/TEAM` slugs
  attribute nothing, actor IDs are resolved like every ID; `agentAssignment` is refused;
  assigning or asking Copilot was already possible under `write` and gets no capability
  (noted for the owner).

## GitHub: request headers (Forgejo #30, 0.27.0)

- `261223-144245-01-github-request-headers.md`: besides the ten headers passed on before,
  `Time-Zone` goes to `api.github.com` when it is one IANA zone name and `GraphQL-Features`
  to `POST /graphql` cut down to listed feature names (today `merge_queue`, which gh sends
  with every call); one function holds the list and checks for the local proxy and aqmasd;
  the local proxy reports on stderr, once per header, a request header it does not pass on
  (`gh api -H`), and refuses a method-override header itself (it used to drop it before
  aqmasd could refuse it); credentials, forwarding headers, `X-GitHub-Next-Global-ID` and
  gh's cache settings stay dropped.

## GitHub: encoded slashes in REST paths (Forgejo #30, 0.27.0)

- `261223-143507-01-github-encoded-slashes.md`: on `api.github.com`, under a repository named
  by literal segments, the tail after `branches`, `commits`, `compare`, `contents`, `git/ref`,
  `git/refs`, `git/matching-refs`, `labels`, `readme`, `releases/tags`, `rules/branches`,
  `tarball` and `zipball` may hold `%2F` and is classified exactly as the same path written
  with `/` (workflow files, compare and its other repositories included); dot, empty, backslash
  and NUL segments after decoding and double encoding are refused; the path is forwarded
  byte for byte; every other route, `environments/{name}/...` among them, and the other two
  hosts keep refusing it. Branch protection needs `admin` wherever the branch's slashes are
  (`branches/release/1.0/protection` needed only `write`).

## GitHub search: limited GraphQL results, advanced issue search (Forgejo #30, 0.27.0)

- `261223-144500-01-github-search-limits.md`: the results of a GraphQL `search` limited by
  `repo:` qualifiers are own (read in full under `read`, the owner's decision), for types
  `ISSUE`, `ISSUE_ADVANCED`, `REPOSITORY` and `DISCUSSION`; every repository named is resolved
  and touched; what a result links to in another repository stays identity-only. `AND`, `OR`
  and parentheses are read only where the call asks GitHub for the advanced issue grammar
  (`advanced_search=true` on `/search/issues`, type `ISSUE_ADVANCED`): the legacy grammar
  reads `(repo:acme/web)` as a word, not a limit (observed). Limited means no negated or
  unreadable `repo:`, no `org:`/`user:`/`owner:` anywhere, and a bound the structure proves
  (an OR needs every term bound); every `repo:` named is touched. `gh search issues|prs`,
  `gh pr list|issue list` with filters and `gh pr status` classify; `gh status` and searches
  without `repo:` stay as they were.

## GitHub `account`: repository metadata in `gh repo list` (Forgejo #30, 0.27.0)

- `261223-144007-01-github-account-repo-list.md`: the owner widened `account` for one list:
  in `repositories` of a user, an organisation or a `RepositoryOwner` (what `gh repo list
  [OWNER]` reads) a repository may select metadata from a closed list (description,
  visibility, dates, sizes, settings, languages, topics, licence, the owner's own permission,
  counts of watchers, issues and pull requests by state), never content; `owner`, `parent`,
  `templateRepository` and `defaultBranchRef` stay identities. No wider than REST's
  `/user/repos` under `account`. 53 of gh's 67 `--json` fields work; templates, contact and
  funding links, labels, milestones, the latest release, projects, assignable and mentionable
  users, the owner's commit e-mails and the social image link are refused. Other lists
  (starred, watching, a team's, search results), `repository(name:)` of an owner and
  `gh project` are unchanged; the variants of `gh repo list` that search follow the search
  rule. The card's wording for `account` says "with their metadata".

## GitHub attachments (Forgejo #28, 0.27.0)

- `261223-150000-01-github-attachments.md`: `POST uploads.github.com/user-attachments/assets`
  (`gh ... --attach`) needs `write` on the repository its `repository_id` names, no
  capability; the query is exactly `name`, `content_type` and `repository_id`, read strictly
  and rebuilt for GitHub; an upload that names no resolvable repository is refused (403), one
  outside the grant answers `no_grant` with the flags; media types are checked for shape, not
  listed; at most 100 MiB; other `/user-attachments/` paths, `*.ghe.com` and reading an
  attachment back stay out. GraphQL documents are validated without "overlapping fields can
  be merged" (GitHub reads it more loosely; `gh pr edit` needs that), since the walk judges
  every field whatever its response name.

## cf.read account reads (Forgejo #27, 0.26.0)

- `261218-160157-01-cf-read-account-reads.md`: no blanket GET under `/accounts/{id}/`; cf.read
  gains account rulesets (and phase entrypoints), lists and their items, a Worker's cron
  triggers and service metadata, Worker and Pages custom domains by id or name, and a Turnstile
  widget with its secret redacted (R:turnstile); cf.read.private gains members, notification
  policies and webhook destinations; the members and widget GETs are exceptions to "named
  scopes never cover the preset" (still denied while the preset is on, cf.admin still refused
  the widget); refusals name the scope that has the path; the token check probes account
  rulesets, lists, members and notifications; Worker source and account ruleset dry runs stay
  with cf.admin.

## Cloudflare: request anything (Forgejo #25)

- `261217-213025-01-cloudflare-request-anything.md`: no built-in deny-list; the owner's `deny`
  (and each scope's `extra_deny`) refuses under every grant, `cf.admin` included, naming the
  entry; the former list is a preset (`deny_preset`), kept on by a once-recorded marker
  (`cf_deny_legacy`) on brokers upgraded from an earlier release until the owner keeps it or
  turns it off (the page asks once), off on new ones; `cf.call` asks for one exact call
  (beside the pinned catalogue, red card, at most 1 h, never automatic or standing, no
  overrides); calls that create or return a credential, and shapes the guard rails do not
  check, only by `cf.call` (configurable: `exact_call_only`, `no_builtin_exact_call_only`);
  named scopes keep their reach; `no_grant` and `denied` say which they are; guard rails and
  the other kinds' built-in refusals unchanged and listed. The owner's answers (comment 441):
  every guard rail passable for one write on a red card of its own (cf.call override=GUARD, 15
  minutes, guards_not_requestable to forbid), cf.admin without guard rails and with the
  unguarded shapes (admin_guard_rails, exact_call_only_shapes keep them), credential calls
  never listed before now exact-call only.

## cf.read zone snapshot (Forgejo #19)

- `261215-133527-01-cf-read-zone-snapshot.md`: cf.read GETs DNSSEC, URL normalisation, tiered
  caching, certificate packs, custom hostnames (and their fallback origin) and single page
  rules and Worker routes; certificate packs and custom hostnames have their domain-validation
  values redacted for cf.read (cf.admin sees them); writes and the deny-list unchanged; the
  proxy parent gains SSL and Certificates Read.

## Forgejo container registry (Forgejo #18)

- `261215-142624-01-forgejo-registry.md`: `aqmas fj registry` runs a `/v2/` registry on
  127.0.0.1 with a per-run password that forwards to `ANY /fj/v2/` over the agent channel.
  The broker does the registry's token exchange with the bot's credential and streams bodies
  both ways, with idle deadlines and no size limit. Grants gain the normal-risk capability
  `registry` plus the owners they reach (read pulls, write pushes, deletes also need
  `packages`). The bounds gain a signed `registry_url` for a port that bypasses an ingress
  that cuts long uploads. Calls under way finish after a grant ends, Revoke cuts them, and
  the CLI asks for the next grant before the end. The credential helper is deferred.

## "Don't ask again" for up to 24 hours (Forgejo #23)

- `261215-150000-01-dont-ask-again-24h.md`: one 24-hour ceiling for every rule of every kind,
  checked where each rule is made and by the store; no rule "until revoked" (new and stored
  Cloudflare policies); `owner_max_standing_hours` above 24 is used as 24 (the file and its
  pinned fingerprint unchanged; a warning for a key the file sets); rules
  beyond the ceiling end or shorten at start-up (a rollback does not bring them back); the
  same 1, 6 and 24 hour card steps; `standingKinds` and its test name every kind of request
  and whether it may carry a rule; a new per-key rule for SSH logins (off by default, 20
  grants an hour, re-armed by a tap after a restart, Revoke on Approvals); never for signing,
  a hand-out or other break-glass. The owner's three questions on the issue are open; the
  record says how each was read meanwhile. Superseded in part by:
- `261217-120000-01-dont-ask-again-owner-answers.md`: the owner's answers. Rules are kept
  and offered again (owner devices' 720 h, Cloudflare "until revoked" where the policy says
  so; no start-up pass; a tree policy write keeps `standing_indefinite`); every check reads
  its kind's configured ceiling, with `[ttl] rule_max_hours` (24) for the kinds without one of
  their own; a "don't ask again" rule for signing (per key, off by default, single-use
  requests, `[ttl] signing_rule_per_hour` signatures an hour, paused by a restart, Revoke);
  policy automatic approvals (Cloudflare scopes, exec templates) lapse after `[ttl]
  auto_approval_hours` (24) until renewed with a tap, with the limit kept outside the signed
  policy and the full time from the upgrade for those already on. Superseded in part by:
- `261217-163555-01-every-rule-follows-the-ceiling.md` (0.25.0): env sets, secrets,
  GitHub, Forgejo, Linear and tree reads follow `[ttl] rule_max_hours` above 24 hours too
  (the default stays 24). An env set's longer limit is kept in `set_standing_long` with
  `set_standing` at 24 hours for earlier releases; GitHub, Forgejo and Linear raise the
  bounds' maximum (one signed limit per item, kept but not raisable when the ceiling is
  lowered; a rollback asks to lower it first); tree reads keep the host class's bound; the
  pages offer 3, 7 and 30 days only where the ceiling allows them.

## aqmas's own data tree (Forgejo #22)

- `261215-150000-02-data-tree.md`: agents ask to read a branch of aqmas's own data (fleet,
  hosts, catalogue, approvals, audit) and propose batches of narrowing writes. Reads stop at
  the organisation boundary, evaluated at each read, and never include secrets (an allowlist of
  fields per node, tested over every path); paths have one spelling and cover whole segments;
  the owner chooses the grant's length and "don't ask again" for reads (at most a day). Writes
  are an allowlist of narrowing changes, each applied by one existing canonical action
  (`fleet:off`, `org_policy:replace`) in one transaction, all or none, compare and swap against
  the values on the card. The roadmap's four open questions are built the cautious way. Second
  increment (2026-12-17): reveal, approval windows, item limits, hand-out and GitHub/Forgejo
  bounds narrowing through the Vault's and the windows' own code, revoking the host's own
  grants, rules and workloads, Close all, and empty services and env sets (old value `null`);
  descriptions, Cloudflare item narrowing, vetting narrowing and repository patterns deferred,
  with the reasons. Amended in 0.25.0: an empty service or env set created through the tree
  is titled with its name (anything else is `400`).

## Workload grants (Forgejo #16)

- `261213-235700-01-workload-grants.md`: run-scoped grants for one workload of a trusted
  launcher, checked online by a trusted resource service. Launchers and resources are
  principals with their own Ed25519 keys, bound to one enrolment and approved with a passkey
  (a launcher with a signed ceiling); every call is signed (time, single-use nonce, body hash)
  as well as mTLS; each workload is bound to a fresh proof key outside the job; each grant (one
  audience, resource and operation, a lifetime and a use budget) is a passkey card; every use
  is a single-use proof checked by `POST /v2/workload/check`, which fails closed; no host grant
  or standing rule is ever consulted; revocation needs only the session and takes effect at the
  next check; accepted operations run to completion. First increment; the owner's questions are
  in the record.
- `261215-160000-01-workload-grants-automatic-approvers-projects.md`: the second increment, on
  the owner's answers. The owner may sign a subset of a launcher's ceiling as automatic (inside
  the ceiling, an hourly cap, at most 24 hours, off without a tap; automatic grants audited,
  announced and listed; everything else still a tap); an organisation's approvers may decide
  and end that organisation's grants (principals and automatic approval stay the owner's);
  projects are tags on Vault items, required when a launcher is approved and granting nothing;
  grants up to 24 hours; `aqmas workload` and five MCP tools, keys only in mode-600 files.
  Asks what a project tag should allow.

## Fleet CLI upgrades

- `261130-213545-01-fleet-upgrade-pull-agent.md`: an opt-in timer on each host pulls and
  upgrades through the verified path; the bastion never pushes.
- `261130-213545-02-fleet-upgrade-standing-order.md`: the owner's order is a standing
  "follow the bastion's release", signed once; off needs no passkey.
- `261130-213545-03-fleet-client-reporting.md`: what each CLI reports, and mixed versions.
- `261130-213545-04-fleet-installer-offer.md`: the Help installer offers automatic upgrades.
- `261130-221734-01-fleet-root-timer-pins-trust.md`: a root timer trusts only the bastion and
  CA pin root wrote into it; the user's configuration supplies the client certificate only
  (supersedes part of `-213545-01`).
- `261130-221734-02-fleet-review-fixes.md`: the installed version on the report, `disable`
  without an enrolment, `--config-dir` always, report coalescing, an unreachable bastion is
  exit 0, 503 while paused, unit details.
- `261130-224004-01-fleet-root-timer-hardening.md`: a root-owned executable, children only by
  absolute path and never while dropped, certificate failures are failures, the pin is shown
  and confirmed, GitHub checked as root, regular files only.

## Release checks

- `261201-155838-01-release-checks-without-the-api.md`: without a token, GitHub release
  checksums and binaries come from the public download address, not the rate-limited REST API (no
  minted token: GitHub cannot mint one from a personal access token); a used-up limit is named.
- `261206-123928-01-linux-arm-and-sha256sums-more.md`: a 32-bit ARM Linux CLI
  (`aqmas-linux-arm`, GOARM=6) from 0.18.0, listed in `SHA256SUMS.more`, whose readers skip
  well-formed names they do not know, so no later build needs a fourth checksum file.

## Organisation requests (Forgejo #4)

- `261201-141827-01-org-requests.md`: a host may ask to join an organisation or propose a new
  one (`aqmas org request|create`, `aqmas org ls`); the same answer whatever exists; the owner
  admits (`org_host:admit`), creates and admits with one tap (`org_request:create`) or denies;
  the key step follows the creation; one signed settings record (`org_request_settings`) holds
  "Hosts may see organisation names" (off by default) and the default policy the card starts from.
- `261201-232700-01-org-scope-key.md` (Forgejo #5): Create and admit also creates the
  organisation's scope key in the same tap (broker-staged `skS`, salt and `pkS`, bound in the
  plan; a scope-enrol tap); the Test is chained on the card (two taps in all); `GET /v2/orgs`
  `scope`, `aqmas org ls` SCOPE, `scope_missing` / `scope_untested`; no "create and commit" on
  the import card. Supersedes part of `261201-141827-01`.

## Files in env sets and releasing some keys (Forgejo #9)

- `261208-130000-01-file-entries-and-partial-release.md`: an env-set key can be a file (exact
  bytes, 64 KiB, a file name; 256 KiB per set) sealed under role `env-file` that binds the file
  name; delivered only as a RAM-backed file with `--files` (refused before the card otherwise);
  `--only NAME,...` releases some keys and is part of the signed release (with `files`); "don't
  ask again" covers subsets of its `only`; `get --only KEY`; the Vault stores files and downloads
  them after a reveal tap; group releases refuse sets with files for now.

## SSH target proposals (Forgejo #8)

- `261206-130000-01-ssh-target-proposals.md`: a host admitted to the personal organisation
  proposes an SSH target (`aqmas target propose`, `aqmas_propose_target`); the owner approves it
  with one tap that re-pins the configuration (the target lives in the pin with `Source: "web"`,
  never written to the file; the file wins on a name clash) and the broker serves it without a
  restart; the broker reads the host key itself and a different key from the agent's cannot be
  approved; Remove… in Settings; no existence oracle; no automatic test login.

## Commands as root on aqmas itself

- `261206-160000-01-bastion-exec.md`: `[bastion] exec` (bastion-access task) derives an exec-only
  SSH target for root on the bastion; aqmasd's own exec helper; root's principals file follows the
  root allowlist with `restrict`; allowlist checked at request, challenge and apply; always high
  tier; the signed `exec_helper` (aqmasd's path, reserved) marks the red "root on aqmas itself"
  card; never a login certificate; part of the pinned configuration.

## Configuration proposals

- `261206-150000-01-config-proposals.md`: an agent proposes a whole new configuration file
  against a named version (`aqmas config show|propose`, `aqmas_propose_config`); the agent-queued
  task `config-apply`, approved with a pinned passkey on a red card showing every changed line;
  the root runner checks it again, writes it and restarts aqmasd; trust anchors locked
  (`config.ProposalLocked`); a second tap re-pins targets, `[ttl]` and Cloudflare.

## Exec command analysis

- `261206-140527-01-command-analysis.md`: every exec command (and the shell scripts in it) is
  read by `internal/cmdcheck` (`mvdan.cc/sh/v3/syntax`); findings are on the card and signed
  (`exec_analysis`, canonical v2); a high finding adds the flag `analysis` (high tier); a
  command too dynamic or obfuscated to read is refused before the owner is asked (400
  `command_unreadable`, CLI exit 2). Decided by: the owner (raise risk and warn, refuse the
  unreadable); design by an AI agent (`cmd-analysis` workstream).
- `261206-151655-01-command-analysis-review-fixes.md`: after an independent review, options are
  parsed getopt style (clusters, attached values), directory destinations and more startup and
  credential files are modelled, glob and non-ASCII program names, zsh scripts, loader and shell
  variables and write-then-run are refused, every classifier wrapper is looked through (a test
  keeps them in step), and the exec helper re-runs the analysis on ordinary tickets.

## Env sets: one request for a stack (Forgejo #7)

- `261202-003000-01-env-groups.md`: several env sets of one organisation in one request
  (paths, globs, an anchored regex; the organisation literal), resolved by the broker, no
  existence oracle while listing is off, one `env-group` card and tap naming the approved set
  IDs and revisions, one release per set, "don't ask again" per set (all members or one card);
  Batch takes ordinary env releases of one host; owner-named groups not done; one approval card
  builder for every kind.

## Web UI

- `261130-233338-01-no-confirm-modal.md`: after a confirmed action the decision sheet closes
  by itself and the result is announced in a page notice (no "Done" to tap); warnings stay
  until dismissed, errors stay in the sheet with their retry; focus never falls to `<body>`.
- `261130-235146-01-notice-review-fixes.md`: two regions (ordinary results polite and timed,
  warnings assertive and kept until dismissed, also over a sign-in), above the phone tab bar,
  focus restored without scrolling and only for keyboard focus or after a decision (to the
  next card's same button), results reported even when a page change closed the sheet.

## LLM vetting setup: models, effort, prices

The owner's requests (2026-12-01): the model selectable once a key is stored, the model's own
default effort, and prices optional or automatic.

- `261201-100000-01-vetting-effort-model-default.md`: the default effort is the model's own
  (nothing sent); Anthropic offers `low` … `max`, narrowed to what a listed model supports; a
  signed effort is kept.
- `261201-100000-02-vetting-prices-optional.md`: prices are optional; an entered price wins,
  else the built-in table (Anthropic, 2026-11-03; no OpenAI), else the cost is logged as
  unknown, never as 0.
- `261201-100000-03-vetting-cap-needs-a-price.md`: a cap and an unknown price are refused
  together (broker, setup, replays); the service makes no call a cap cannot count.
- `261201-100000-04-vetting-model-list.md`: the vetting service lists the models a stored key
  can use (vetapi `GET /v1/models`, broker `GET /api/ui/vetting/models`); the form offers them
  with "Other…", and Anthropic's effort levels per model; older parts degrade to a text field.
- `261201-100000-05-vetting-review-fixes.md`: plan calls skip the model check again; unknown
  cache prices costed at an upper bound; effort-dependent default limits (16000 tokens, 120 s);
  no preselected model; the plan has no list; migration and index details.

## Env set checkout files (Forgejo #6)

- `261201-234500-01-checkout-file-quote.md`: bare `NAME=value` by default, `--quote` writes
  `NAME='value'` for dotenv readers (not `docker run --env-file`); values with a line break,
  `'`, `\`, `$` or a control character need `aqmas run`; which readers were tried.
- `261201-234500-02-file-deliverability-before-the-card.md`: each sealed value's file class is
  recorded beside its name; `file_delivery` beside the Binding, in `ls --json` and on the
  cards; `409 needs_process_delivery` / `needs_quote` before the card; old revisions are
  `unknown`.

## The Approvals page

- `261210-160000-01-join-and-admit.md`: "Let it join" with an organisation is one signature;
  the enrolment approval carries the admission (canonical v2 with `plan`), applied in the same
  transaction or not at all.
- `261210-140000-01-ready-to-sign.md`: ordinary approvals (access requests, signatures, GitHub,
  env releases, commits, description accepts) in one click from the card, the signed text
  prepared beforehand (in "What your passkey signs"); high risk keeps "check, then confirm",
  its choices now on the confirmation; which cards are kept ready, and why not all.
- `261210-121203-01-approvals-order.md`: one "Waiting for you" list of every kind, oldest
  first, then "Approved" (live grants, approved releases, rules), newest first; ordered by the
  ULID time of each ID.

## Approval cards: hold text (Forgejo #10)

- `261211-160000-01-hold-text-limit.md`: repeated holds of one kind are counted on the card
  ("re-arms 12 GitHub don't-ask-again rules"); the broker never sends a hold text over the
  page's 256 bytes (cut with "…", logged); the page says which descriptor check failed.

## Linear access (Forgejo #11)

- `261215-140000-02-linear-access.md`: the owner's personal API key, restricted in Linear;
  team scoping lives in Linear (one item per key and set of teams); grants name a level
  (`read`, `comment`, `write`) and capabilities, classified per GraphQL call against Linear's
  embedded schema; never-proxied list as proposed; `aqmas linear -- linear …` with a local
  endpoint and a placeholder key; "don't ask again" up to the item's cap (0 by default); no
  exact-text issues; no file downloads yet. Keeps the proposal (2026-12-11) below the
  owner's answers. Added 2026-12-17: a per-host hourly cap on calls and estimated points
  across all of a host's grants and items (`[linear]`, default 1,000 calls and 1,500,000
  points; 429 with the retry time; audited once a minute), and the check that the longest
  "don't ask again" is configurable per item.

## Item deletion on request (Forgejo #12)

- `261213-210811-01-item-deletion.md`: `aqmas item delete`, `aqmas set delete` and MCP
  `aqmas_delete_item` ask; approval is the Vault's own Delete (the bin, restorable for seven
  days), bound to the set ID and revision asked about; Cloudflare items are refused; the card
  shows grants, rules, recent hosts and how many items of the kind are left.

## Refusals

- `261211-090000-01-refusal-reasons.md`: every refusal of what an agent asked for takes an
  optional reason (500 characters, not signed), shown to the agent as `owner_note` and by the
  CLI and MCP as "The owner's reason".

## The bastion

- `261210-190000-01-bastion-self-access.md`: root may be asked for by any host admitted to
  Personal (root's switch, no address list on the admin line); every root session is two
  signatures (approve, confirm); `aqmas ssh|mosh` recognise the bastion by name or address and
  pick root under the admin account's own name; the admin account defaults to who installed.

## Notifications

- `261213-221400-01-native-apple-notifications.md`: opt-in Apple alerts point to
  live owner requests. Only signing alerts request time-sensitive presentation.
- `261201-234500-03-ntfy-subscribe-reveal.md`: Settings explains ntfy and links the apps; the
  topic URL, a subscribe link and the topic name are shown after a passkey tap of its own
  (audited and announced, never logged), never with the broker's credentials in a link;
  supersedes item 1 of `261130-105500-03` in part.
- `261202-001254-01-deliverability-review-fixes.md`: one host string for the ntfy reveal, the
  reveal is bound to the topic by the challenge record (no hash before the tap), the page forgets
  a revealed topic at the next reload, an unrecognised file class is unknown, smaller fixes.
- `261202-142518-01-ntfy-subscribe-address.md`: an optional "Phones subscribe at" address (the
  public name of the ntfy server) beside the publish URL, used by the revealed subscription;
  changed or cleared only with a passkey tap over a v3 text with old, new and revision,
  audited and announced.
- `261210-111131-01-notification-offer.md`: the Approvals page offers notifications once on
  each browser (a card; the browser's prompt follows its click), never again there once
  answered or turned on; not where it cannot work.
- `261213-205557-01-apple-alerts.md` (Forgejo #13): an optional APNs channel and a mobile inbox
  for the owner's native app; opaque alerts, registration without a tap as a tripwire, the
  pending rows as the queue, `[apns]` configuration only; the fixes from its review; and the
  device list with Remove in Settings → Notifications (guarded like a browser's Remove), so a
  device registered with a stolen session can be removed without it.

## Cloudflare from the web UI

- `261203-141315-01-cloudflare-from-the-web-ui.md`: on a sealed broker the proxy
  parent is added, replaced and removed in the Vault, and the configuration (account, zones,
  tunnels, D1, bindings, guard rails, narrowing scope limits) is edited on the page with
  discovery from Cloudflare; each change is a re-pin of the configuration (`Source = "web"`),
  one passkey tap over old and new, applied without a restart; the file's `[cloudflare]` wins
  and is shown read-only; Cloudflare stays in the personal organisation; every change ends
  all Cloudflare grants, rules, requests and windows; expiry warnings as for GitHub.
- `261203-144727-01-cloudflare-web-build-notes.md`: nested signed values as canonical-JSON strings;
  the page changes the account by Remove and Set up; Look up always a tap; the atomic runtime
  swap; windows end with a re-pin; test bases; coverage.
- `261203-151653-01-config-pin-anchor.md`: the pin's head anchored in a file beside the database;
  a pin behind it holds Cloudflare until the owner confirms or re-applies; what that does not
  cover; review fixes (runtime loaded once, no request between commit and swap, Look up without
  the lock, the attempt spent, no reminder while off, coverage corrected).
- `261205-093808-01-cloudflare-items-and-descriptions.md` (accepted): Cloudflare tokens as
  secrets on paths in any organisation, used only through the proxy, one account each (an
  account may be used by items of several organisations; its guard rails are one shared
  setting), each with its own CA-signed, anchored configuration chain and bucket; requests name
  the item's path; the
  proxy serves one item per call; descriptions (text, link, facts) on every Vault item, edited
  by the owner with a tap and proposed by agents, shown to hosts only where listing is on.
- `261215-140000-01-cloudflare-everything-by-default.md` (Forgejo #21): discovery lists every
  zone, tunnel and D1 database the token reaches, under names the broker proposes, all ticked
  by default; the configuration stays an explicit list signed at the tap; Look up reports what
  is new and gone, and new objects are added only by a Configure (one tap); scopes, auto-approval,
  `cf.admin`, the deny-list and data bindings unchanged; the owner's questions are in the record.
- `261205-105612-01-cloudflare-items-build-notes.md`: an item is an application set with a
  `cf_items` row; views beside the personal ones (an older binary never serves an item); one
  proxy instance per item with a shared rate limiter; `X-Aqmas-Item`; agent routes need an
  admission anywhere; holds per item; Replace keeps the account; what is not built yet.
- `261205-103715-01-descriptions-build-notes.md`: the three `describe` Vault actions and their
  nested signed shape, `ssh-target` as a kind, limits in code points, a part left out keeps
  the current one, any new revision (the owner's too) ends pending proposals, `--show` follows
  listing while proposing needs admission, batches accept as proposed only, a secret's note
  kept in step, proposal life and audit names, never vetted.
- `261205-110102-01-descriptions-review-fixes.md`: a host's proposal holds only what it sent;
  no answer depends on the current description with listing off (limits first, no-ops wait,
  stored parts never fail a proposal); one link expression on both sides; one proposal per
  item in a Batch; busy cards are not redrawn; `--show` follows the catalogue; downgrade.
- `261215-141500-01-ruleset-creation-and-zone-reach.md` (Forgejo #24): `cf.rulesets` may
  `POST /zones/{zone}/rulesets` when it amounts to the entrypoint PUT (`kind` `zone`, an
  allowed phase, the phase's first ruleset, checked by the entrypoint GET; Cloudflare refuses a
  racing second one); a zone's rules are compared only with the protected names at or below
  the zone's name, in the phases `cf.rulesets` writes, when Cloudflare confirms the name,
  lists no custom hostnames (Cloudflare for SaaS) and shows every name left out on proxied
  records in its own zone (a DNS-only record can hand its requests to this zone); the owner's
  questions (OpenTofu updates and
  `ruleset-keep-rules`, dry runs, origin-rule targets).
- `261217-112314-01-ruleset-refs-dry-runs-targets.md` (Forgejo #24, the owner's answers): every
  ruleset guard pairs a written rule with its earlier version by id, else by `ref` (strictly:
  conflicting or shared ids and refs, and a rule two body rules claim, pair with nothing), so
  OpenTofu's updates pass `ruleset-keep-rules` and a reused ref gains nothing; dry runs stay writes and
  are marked in audit rows, pushes, logs and `aqmas cf env`, with an alarm when a ruleset
  dry run changed the ruleset; cf.read may send the four ruleset PUT/POST routes with exactly
  `?dry_run=true` (Cloudflare documents the flag on each); `ruleset-protected-hostname` also
  refuses origin rules (`host_header`, `origin.host`, `sni.value`) and redirect targets
  naming a protected hostname, judging only plain forms of dynamic targets.

## Env names (Forgejo #2, #3)

The owner's model (2026-12-01): every name is allowed except a blocklist, and the owner reviews,
drops and renames names on the card.

- `261201-004306-01-env-names-blocklist-only.md`: two classes, allowed and blocked; every set
  change is still the owner's tap on a card naming every key.
- `261201-004306-02-blocklist.md`: the blocklist comes first, with shape rules (programs,
  options, libraries, file locations, TLS, endpoints, package sources) and few exceptions.
- `261201-004306-03-review-drop-rename.md`: a blocked name reaches the card; the owner drops
  or renames any name; the passkey signs the review and its outcome; sealed values are
  relabelled, never opened.
- `261201-004306-04-withheld-names.md`: stored names blocked since are withheld from every
  delivery until renamed (vault action `rename`) or dropped.
- `261201-004306-05-env-names-mixed-versions.md`: `name_rules`, `upgrade_required`, pages,
  rollback.
- `261201-004306-06-set-check-blocked-names.md`: `set check` lists blocked names; only syntax is
  a problem.
- `261201-004306-07-run-env-any-allowed-name.md`: `run --env NAME` takes any allowed name.
- `261201-011454-01-blocklist-redirects-and-code.md`: redirect names (`VAULT_ADDR`, `PG…`, `_ADDR`,
  `_INSECURE`, …) and what a build runs (`FLAGS`, `_CC`, `_COMPILER`, `CMD`, …); exact
  `BUNDLE_GITHUB__HTTPS`; the `COMPOSER_AUTH` caveat.
- `261201-011454-02-relabelled-records-sealed-again.md`: a renamed record is sealed again under its
  name at the next delivery; one name check in `writeRevision`; the residual.
- `261201-011454-03-card-marks-settings.md`: the blocklist cannot be complete; the card lists
  every name that is not credential-shaped apart, with a warning.
- `261130-235314-02-go-and-short-prefixes.md`: `GO`, `SHEL`, `HIST`, `TERM`, `VIM`, `RUST`,
  `EDITOR`, `PROMPT` match the tools' own names, so `GOOGLE_API_KEY` is allowed (still holds).

Superseded the same day (the first design on this branch, never released):
`261130-235314-01` (three classes), `-03` (never list), `-04` (default credential names),
`-05` (plain config by approval), `-06` (in part: name classes in `set check`), `-07`
(mixed versions), `-08` (`run --env`).
