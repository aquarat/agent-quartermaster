# Setup queue and the maintenance runner

**Settings → Setup** runs the remaining setup steps and every later upgrade from the approval
page. Each task is one passkey approval over a canonical description ([API.md](API.md)); a
small root program on the bastion, the *maintenance runner*, verifies that approval itself and
carries the task out. After the runner is installed there is nothing left to do in a terminal.

| Task | What it does | Your part | Reversible |
|---|---|---|---|
| **Switch to organisations** | Backup, fenced review mode, the signed cutover, restart ([ORGANISATIONS.md](ORGANISATIONS.md)) | Tap **Run**; review the plan; tap **Activate** | Cancel any time before activating. An unhealthy broker afterwards restores the backup. |
| **Seal the store** | Backup, seal import into per-credential buckets (seal format 2), recovery drill, activation pin, deletion of plaintext keys and old backups, restart alert, restart with every bucket closed ([BUCKETS.md](BUCKETS.md)) | Save the recovery key; tap **Run**; create and test your passkey's scope keys (one tap per two scopes for each); paste the recovery key; tap **Activate**. Nothing to unlock afterwards: each approval opens what it needs | Cancel any time before activating. Not after. |
| **Move to per-credential buckets** | Only for a store sealed by v0.4.1 (format 1): backup, migration mode, the format-1 store opened once and staged in buckets, recovery drill, activation pin, restart, deletion of format-1 backups if `purge_backups` ([SEAL-OPERATIONS.md](SEAL-OPERATIONS.md)) | Tap **Run**; tap **Open the old store** with a format-1 unlock passkey; create and test the remaining scope keys (one tap per two scopes); paste the recovery key; tap **Activate**; afterwards enable your other passkeys | No — one-way; before activation the backup restores everything |
| **Enable self-update** | Build tools, pinned toolchains, build user, release cache, `[updates]`; for an SSH repository also the deploy key and forge host key; release tokens only for private repositories | With the default (public GitHub over HTTPS): tap **Run**. With an SSH repository: register the deploy key on the forge, compare the host key; paste any token(s); tap **Run** | Configuration is restored if the release check or restart fails. |
| **Sync maintenance passkeys** | Replaces the runner's pinned passkeys with the listed ones | Tap **Run** with an already pinned passkey | Run again. |
| **Upgrade aqmas** | Rebuild in a sandbox, compare with the published release (GitHub, and the second source when one is configured), install, restart ([UPDATES.md](UPDATES.md)) | Review the diff; tap **Approve** | The previous binary is restored if the new one is unhealthy. |

Below the queue, **Settings → Setup** shows the tasks that concern the bastion machine itself
([BASTION-ACCESS.md](BASTION-ACCESS.md)); they run through the same runner with the same
rules:

| Task | What it does | Your part | Reversible |
|---|---|---|---|
| **Allow aqmas access to the bastion** | Creates the read-only `aqmas-inspect` account, makes this machine's sshd accept aqmas certificates for it and for your admin account, records the machine as a destination in the configuration, restarts the broker | Name, address and your account; check the CA fingerprint; tap **Run** | Yes: the next task. Emergency keys are never touched. |
| **Set who may ask for root on the bastion** | Replaces root's allowlist (enrolled hosts and their addresses); sshd accepts a root certificate only from those addresses | Tick hosts; tap **Run** | Run it again. |
| **Remove aqmas access to the bastion** | Undoes the first task and deletes the inspect account | Tap **Run** | Yes: allow again. |
| **Update system packages** | `dnf upgrade`, leaving the kernel and boot chain alone unless you allow them; reports what changed; fails if boot files changed without permission | Tap **Run** | No. |
| **Reboot the bastion** | Restarts the machine; it comes back with nothing open | Tap **Run** | No. |
| **Restart cloudflared**, **Restart aqmasd** | Restart one service (aqmasd comes back with nothing open) | Tap **Run** | n/a |
| **Show disk and journal usage** | Reports free space and journal size | Tap **Run** | Read-only. |
| **Rotate and trim the journal** | Rotates the journal and deletes entries older than the days you choose | Days; tap **Run** | No. |

An enrolled host may **queue** one of the last six for you (`aqmas bastion task …`): it appears
as a pending card with the host's reason, and nothing runs until you tap.

**Settings → Shadow votes** carries the two tasks of LLM vetting ([LLM-VETTING.md](LLM-VETTING.md)
§1), with their forms; the Setup page links there:

| Task | What it does | Your part | Reversible |
|---|---|---|---|
| **Set up LLM vetting** | Creates the `aqmas-vet` account (in no other group), writes `/etc/aqmas-vet` (configuration from your settings, keys root-only), installs `aqmas-vet.service` with its socket units (systemd makes the broker's socket root:aqmas 0660), sets `[vetting] socket`, restarts the broker and checks it reaches the socket; signs the OpenAI vetter out of ChatGPT when it switches to an API key | Choose the vetters, models (from the key's list once a key is stored) and efforts (and prices, optionally); paste the API keys (stored keys are kept when left empty); tap **Run** | Run it again with other settings, or remove it. The broker's previous configuration is restored if it is unhealthy afterwards. |
| **Remove LLM vetting** | Drops `[vetting] socket`, restarts the broker, signs the plan vetter out of ChatGPT and deletes the sign-in, removes the units, the configuration and the keys; deletes the recorded votes and the account unless you keep them. Offered while anything is left: run again it finishes an interrupted removal or deletes votes kept earlier | Keep the votes or not; tap **Run** | Set it up again (keys are entered again). |

Both restart the broker. The OpenAI vetter's ChatGPT sign-in is not a Setup task: it is made on
the same page, in the vetting service (one passkey tap to finish, one to sign out).

A task refuses to start when its prerequisite is missing (sealing needs organisations; an
upgrade needs self-update; the move to buckets needs a format-1 store) or when another task is
running. While a format-1 store waits for the move, upgrades are refused. Every task can be
run again after a failure.

One-time setup that is finished or does not apply to this broker is folded into a closed
**Finished or not needed** section below the queue, so day to day the queue shows only
upgrades, the maintenance passkeys and whatever is still open. That covers "Switch to
organisations" once done, "Seal the store" once sealed, "Move to per-credential buckets"
unless a format-1 store is waiting for it, and "Enable self-update" once enabled. Self-update
returns to the queue when its release sources need it run again (a dropped source, or pinned
sources that differ from the running ones). A task that is running or waiting for you is
always in the queue. The folded cards stay complete, with the last run and "Run again" where
allowed. The API marks them with `"settled": true` in `GET /api/ui/setup`.

**The fleet's CLIs.** Upgrading aqmas here upgrades the bastion only. **Hosts → aqmas on each
host** lists the aqmas version every enrolled host reports and which are behind, and turns
automatic fleet upgrades on (one passkey approval) or off (no passkey). While it is on, every
host that opted in follows the bastion's verified release within minutes, now and after each
later "Upgrade aqmas" you approve here. A host opts in once, on the host: `aqmas autoupgrade
enable` (`sudo aqmas autoupgrade enable` for a system-wide install); the Help page's install
command offers it. The bastion never logs in to a host for this. Details:
[UPDATES.md](UPDATES.md) "Automatic fleet upgrades".

## Changing the configuration

After the switch to organisations the broker pins a fingerprint of its configuration (the SSH
targets, `[ttl]`, `[cloudflare]`, the CA pins and `public_base_url`). To add, remove or change
an SSH target (or `[ttl]`, or `[cloudflare]`):

1. Edit `/etc/aqmas/config.toml` on the bastion (as root; keep a copy of the version you
   are replacing).
2. Restart aqmasd: `systemctl restart aqmasd`, or **Settings → Setup → Restart aqmasd**. It
   starts and holds back what changed; everything else is served as before. You get a
   notice "configuration changed", and the Settings tab is marked.
3. Open **Settings → Configuration**. Check every difference (each key with its
   pinned value and its value in the file), what is held, and what approving does. Tap
   **Approve this configuration…** and your passkey (on a sealed broker the tap also opens
   the SSH CA for an instant: it signs the re-pin). The new configuration is pinned and
   served at once; approvals, auto-approvals and grants made for the changed targets end,
   and agents ask again. A changed `[ttl]` or `[cloudflare]` takes effect at the next
   restart: restart aqmasd once more (the card and Settings say so). Settings shows how
   often the configuration was re-pinned and when.

To **discard** the change instead, restore the previous file and restart aqmasd: the held
parts come back as they were, and there is nothing to approve. A change of the CA or of
`public_base_url` cannot be approved: aqmasd refuses to start until the file is restored.
If the file is edited again before you approve, the approval is refused: restart aqmasd and
review the new difference. Details: [ORGANISATIONS.md](ORGANISATIONS.md#configuration-changes).

**A change an agent proposes** (0.18.0): an agent may propose a whole new version of the file
(`aqmas config propose`). Its card on Approvals is marked "Changes aqmas itself" and shows every
changed line; approving it (a pinned passkey) has the root runner check the file again, keep a
copy of the old one, write the new one and restart aqmasd, then step 3 above applies. Trust
anchors (seal, update sources, bastion, Access, notifications, addresses, token files) cannot
be changed this way ([API.md](API.md#configuration-proposals-0180)).

**A new SSH target an agent prepared** needs none of this (0.18.0): the agent proposes it
(`aqmas target propose`), and you approve it on its card under Approvals with one tap; it is
served at once and kept in the pinned configuration rather than the file
([HOSTS.md](HOSTS.md#adding-a-target-without-editing-the-file-0180)).

**The per-host Linear caps** (`[linear] host_calls_per_hour` and `host_points_per_hour`,
0.24.0; [LINEAR.md](LINEAR.md) §2.5) are not part of the configuration fingerprint either:
edit the file and restart aqmasd, with nothing to approve. A rollback to 0.23.0 refuses a file
that has `[linear]`: remove it first ([UPDATES.md](UPDATES.md)).

**Enabling LLM vetting** (`[vetting] socket`, off by default) is the task "Set up LLM vetting"
on Settings → Shadow votes (above); it writes `[vetting]` itself. `[vetting]` is not part of the
configuration fingerprint, so setting it needs no review. Doing it by hand instead is described
in [LLM-VETTING.md](LLM-VETTING.md) §1.

## Install the runner (once, as root)

```sh
sudo aqmasd maint-init
```

That is all for the default, where releases come from the public GitHub repository alone.
To pin other sources (a fork, an SSH remote, an optional second release source):

```sh
sudo aqmasd maint-init --repo ssh://git@forge.example.com/example/agent-quartermaster.git \
     --github-api https://api.github.com/repos/example/agent-quartermaster \
     --second-api https://forge.example.com/api/v1/repos/example/agent-quartermaster
```

This creates the spool (`/var/spool/aqmas-update`, root:aqmas 0730), the release cache and
status directory (`/var/lib/aqmas-releases`), root-only state (`/var/lib/aqmas-maint`) and
backups (`/var/lib/aqmas-backups`); a key that pasted secrets are sealed to
(`/etc/aqmas/maint-secrets.key`, root 0600); the read-only deploy key, only when the
release repository is an `ssh://` remote (`/etc/aqmas/repo-key`, public half shown on the
Setup page); the units `aqmas-maint.path`
and `aqmas-maint.service`; and, **only if there are none yet**, the maintenance pins
(`/etc/aqmas/update-passkeys.json`, root 0600) from the passkeys registered at that moment.
That first pinning is trust on first use, which is why it happens in your terminal session
and not through a request. `--repin` repeats it (the way back in if every pinned passkey is
lost).

The source flags **pin the release sources** (`/etc/aqmas/maint-sources.json`): `--repo`
(required when pinning), `--github-api` (default: the compiled GitHub repository) and
`--second-api` (default: none, GitHub only; `--forgejo-api` is its old name). On a machine that already uses a second source, leaving `--second-api` out is refused unless `--github-only` says that dropping it is intended. "Enable
self-update" accepts exactly one set of sources: the pinned ones; without a pin the
`[updates]` table of the root-owned configuration; with neither, the public GitHub
repository alone. Where releases come from is decided at the machine, so no request from the
page, and no misused passkey tap, can point the bastion at another publisher, add a source
or drop a configured one. Changing them is an edit of `[updates]` or a `maint-init --repo …`
at the machine, followed by "Enable self-update" again ([UPDATES.md](UPDATES.md)).

`aqmasd.service` must allow the spool (`ReadWritePaths=-/var/spool/aqmas-update`, as
shipped); because that entry only takes effect if the directory exists when the broker
starts, `maint-init` restarts a running broker once after creating the spool.

## What the runner trusts

The spool is writable by the broker, so the runner treats every byte in it as hostile.

* **Tasks are compiled in.** The request names a task; it never carries a command, a path or
  a script. Unknown tasks, unknown parameter keys, non-canonical parameter text and values
  outside each task's patterns are refused before anything runs (`internal/maint/spec.go`).
* **The owner's signature is checked by root.** The request is the canonical text plus the
  WebAuthn assertion. The runner checks the assertion against its own pinned public keys, user
  verification, the RP origin from the root-owned configuration, an issuance time at most
  three minutes old, and a replay record. The broker cannot produce such a signature.
* **A sealing is finished only on root's own evidence.** Before it pins the activation or
  deletes a single key file, the runner verifies that a pinned passkey signed the activation
  and that the signed manifest is the one in the database and names the recovery key of the
  signed task. The database merely saying "sealed" is not enough. (That the store really
  opens is what the drill and your first approval show.)
* **Pasted secrets are sealed to the runner.** The browser encrypts them (HPKE, P-256 /
  HKDF-SHA256 / AES-128-GCM) to the runner's public key; the signed text binds the SHA-256 of
  that packet. The broker's log, audit trail and spool hold only ciphertext.
* **Status is public and contains no secrets:** fixed step text, digests, public keys.
* **Pins change only by a signed task** (or `maint-init --repin` on the machine). The new list
  is spelled out in what you sign, as credential ID and public-key digest; the page names
  every passkey being added or removed; and the runner takes a key from the broker's record
  only when it matches the signed digest.
* **Release sources are fixed at the machine** (see above), and the forge host keys you sign
  go into `/etc/aqmas/known_hosts`, used only by the broker's and the builder's `git fetch`,
  never into the system-wide SSH configuration. The page computes host-key fingerprints
  itself from the lines it will sign.
* **The runner ships inside `aqmasd`** (`aqmasd maint-run`), so an approved upgrade also
  upgrades the runner. This is a deliberate convenience: an approved release now determines
  the code that will verify later approvals. Units, pins and the secrets key are not touched
  by an upgrade.

**What a signature does not prove.** The approval page is served by the broker, and a passkey
is not a trusted display: it signs whatever challenge the page hands it. A *compromised*
broker (or anything that can alter the page in transit, such as the party terminating TLS
for the tunnel) can therefore turn any passkey tap, even a login, into an approval of any
task on this page: replace the pins with its own key, start a sealing, approve an upgrade.
It can also show the browser another key to seal pasted secrets to. What it still cannot do
is make root run anything that is not compiled in, or install a build that the release
sources decided at the machine (GitHub alone by default, a second source where one is
configured) do not all publish. So the root boundary holds against a broker bug or a
stolen database; against a broker you have reason to distrust, the defence is not to tap.
Rebuild it instead.

For LLM vetting the runner creates and deletes the `aqmas-vet` account, writes and deletes
`/etc/aqmas-vet` (a configuration generated from the signed settings and proved by loading it
with the vetting service's own loader; the keys root 0600), installs and removes
`aqmas-vet.service` and its socket units `aqmas-vet.socket` (root:aqmas 0660, made by systemd)
and `aqmas-vet-operator.socket`, runs `aqmasd vet health` and `aqmasd vet chatgpt-logout
--forget` as `aqmas-vet` (fixed arguments; the logout goes through the running service, so a
renewal it holds only in memory is revoked too), and edits `[vetting]` in `config.toml`. It never
puts an account in another account's group; it takes `aqmas-vet` out of the broker's group,
removes the broker drop-in (before restarting the broker) and a `/run/aqmas-vet` that is not
root's that an earlier, unreleased version left. It deletes `aqmas-vet` only if it is a system
account. It learns whether the broker reaches the socket
only from the broker's own record (setup-facts), and only to verify.

For the bastion and routine tasks the runner additionally creates and deletes the
`aqmas-inspect` account, runs the embedded host-trust installer against this machine's sshd,
writes root's bastion allowlist and the admin account's principals file, runs `dnf upgrade`
in a transient unit, restarts the tunnel service or the machine, and reads and trims the
journal: all with fixed arguments, the only request-derived values on a command line being
one boolean (as the presence of fixed arguments) and one bounded integer.

Things the runner does as root, all with fixed arguments: stop/start `aqmasd` (maintenance
modes are selected by a drop-in under `/run`, gone after a reboot), copy and restore the state
and configuration directories, edit `config.toml` (each edit is proved by re-parsing: the
result must equal the old configuration with exactly the intended fields changed), delete the
retired plaintext key files, install packages and toolchains, write token files, and run the
embedded release installer.

An interrupted task (crash, power loss) leaves a journal; the path unit starts the runner
again and it either finishes (after a signed activation) or restores the previous state. If
finishing keeps failing it retries a few times, then stops and names the one command to run
on the machine. An upgrade whose automatic rollback fails is retried and stopped the same way
([UPDATES.md](UPDATES.md) "Approval, install and recovery"); until a person has dealt with
either, no new task runs. A task that fails or a request that is refused is reported on the page and
is not an error for systemd: `journalctl -u aqmas-maint` has the detail.

## Sealing from the browser

The page offers to **generate the recovery key in the browser** (a native age X25519
identity, made with WebCrypto, never sent anywhere) or to take a public key you made with
`age-keygen`. Save the secret half (`AGE-SECRET-KEY-1…`) in your password manager before you
continue: with a backup of the database it decrypts everything, and it is the only way back if
every passkey is lost.

Copying the key puts it on the clipboard and downloading it writes a plain file: move it into
the password manager and clear both. The page cannot check that you really saved it; the
drill below is what proves the copy you kept works.

The recovery drill runs **on the bastion** (an owner decision trading the isolated-machine
drill of [SEAL-OPERATIONS.md](SEAL-OPERATIONS.md) for one you will actually do): you paste
the secret half once; the browser seals it to the import process, which opens every staged
scope key from its recovery wrap, then every bucket and record, and keeps only the
result. The key is not written or logged, and the process exits at activation. This
proves the key you saved works. It does not prove the bastion never saw it, so treat a
bastion compromise during that window as exposure of the recovery key.

Before activation the page shows the manifest (scopes, buckets, CA pins); activation is a
plain passkey signature over it, which the runner verifies against its pins. After
activation the runner pins the manifest digest in the root configuration, blanks
`ntfy.topic_url` (approval notices now use the copy in the database's unsealed
`notice_channel`; set or change it later with `aqmasd notice-topic`,
[NOTIFICATIONS.md](NOTIFICATIONS.md)), deletes `ca/ssh_user_ca`, `ca/client_ca.key`, the Cloudflare parent token
files and their `LoadCredential=` lines, keeps `manifest.json` (public) under
`/var/lib/aqmas-backups/sealed-…/`, starts the broker with every bucket closed and, unless you
untick it, deletes every older backup in `/var/lib/aqmas-backups` because those still hold the
private keys. The Cloudflare minter parent is not imported: revoke it at Cloudflare. Deleting files does not erase old disk blocks or off-box copies; rotate what
matters ([SEAL-OPERATIONS.md](SEAL-OPERATIONS.md)).

The optional restart alert (`lock_alert`) takes a dedicated ntfy topic URL and a
publish-only token. They are stored root-only in `/etc/aqmas-alert/` for the separate
`aqmas-lock-alert.service`, which tells you when a restart has closed every bucket.

**Moving a format-1 store** (sealed by v0.4.1) works the same way in `bucket-migrate` mode,
with one more step first: a tap by a format-1 unlock passkey opens the old master key once,
the broker stages every credential in its bucket in memory and wipes that key. The move is
one-way; until you activate, cancelling or a failure restores the configuration and the
format-1 broker. `purge_backups` then deletes only the format-1 backups of this store: the
pre-migration backup and any other backup in the backup directory whose configuration pins the
same format-1 manifest (an earlier update's rollback point taken under v0.4.1, say); they
still hold format-1 data ([SEAL-OPERATIONS.md](SEAL-OPERATIONS.md)). It keeps everything else:
backups without that pin (unsealed copies from before sealing, rollback points without a
configuration), the new manifest copy `sealed-<digest>`, and state a restore once set aside
beside the data directory (`<data_dir>.displaced-*`). The task result reports
`backups_deleted` and, when such state exists, `displaced_kept`; delete those yourself once
you no longer need them. If the pre-migration backup or its pin cannot be read, nothing is
deleted and `format1_backups` says so.

## Web API

All under a signed-in session. `GET` works in every mode, with every bucket closed.

* `GET /api/ui/setup` →
  `{mode, runner_installed, runner_version, secrets_key, deploy_key, passkeys[], current?, refused?, tasks[], update_sources, vetting?}`.
  `vetting` is the installed LLM vetting configuration as the runner last read it, without keys:
  `{installed, params (the task's parameters, key flags false), keys:{anthropic, openai, local:
  stored or not}, leftovers (not installed, but files of an earlier installation remain), problem?}`.
  Tasks carry `group`:
  `""` the Setup queue, `bastion` and `routine` Settings → Bastion access, `vetting` Settings →
  Shadow votes.
  `mode` is `serve`, `cutover`, `seal-setup` or `bucket-migrate`. Each task is its fixed description (`id`,
  `title`, `summary`, `steps[]`, `reversible`, `secrets[]`) plus `state` (`available`,
  `blocked`, `idle`, `running`, `waiting`, `done`, `failed`), `blocked_by`, `rerunnable` and
  `last` (the last run: `request`, `state`, `step`, `waiting_for`, `deadline`,
  `started_at`, `finished_at`, `message`, `log[]`, `result{}`; `request` is the first 16
  hex characters of SHA-256 of the canonical text that started it). `passkeys[]` are
  `{id, credential, key_sha256, name, pinned, current}`.
  `update_sources` is `{repo, github_api, second_api, origin, compared[], active[], note?}`:
  the release sources "Enable self-update" accepts (`second_api` is `""` for GitHub only),
  where they were decided (`origin`: `pinned`, `config` or `default`), their names
  (`compared`: `"GitHub"`, `"second source (HOST)"`), the names the running broker compares
  now (`active`, empty while self-update is off) and a `note` when the page should say
  something (GitHub only), and a `problem` when updates are blocked because the configuration
  names fewer sources than the machine's pin or its installed release ([UPDATES.md](UPDATES.md)):
  the page shows it as an error with the fix, and “Upgrade aqmas” is blocked by it.
* `GET /api/ui/setup/cutover/preview` → `{id, plan}`: the plan the cutover would propose now.
* `POST /api/ui/setup/host-key {repo}` → `{host, keys:[{line, fingerprint}]}`: the forge's SSH
  host keys as the broker sees them, for you to compare (an `ssh://` repository only). They
  only count once signed. The route needs a session and no passkey tap, so the broker connects
  only for `update_sources.repo`, the repository this machine takes releases from (409 for any
  other; the page sends no other), at most 10 times per 10 minutes for every session together
  (429 `rate_limited`), and audits each read before it connects (`setup_host_key`, object
  `setup:enable-updates`, detail `host=…`; decision `261224-202043-03`).
* `POST /api/ui/setup/{task}/challenge {params, secrets_sha256}` → the usual
  `{challenge_id, canonical, public_key}`.
* `POST /api/ui/setup/{task}/run {challenge_id, assertion, secrets, request?}` → `{ok}`; the
  request is now in the spool. A passkey that is not pinned is refused here with an
  explanation. `request` names a maintenance request an agent queued
  ([BASTION-ACCESS.md](BASTION-ACCESS.md) §7): it is marked approved in the same transaction,
  and only if it asked for exactly the signed task and parameters.
* `POST /api/ui/setup-requests/{id}/dismiss {}`: drop a queued request. Unsigned, like cancel.
* `POST /api/ui/setup/cancel {}`: ask a waiting task to give up. Unsigned on purpose: it can
  only return to the state before the task.
* `POST /api/ui/seal/drill {packet}` (seal import or bucket migration): the sealed recovery
  identity. The seal status `stage` carries `drill_key` and `drilled`; the staging taps are in
  [API.md](API.md#buckets).

Canonical text of a setup approval (keys sorted, as for every object):

```json
{"action":"run","id":"seal","issued_at":"2026-11-22T10:00:00Z","nonce":"…","object":"setup","params":"{\"recipient\":\"age1…\",\"purge_backups\":true,\"lock_alert\":false}","secrets_sha256":"","v":1}
```

`params` is the task's parameters as one JSON string with **keys in this fixed order** and no
extra whitespace; `secrets_sha256` is the SHA-256 of the raw secrets packet, or `""`:

| Task | `params` | Secrets (JSON object sealed to `secrets_key`, HPKE info `aqmas-setup-secrets-v1\0<task>`) |
|---|---|---|
| `cutover` | `{}` | none |
| `seal` | `{"recipient","purge_backups","lock_alert"}` | `ntfy_token`, `ntfy_topic_url` when `lock_alert` |
| `buckets` | `{"purge_backups"}` | none |
| `enable-updates` | `{"repo","github_api","second_api","known_hosts":[sorted lines],"github_token":bool,"second_token":bool}`; `second_api` is `""` without a second source, `known_hosts` is `[]` unless `repo` is `ssh://` | `github_token` and/or `second_token` as flagged |
| `sync-passkeys` | `{"pins":[{"id","key_sha256"}]}` | none |
| `bastion-access` | `{"name","address","port","admin_user","ssh_ca","exec"}` | none |
| `bastion-allow` | `{"hosts":[{"id","name","address"}]}` (sorted by `id`), or `{"hosts":[],"any_personal":true}` for any host admitted to Personal | none |
| `bastion-access-remove`, `reboot`, `restart-cloudflared`, `restart-broker`, `disk-usage` | `{}` | none |
| `os-update` | `{"kernel"}` | none |
| `journal-vacuum` | `{"keep_days"}` | none |
| `vetting-setup` | `{"anthropic":{"enabled","model","effort","price":{"input","output","cache_read","cache_write"}},"openai":{"enabled","auth","model","effort","price":{…}},"local":{"enabled","base_url","model","tls_pin_sha256","model_sha256"},"egress_proxy","retention_days","anthropic_key","openai_key","local_key"}`: the complete configuration; prices are decimal text without trailing zeros (`""` = none) and optional (empty: the built-in price for the model, or the cost logged as unknown; entered: at least input and output), `auth` is `key` or `chatgpt` (no price then). A vetter on an API key whose provider has a monthly cap (the broker's facts) and whose model has neither an entered nor a built-in price is refused | `anthropic_key`, `local_key`, `openai_key` as flagged (absent: the stored key is kept) |
| `vetting-remove` | `{"keep_data"}` | none |

A packet is `base64url(enc ‖ ciphertext)` of HPKE base mode with an empty AAD. The drill
packet uses the same construction with the import process's `drill_key` and info
`aqmas-seal-drill-v1\0` followed by the 32 raw bytes of the staged installation ID.

## Trust limits

A compromised broker can refuse to queue a task, lie about progress, show a misleading page,
and (see *What a signature does not prove*) misuse a tap. It already holds every credential
until the store is sealed. Without a tap from a pinned passkey it cannot make the runner do
anything, and with one it is still limited to the compiled-in tasks and the pinned release
sources. The release-reading tokens are stored root:aqmas 0440 because the broker reads them
to discover releases. The first pins come from the broker's database at `maint-init` time.
The secrets key is static: a later leak of `/etc/aqmas/maint-secrets.key` exposes packets
somebody recorded earlier. Self-update cannot change the pinned toolchains or the unit files;
those remain manual changes.
