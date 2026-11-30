Superseded in part by `261130-225906-01-vetting-socket-activation-and-security-review.md` (socket activation replaces both variants and the fallback into the broker's group; the reach check only verifies; removal is re-runnable)

# LLM vetting is set up, changed and removed from the web UI

- Date: 2026-11-30
- Decided by: the owner ("Setting up vetting should be entirely possible via the web UI"), design
  by an AI agent (lead)
- Status: built
- Replaces: the manual installation in `docs/SETUP.md` ("Enabling LLM vetting ... is not a Setup
  task") and the terminal steps on the Shadow votes page. The manual way stays documented as a
  fallback (LLM-VETTING.md §1).

**What**: two Setup tasks compiled into the maintenance runner, in a new group `vetting` that
Settings → Shadow votes shows (not the Setup queue; the Setup page links to it):

- `vetting-setup`, "Set up LLM vetting". Its parameters are the **complete desired
  configuration**, in Go's field order: per vetter enabled, model, effort and (for API-key
  vetters) the price per million tokens as decimal text; OpenAI `auth` (`key` or `chatgpt`);
  the local server's https address, model id, certificate pin and model digest; egress proxy;
  retention; and three flags saying which API keys follow as sealed secrets (`anthropic_key`,
  `openai_key`, `local_key`; absent = keep the stored key). Strict patterns throughout: model
  IDs, one-word efforts, prices in one spelling (no trailing zeros, so they read back exactly),
  https URLs without credentials, 64-hex pins, an `http://host:port` proxy, keys
  `[A-Za-z0-9_.~+/=:-]{8,512}`.
- `vetting-remove`, "Remove LLM vetting", `{"keep_data"}`.

**What the runner does** (`internal/maint/task_vetting.go`), refusing before anything changes when
an enabled key vetter has neither a stored nor a new key, when the broker's `[vetting] socket`
names another path (an installation made by hand elsewhere), or when the generated configuration
does not load with the vetting service's own loader *and read back as exactly the signed
parameters*:
1. creates `aqmas-vet` (`useradd --system --user-group`, no home, nologin) or checks the existing
   one is a system account in its own group only;
2. writes `/etc/aqmas-vet` root:aqmas-vet 0750, the configuration 0640 (generated from the
   parameters, never free text; the previous one is copied to `/var/lib/aqmas-backups`), new keys
   root 0600 (stored keys stay, also of vetters switched off, so switching back needs no paste);
3. installs `aqmas-vet.service` from the copy shipped in the binary, with `LoadCredential=` lines
   only for enabled vetters that use a key, and the broker's drop-in
   `aqmasd.service.d/50-aqmas-vetting.conf` (`SupplementaryGroups=aqmas-vet`); `daemon-reload`,
   `enable`, `restart`, then waits until the service answers its own user on the socket
   (`runuser -u aqmas-vet -- aqmasd vet health`);
4. sets `[vetting] socket` (not part of the configuration fingerprint) and restarts the broker; if
   the broker is not healthy its previous configuration is restored;
5. **checks that the broker reaches the socket**, from the broker's own evidence: the serving
   broker records, after its first settings push and whenever it changes, whether it reached the
   socket (`ok`, `permission`, `unavailable`, `error`) in its database, and `aqmasd setup-facts`
   hands that record to the runner. Only the broker process, inside its own sandbox
   (`PrivateUsers=yes`), can tell whether the supplementary group opens the socket; a probe from
   the runner could not.
6. On `permission` it applies the documented fallback (LLM-VETTING.md §1) by itself:
   `socket_group = "aqmas"`, `SupplementaryGroups=aqmas` on `aqmas-vet.service`, no broker
   drop-in, and checks again. Before that it checks what joining the broker's group would expose:
   every file under `/etc/aqmas` and the data directory (CA files included) that the group can
   read or write and others cannot, in directories the group can enter. The configuration (unless
   it still holds the ntfy topic URL), the bastion allowlist and the forge host keys hold nothing
   secret and do not count; anything else (a release token, the deploy key) refuses the fallback
   and the task names the files. The variant in use is reported, published in the runner's status,
   and kept on later runs.

An interruption leaves a journal: the next start brings the broker back on its configuration and
reports the task as interrupted (it is safe to run again). The installed configuration (no keys,
only whether each is stored) is published in the runner's public status, so the page starts from
what is installed.

**Removal** drops `[vetting] socket` and restarts the broker, signs the plan vetter out (revoked at
OpenAI, `runuser ... aqmasd vet chatgpt-logout`), disables and removes the unit and the drop-in,
deletes `/etc/aqmas-vet` (keys included; a copy of the configuration is kept), and unless
`keep_data` deletes `/var/lib/aqmas-vet` and the account.

**Accepted:**
- The task owns `/etc/aqmas-vet/config.toml` and the unit: hand edits (timeouts, concurrency, other
  prices) are replaced when it runs again (defaults apply). The root kill switch `enabled` is set
  to true by the task.
- Every run restarts the broker (every open bucket closes), also for a change that would not need
  it: the reachability check needs a fresh broker process.
- In the fallback, `aqmas-vet` can also write into the maintenance spool (root:aqmas 0730). The
  runner treats the spool as hostile already; a request there still needs a pinned passkey's
  signature, and the unsigned cancel marker only ever returns a waiting task to its previous state.
- The broker records its own reachability; a compromised broker could claim `permission` and so
  make the runner put `aqmas-vet` in its group, which gives the broker nothing.
- A later improvement could avoid group membership entirely with systemd socket activation
  (a `.socket` unit owned by root with `SocketGroup=aqmas`); not done now.
