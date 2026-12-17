// Wire types for the web UI API (docs/API.md section 2). Mirrors internal/api/types.go,
// which is the source of truth. A few fields stay optional here so the UI degrades
// gracefully against an older server.

export interface Requester {
  tool: string; // self-reported, untrusted
  session_id?: string;
  cwd?: string;
  pid?: number;
  user: string;
}

export interface PendingSSH {
  principal: string;
  target_address: string;
  target_port: number;
  requested_target?: string;
  target_host: string;
  login_user: string;
  key_fingerprint: string;
}

/** Enrollment detail for kind "enrollment" (api.PendingEnrollment). */
export interface PendingEnrollment {
  replaces_id: string;
  max_ssh_seconds: number;
  max_standing_hours: number;
  class: "agent" | "owner-device";
  csr_fingerprint?: string;
  ssh_host_key_fingerprints?: string[];
  replaces_existing?: boolean;
}

/** Cloudflare detail for kind "cloudflare" (api.PendingCloudflare, API.md 5.7). */
export interface PendingCloudflare {
  scope: string;
  params: Record<string, string> | null;
  scope_params: string; // exactly as it will be signed
  mode: string; // "proxy" | "token"
  ip_condition: string; // "" in proxy mode; sorted CIDRs joined by ","
  title: string; // the server catalogue's words (supplement only)
  description: string;
  risk: string; // "low" | "medium" | "high" | "admin"
  standing_allowed: boolean;
  permissions?: string[]; // token mode: the child token's policy in plain words
  notes?: string[];
  /** The Cloudflare item's path and account (decision 261205-093808-01; also in the signed
   * scope binding, scoped_facts); the account's name and the token's digest are context, not
   * signed. */
  item?: string;
  account_id?: string;
  account_name?: string;
  token_digest?: string;
}

/** Bastion detail for kind "bastion" (api.PendingBastion, docs/BASTION-ACCESS.md). */
export interface PendingBastion {
  level: string; // "inspect" | "root" ("unknown" when access is no longer installed)
  target: string;
  target_address: string;
  target_port: number;
  login_user: string;
  principal: string;
  key_fingerprint: string;
  host_id: string;
  ssh_ca: string;
  host_key: string;
  cert_profile: string;
  sealed: boolean;
  /** Labels of the buckets open right now, sorted (root only). */
  open_buckets: string[] | null;
  alert_channel?: boolean;
  /** A root session's first approval (decision 261210-190000-01): the confirmation repeats
   * this choice before `until`. */
  first?: { ttl_seconds: number; close_buckets: boolean; at: string; until: string };
}

/** A maintenance task queued by an agent, kind "setup" (api.PendingSetup). */
export interface PendingSetup {
  task: string;
  title: string;
  summary: string;
  steps: string[] | null;
  reversible: string;
  warning?: string;
  /** The task's canonical parameter text: exactly what an approval signs. */
  params: string;
  blocked?: string;
}

/** Response of a decide on a bastion request (api.BastionDecision). */
export interface BastionDecision {
  id: string;
  kind: string;
  status: string;
  level: string;
  closed_count: number;
  alert: string; // root: sent | failed | off
  /** 1: a root session's first approval went through; it waits for the confirmation. */
  step?: number;
}

export interface BastionHost {
  id: string; // enrollment id
  name: string;
  class?: string;
  address: string;
  allowed: boolean;
  allowed_address?: string;
  gone?: boolean;
}

export interface BastionSession {
  grant_id: string;
  level: string;
  requesting_host: string;
  login_user: string;
  not_before: string;
  not_after: string;
  status: string; // active | expired | revoked
  close_buckets: boolean;
  closed_count: number;
  alert: string; // "" | sent | failed | off
  delivered_at?: string;
}

/** GET /api/ui/bastion (api.BastionView). */
export interface BastionView {
  enabled: boolean;
  name?: string;
  address?: string;
  port?: number;
  admin_user?: string;
  /** Agents may ask to run exact commands as root here ([bastion] exec). */
  exec?: boolean;
  /** Root allows any host admitted to Personal to ask for root (decision 261210-190000-01). */
  any_personal?: boolean;
  /** The account that installed aqmas here: the suggested admin account. */
  suggested_admin_user?: string;
  inspect_user: string;
  ssh_ca: string;
  sealed: boolean;
  alert_channel: boolean;
  hosts: BastionHost[] | null;
  sessions: BastionSession[] | null;
  root_until?: string;
  tasks: string[] | null;
}

/** Kind "exec" (api.PendingExec, docs/EXEC.md): one command bound into the certificate. */
export interface PendingExec {
  target_host: string;
  target_address: string;
  target_port: number;
  login_user: string;
  principal: string;
  key_fingerprint: string;
  argv: string[];
  cwd: string;
  env: string[] | null;
  /** The exact stdin bytes, standard base64 (Go []byte); "" for none. */
  stdin: string | null;
  stdin_sha256: string;
  exec_flags: string[] | null;
  exec_helper: string;
  tier: string; // "ordinary" | "high"
  template?: string;
  template_name?: string;
  template_revision?: number;
  /** Why a matching template did not decide (server's words, shown as such). */
  template_note?: string;
  /** The static analysis findings (docs/EXEC.md §5.1), as the canonical's exec_analysis
   * carries them; message is the broker's words (the page shows its own). */
  analysis?: ExecFindingWire[] | null;
  /** This broker's analysis refuses the stored command (asked before an upgrade): it can only
   * be denied. The broker's message. */
  analysis_refused?: string;
}

/** api.ExecFinding. */
export interface ExecFindingWire {
  code: string;
  severity: "info" | "warn" | "high";
  word: number;
  start: number;
  end: number;
  message?: string;
}

/** One typed parameter of a command template (api.ExecParam). Fields that do not belong to
 * the type are absent. */
export interface ExecParam {
  name: string;
  type: "enum" | "int" | "name" | "path" | string;
  values?: string[];
  min?: number;
  max?: number;
  max_len?: number;
  prefixes?: string[];
}

/** One command template (api.ExecTemplate, docs/EXEC.md §7). */
export interface ExecTemplate {
  id: string;
  name: string;
  targets: string[];
  users: string[];
  argv: string[];
  params: ExecParam[];
  cwd: string;
  approval: "auto" | "tap" | string;
  max_per_hour: number;
  note: string;
}

/** GET /api/ui/exec-templates: one entry per organisation (api.ExecTemplates). */
export interface ExecTemplates {
  org_id: string;
  revision: number;
  templates: ExecTemplate[] | null;
  uses_24h: Record<string, number> | null;
}

export interface PendingItem {
  scoped_facts?: Record<string,string|number>;
  max_standing_hours?: number;
  id: string;
  kind: string; // "ssh" | "enrollment" | "cloudflare" | "exec" | ...
  exec?: PendingExec;
  created_at: string;
  expires_at: string;
  requesting_host: string;
  requesting_address: string;
  requester: Requester;
  reason: string; // untrusted
  ssh?: PendingSSH;
  enrollment?: PendingEnrollment;
  cloudflare?: PendingCloudflare;
  bastion?: PendingBastion;
  setup?: PendingSetup;
  ttl_requested: number;
  ttl_max: number;
  risk: string; // "normal" | "high" (Cloudflare: low/medium -> normal, high/admin -> high)
  similar_recent: number;
  status?: string; // only on GET /api/ui/requests/{id} and /api/ui/enrollments/{id}
}

export interface StandingApproval {
  indefinite?:boolean;
  scoped_facts?: Record<string,string|number>;
  id: string;
  requesting_host: string;
  kind: string;
  target_host: string;
  login_user: string;
  max_ttl_seconds: number;
  expires_at: string;
  uses: number;
  // kind "cloudflare" (target_host/login_user empty then)
  scope?: string;
  scope_params?: string;
  mode?: string;
  /** kind "cloudflare": the item's path. */
  item?: string;
}

export interface GrantSummary {
  indefinite?:boolean;
  scoped_facts?: Record<string,string|number>;
  id: string;
  kind: string;
  status: string;
  target_host?: string;
  login_user?: string;
  requesting_host?: string; // set in UIState.grants
  not_before: string;
  not_after: string;
  // kind "cloudflare"
  scope?: string;
  scope_params?: string;
  mode?: string;
  /** kind "cloudflare": the item's path. */
  item?: string;
  /** kind "ssh": the certificate carries no source-address (source_address = false). */
  not_address_bound?: boolean;
}

export interface AuditEntry {
  at: string;
  actor: string;
  action: string;
  object: string;
  detail?: string;
}

export interface UIOwner {
  name: string;
  passkeys: number;
}

/** Icon keys the server sends in PasskeyInfo.icon (api.PasskeyIcon*). */
export type PasskeyIcon =
  | "apple"
  | "bitwarden"
  | "onepassword"
  | "google"
  | "chrome"
  | "windows"
  | "microsoft"
  | "samsung"
  | "yubikey"
  | "manager"
  | "unknown";

/** One registered owner passkey (api.PasskeyInfo). */
export interface PasskeyInfo {
  /** The raw credential ID (base64url); sealed installations only. */
  raw_id?: string;
  /** Hex of the first 16 bytes of SHA-256(credential ID); the canonical "passkey" id. */
  id: string;
  nickname: string;
  /** Friendly name from the AAGUID, or "Unknown authenticator". */
  authenticator: string;
  icon: PasskeyIcon | string;
  aaguid: string; // "" when the authenticator reported none
  transports: string[] | null;
  /** Synced (multi-device) passkey; false = device-bound (e.g. a hardware key). */
  backup_eligible: boolean;
  backup_state: boolean;
  sign_count: number;
  created_at: string;
  last_used_at?: string;
  /** The passkey this session signed in with. */
  current: boolean;
}

export interface UIState {
  seal_enabled?: boolean;
  catalogue_enabled?:boolean;
  migration?:{id:string;plan:string;recovery_sha256:string};
  owner: UIOwner;
  pending: PendingItem[] | null;
  standing: StandingApproval[] | null;
  recent: AuditEntry[] | null;
  grants?: GrantSummary[] | null; // active grants (api.UIState.grants)
  passkeys?: PasskeyInfo[] | null; // api.UIState.passkeys (absent on an older server)
  /** Set while a root certificate for the bastion is unexpired and unrevoked. */
  bastion_root_until?: string;
  /** The configuration file differs from the pinned one: Settings shows the review. */
  config_changed?: boolean;
}

export type Action = "approve" | "deny" | "revoke" | "add" | "rename" | "remove" | 'activate' | 'create' | 'replace' | 'admit' | "confirm";

export interface ChallengeRequest {
  standing_seconds?:number;
  plan?:string;indefinite?:boolean;standing_indefinite?:boolean;
  action: Action;
  ttl_seconds?: number;
  standing_hours?: number;
  /** Passkey rename: the new nickname. */
  nickname?: string;
  /** Root bastion approval of a sealed store: close every open bucket first. */
  close_buckets?: boolean;
}

/** Response of register/finish (api.RegisterResult). */
export interface RegisterResult {
  ok: boolean;
  passkey?: PasskeyInfo;
}

/** Response of /api/ui/passkeys/{id}/rename and /remove (api.PasskeyChange). */
export interface PasskeyChange {
  ok: boolean;
  id: string;
  action: "rename" | "remove";
  nickname: string;
  /** The removed passkey was this session's: signed out. */
  signed_out: boolean;
}

/** Response of every .../challenge endpoint. `public_key` is go-webauthn's
 * CredentialAssertion (`{publicKey: {...}}`) or the bare request options. */
export interface ChallengeResponse {
  challenge_id: string;
  canonical: string;
  public_key: unknown;
  /** Seal format 2: the buckets the tap opens (docs/BUCKETS.md §4.2). */
  open?: { descriptor: string };
}

/** Response of login/begin and register/begin (api.CeremonyBegin). */
export interface BeginResponse {
  challenge_id?: string;
  public_key?: unknown;
}

export interface ApiErrorBody {
  error: string;
  message: string;
}

// ---- Forgejo (docs/FORGEJO.md; internal/api/forgejo.go) ----
// Calls act as the item's bot account, never the owner. Times are Unix milliseconds.

/** A Forgejo item's own part of its Vault set view (`forgejo` on a set of kind "forgejo"). */
export interface FJItemView {
  base_url: string;
  login: string;
  user_id: number;
  /** Of the sealed token (16 hex): what the signed metadata names. */
  digest: string;
  clone_hosts: string[];
  bounds: import("./fjaccess").Bounds;
  /** When sealed, or the last "Check again" that succeeded (0: unknown). */
  checked_at: number;
}

/** POST /api/ui/forgejo/check: what Forgejo said about a pasted address and token (api.FJCheck). */
export interface FJCheck {
  base_url: string;
  version: string;
  login: string;
  user_id: number;
  digest: string;
  clone_hosts: string[];
  warnings: string[];
}

/** POST /api/ui/forgejo/recheck: what Forgejo says now about an item's sealed token. */
export type FJTokenStatus = "ok" | "refused" | "admin" | "other_user" | "forgejo_error" | "unreachable";
export interface FJRecheck {
  set_id: string;
  checked_at: number;
  ok: boolean;
  status: FJTokenStatus;
  problems: string[];
}

/** A Forgejo grant request, grant or "don't ask again" rule on the owner's page
 * (api.FJOwnerRequest). `repositories`, `level`, `caps` and `ttl_seconds` are as requested;
 * `grant_*` as approved. */
export interface FJOwnerRequest {
  id: string;
  ref: string;
  kind: "forgejo";
  status: string;
  path: string;
  set_id: string;
  host: string;
  address: string;
  enrollment: string;
  class: string;
  admission_generation: number;
  policy_revision: number;
  service_revision: number;
  /** The bot account the item acts as, as the request's binding names it (signed). */
  login: string;
  reason: string;
  created_at: number;
  expires_at: number;
  repositories: string[];
  level: string;
  caps: string[];
  ttl_seconds: number;
  high_risk: boolean;
  soft_cap_seconds: number;
  standing_cap_seconds: number;
  grant_repositories?: string[];
  grant_level?: string;
  grant_caps?: string[];
  /** Owners whose container registry the request names (docs/FORGEJO.md §6); absent when none. */
  registry?: string[];
  grant_registry?: string[];
  grant_ttl_seconds?: number;
  until?: number;
  standing_until?: number;
  calls: number;
  writes: number;
  /** Set when a "don't ask again" rule approved it: the rule's request ID. */
  rule?: string;
}

/** An issue waiting to be filed with its exact text (api.FJOwnerIssue): everything the card
 * shows and the passkey signs. `body` includes the broker's footer; `body_sha256` is its hex
 * SHA-256 (the page computes its own and refuses a mismatch). */
export interface FJOwnerIssue {
  id: string;
  ref: string;
  kind: "forgejo-issue";
  status: string;
  path: string;
  set_id: string;
  host: string;
  address: string;
  enrollment: string;
  class: string;
  admission_generation: number;
  policy_revision: number;
  service_revision: number;
  login: string;
  reason: string;
  created_at: number;
  expires_at: number;
  repository: string;
  title: string;
  body: string;
  body_sha256: string;
  labels: string[];
}

/** What a forgejo-issue-approve finish answers (api.FJIssue): filed with its number and
 * address, or failed with what Forgejo answered. */
export interface FJIssue {
  id: string;
  ref: string;
  status: string;
  owner_note?: string;
  approve_url: string;
  created_at: number;
  expires_at: number;
  path: string;
  repository: string;
  title: string;
  labels: string[];
  number?: number;
  url?: string;
  error?: string;
}

/** One live use of an item that deleting it ends (api.ItemUse). */
export interface ItemUse {
  /** signing, ssh-login, ssh-handout, github, forgejo, env */
  what: string;
  /** grant, rule, release */
  kind: string;
  host: string;
  until: number;
}

/** A host's request to delete a whole Vault item (api.ItemDeletionOwner): the item as the
 * request pinned it (set ID and revision, both signed), who asked, and what the card shows. */
export interface ItemDeletionOwner {
  id: string;
  ref: string;
  kind: "item-delete";
  status: string;
  path: string;
  set_id: string;
  item_kind: string;
  title: string;
  revision: number;
  host: string;
  address: string;
  enrollment: string;
  class: string;
  admission_generation: number;
  reason: string;
  created_at: number;
  expires_at: number;
  /** A GitHub item's account; a Forgejo item's "login at address". */
  acts_as?: string;
  fingerprint?: string;
  /** Set when the item is no longer what was asked about: approval and denial are refused; it ends when it expires. */
  stale?: string;
  uses: ItemUse[];
  /** Requests about the item that wait for the owner (they expire). */
  pending: number;
  /** Hosts that asked for or used it in the last 30 days, newest first. */
  recent: { host: string; at: number }[];
  /** Other live items of the same kind in the item's organisation. */
  others_of_kind: number;
}

// ---- Linear (docs/LINEAR.md; internal/api/linear.go) ----
// Calls act as the owner (the item holds the owner's personal API key, restricted in Linear to
// the teams it may reach). Times are Unix milliseconds.

/** A Linear item's own part of its Vault set view (`linear` on a set of kind "linear"). */
export interface LinItemView {
  viewer_id: string;
  viewer_name: string;
  /** The key's user is a workspace admin (a warning, not a refusal). */
  admin: boolean;
  workspace: string;
  workspace_id: string;
  workspace_key: string;
  /** The teams the key reached when it was last recorded (sorted by key). */
  teams: import("./linaccess").Team[];
  /** Of the sealed key (16 hex): what the signed metadata names. */
  digest: string;
  bounds: import("./linaccess").Bounds;
  /** When sealed, or the last "Check again" that succeeded (0: unknown). */
  checked_at: number;
}

/** POST /api/ui/linear/check: what Linear said about a pasted key (api.LinCheck). */
export interface LinCheck {
  viewer_id: string;
  viewer_name: string;
  admin: boolean;
  workspace: string;
  workspace_id: string;
  workspace_key: string;
  teams: import("./linaccess").Team[];
  digest: string;
  warnings: string[];
}

/** POST /api/ui/linear/recheck: what Linear says now about an item's sealed key. */
export type LinKeyStatus = "ok" | "refused" | "other_user" | "other_workspace" | "linear_error" | "unreachable";
export interface LinRecheck {
  set_id: string;
  checked_at: number;
  ok: boolean;
  status: LinKeyStatus;
  problems: string[];
  /** The teams the key reaches now (when ok). */
  teams: import("./linaccess").Team[];
}

/** A Linear grant request, grant or "don't ask again" rule on the owner's page
 * (api.LinOwnerRequest). `level`, `caps` and `ttl_seconds` are as requested; `grant_*` as
 * approved. */
export interface LinOwnerRequest {
  id: string;
  ref: string;
  kind: "linear";
  status: string;
  path: string;
  set_id: string;
  host: string;
  address: string;
  enrollment: string;
  class: string;
  admission_generation: number;
  policy_revision: number;
  service_revision: number;
  /** The Linear user the key acts as and its workspace, as the request's binding names them (signed). */
  viewer_id: string;
  viewer_name: string;
  workspace: string;
  reason: string;
  created_at: number;
  expires_at: number;
  level: string;
  caps: string[];
  ttl_seconds: number;
  high_risk: boolean;
  soft_cap_seconds: number;
  standing_cap_seconds: number;
  grant_level?: string;
  grant_caps?: string[];
  grant_ttl_seconds?: number;
  until?: number;
  standing_until?: number;
  calls: number;
  writes: number;
  /** Set when a "don't ask again" rule approved it: the rule's request ID. */
  rule?: string;
  owner_note?: string;
  /** The requesting host's Linear use in the last hour, all its grants and items together,
   * and the broker's per-host caps ([linear] in its configuration). */
  host_usage?: LinHostUsage;
}

export interface LinHostUsage {
  calls: number;
  points: number;
  calls_cap: number;
  points_cap: number;
}
