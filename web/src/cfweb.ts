// Cloudflare set up and configured on the approval page (decision 261203-141315-01,
// docs/CLOUDFLARE.md §8.1, docs/API.md "Cloudflare from the web"): the token's permissions
// and Cloudflare's prefilled links, the one canonical form of a configuration (the broker's
// normalCFWeb), and every ceremony with the text the page expects before the tap. Drawing is
// in cloudflarePage.ts.
import type { Api } from "./api";
import { checkTap } from "./review";
import type { SealView } from "./sealPanel";
import { canonicalJSON, upload } from "./vault";
import type { Authenticator } from "./webauthn";

export interface CFNamed {
  name: string;
  id: string;
}
export interface CFWebBindings {
  script: string;
  pages_project: string;
  allow: string[];
}
export interface CFWebScope {
  disabled: boolean;
  max_ttl_seconds: number;
  default_ttl_seconds: number;
  no_auto_approve: boolean;
  no_standing: boolean;
  extra_deny: string[];
}
export interface CFWebConfig {
  account_id: string;
  zones: CFNamed[];
  tunnels: CFNamed[];
  d1_databases: CFNamed[];
  worker_bindings: CFWebBindings[];
  protected_access_hostnames: string[];
  protected_dns_names: string[];
  traefik_origin: string;
  traefik_plain_origins: string[];
  email_forward_allow: string[];
  scopes: Record<string, CFWebScope>;
  /** The owner's deny-list and the exact-call-only list (Forgejo #25): absent when empty, as
   * the broker's canonical form leaves them out. deny_preset: "on", "off" or absent (not set). */
  deny?: string[];
  deny_preset?: string;
  exact_call_only?: string[];
  no_builtin_exact_call_only?: boolean;
  /** Guard rails (#25, the owner's answers): kept for cf.admin; the shapes they do not check
   * kept exact-call only; guards no card may pass ("*": all). Absent when not set. */
  admin_guard_rails?: boolean;
  exact_call_only_shapes?: boolean;
  guards_not_requestable?: string[];
}
/** One entry of a built-in list (api.CFListEntry). */
export interface CFListEntry {
  entry: string;
  reason: string;
  kind?: string;
}
/** What the page shows beside a configuration's deny-list settings (api.CFDenyLists). */
export interface CFDenyLists {
  /** The broker was upgraded from a release with a built-in deny-list: a configuration that
   * does not set deny_preset keeps the preset until the owner chooses. */
  legacy_preset: boolean;
  preset: CFListEntry[];
  exact_call_only: CFListEntry[];
  /** Every guard rail: entry its name, reason what it protects. */
  guards?: CFListEntry[];
}
export interface CFTokenFacts {
  kind: string;
  token_id: string;
  digest: string;
  status: string;
  not_before: string;
  expires_on: string;
}
export interface CFStoredToken extends CFTokenFacts {
  revision: number;
  account_id: string;
  checked_at: number;
  known: boolean;
}
export interface CFScopeDefault {
  name: string;
  title: string;
  risk: string;
  auto_approve: boolean;
  standing_allowed: boolean;
  default_ttl_seconds: number;
  max_ttl_seconds: number;
}
export interface CFWebView {
  available: boolean;
  reason?: string;
  mode: "off" | "file" | "web";
  organisation: string;
  path: string;
  set_id: string;
  pinned_sha256: string;
  review_waiting: boolean;
  restart_required: boolean;
  config: CFWebConfig | null;
  token: CFStoredToken | null;
  bucket_open: boolean;
  warnings: string[];
  scopes: CFScopeDefault[];
  token_revision: number;
  /** At start the configuration pin was older than the one the broker applied last: Cloudflare
   * is held until the owner confirms (action "confirm") or re-applies it. */
  rollback?: CFRollback;
  /** The built-in lists the deny-list settings refer to (a broker before 0.25.0 leaves it out). */
  lists?: CFDenyLists;
}
export interface CFRollback {
  anchor_repins: number;
  anchor_sha256: string;
  repins: number;
  pinned_sha256: string;
  reason: string;
}
export interface CFTokenCheck extends CFTokenFacts {
  accounts: CFNamed[];
  dangerous: string[];
  warnings: string[];
}
export interface CFProbe {
  key: string;
  title: string;
  ok: boolean;
  status: number;
  scopes: string[];
}
export interface CFDiscovery {
  account_id: string;
  zones: CFNamed[];
  tunnels: CFNamed[];
  d1_databases: CFNamed[];
  scripts: string[];
  pages_projects: string[];
  r2_buckets: string[];
  kv_namespaces: CFNamed[];
  probes: CFProbe[];
  notes: string[];
  /** What Cloudflare lists that the configuration compared with does not name (at a setup:
   * everything), each under the name the broker proposes (decision 261215-140000-01). */
  new: CFObjects;
  /** What that configuration names that Cloudflare no longer lists (lists answered in full only). */
  gone: CFObjects;
  /** The lists ("zones", "tunnels", "d1_databases") Cloudflare did not answer in full. */
  partial: string[];
}
export interface CFObjects {
  zones: CFNamed[];
  tunnels: CFNamed[];
  d1_databases: CFNamed[];
}
export type CFAction = "setup" | "configure" | "token-replace" | "remove" | "lookup" | "confirm";
export interface CFChange {
  action: CFAction;
  pinned_sha256: string;
  token_revision: number;
  attempt_id?: string;
  account_id?: string;
  config?: CFWebConfig;
  acknowledged?: string[];
}
export interface CFEndCounts {
  grants: number;
  standing: number;
  requests: number;
  windows: number;
}
export interface CFPreview {
  action: CFAction;
  repin: boolean;
  pinned_sha256: string;
  config_sha256?: string;
  old: CFWebConfig | null;
  new: CFWebConfig | null;
  review?: string;
  ends?: string;
  counts: CFEndCounts;
  warnings: string[];
}
export interface CFApplied {
  ok: boolean;
  action: CFAction;
  pinned_sha256: string;
  restart_required: boolean;
  lookup?: CFDiscovery;
  token?: CFTokenFacts;
}

/** The words the broker's texts use for what a change ends (cfweb.go). */
export const ENDS_ALL = 'every Cloudflare grant, every "approve similar" rule for Cloudflare, every pending Cloudflare request and every open approval window that includes Cloudflare end';
export const ENDS_NOTHING = "nothing: Cloudflare was not set up";
export const ENDS_NO_CHANGE = "nothing: grants continue, and the broker's calls use the new token";

/** What the check calls the permissions a proxy parent should not have. */
export const DANGEROUS_WORDS: Record<string, string> = {
  "api-tokens": "It can read your API tokens (the API Tokens permission). A stolen proxy parent could then make new tokens. Leave API Tokens out.",
  memberships: "It can read account memberships (the Memberships permission). Leave Memberships out.",
};

// ---- the token's permissions (docs/CLOUDFLARE.md §8) ----

export interface CFPermission {
  level: "Account" | "Zone";
  name: string;
  /** Cloudflare's short key for template URLs (developers.cloudflare.com, "API token template
   * URLs"), where it documents one; the others are ticked by hand from the checklist. */
  key?: string;
  type?: "read" | "edit" | "purge";
  why: string;
}
export const PERMISSIONS: readonly CFPermission[] = [
  { level: "Account", name: "Account Settings Read", key: "account_settings", type: "read", why: "aqmas finds the account (every scope); cf.read.private reads members" },
  { level: "Account", name: "Cloudflare Tunnel Write", why: "cf.tunnel.config and reading tunnels" },
  { level: "Account", name: "Access: Apps and Policies Write", key: "access", type: "edit", why: "cf.access.apps, cf.access.policies" },
  { level: "Account", name: "Access: Organizations, Identity Providers, and Groups Write", key: "access_acct", type: "edit", why: "cf.access.idp-org, Access groups" },
  { level: "Account", name: "Access: Service Tokens Read", why: "cf.read lists service tokens (never their secrets)" },
  { level: "Account", name: "Access: Audit Logs Read", key: "access_audit_log", type: "read", why: "cf.read.private" },
  { level: "Account", name: "Access: Users Read", why: "cf.read.private" },
  { level: "Account", name: "Workers Scripts Write", key: "workers_scripts", type: "edit", why: "cf.workers.deploy" },
  { level: "Account", name: "Workers R2 Storage Write", key: "workers_r2", type: "edit", why: "cf.r2.admin, cf.r2.objects" },
  { level: "Account", name: "Cloudflare Pages Write", key: "page", type: "edit", why: "cf.pages" },
  { level: "Account", name: "D1 Write", key: "d1", type: "edit", why: "cf.d1" },
  { level: "Account", name: "Email Routing Addresses Write", why: "cf.email (and Email Sending if you use it)" },
  { level: "Account", name: "Turnstile Sites Read", why: "cf.read reads Turnstile widgets (secret keys redacted)" },
  { level: "Account", name: "Account Rulesets Read", why: "cf.read reads account rulesets" },
  { level: "Account", name: "Account Filter Lists Read", why: "cf.read reads lists and their items" },
  { level: "Account", name: "Notifications Read", why: "cf.read.private reads notification policies and webhooks" },
  { level: "Zone", name: "Zone Read", key: "zone", type: "read", why: "every zone scope" },
  { level: "Zone", name: "Zone Settings Write", key: "zone_settings", type: "edit", why: "cf.zone-settings" },
  { level: "Zone", name: "DNS Write", key: "dns", type: "edit", why: "cf.dns.edit" },
  { level: "Zone", name: "Zone WAF Write", key: "firewall_services", type: "edit", why: "cf.rulesets" },
  { level: "Zone", name: "Transform Rules Write", why: "cf.rulesets" },
  { level: "Zone", name: "Dynamic URL Redirects Write", why: "cf.rulesets" },
  { level: "Zone", name: "Cache Rules / Cache Settings Write", why: "cf.rulesets" },
  { level: "Zone", name: "Cache Purge", key: "cache", type: "purge", why: "cf.cache.purge" },
  { level: "Zone", name: "Workers Routes Write", key: "workers_routes", type: "edit", why: "cf.workers.deploy" },
  { level: "Zone", name: "Email Routing Rules Write", why: "cf.email" },
  { level: "Zone", name: "Page Rules Read", key: "page_rules", type: "read", why: "cf.read" },
  { level: "Zone", name: "Bot Management Read", why: "cf.read" },
  { level: "Zone", name: "SSL and Certificates Read", why: "cf.read reads certificate packs and custom hostnames (validation tokens redacted); never Write" },
];
/** What the proxy parent must not have (docs/CLOUDFLARE.md §8). */
export const LEAVE_OUT: readonly string[] = [
  "API Tokens",
  "Memberships",
  "User Details",
  "Logs and Logpush",
  "SSL and Certificates Write",
  "Zero Trust devices, Gateway, teamnet",
  "Secrets Store",
  "Hyperdrive",
  "Registrar",
  "Billing",
  "Workers Tail",
  "Access: Service Tokens Write",
];

/** Cloudflare's prefilled token form (user or account-owned token). Only documented short
 * keys go into the link; a user-token link drops an unknown key silently, so the page always
 * shows the full checklist too. */
export function tokenTemplateURL(kind: "user" | "account", name: string): string {
  const keys = PERMISSIONS.filter((p) => p.key).map((p) => ({ key: p.key, type: p.type }));
  const q = "permissionGroupKeys=" + encodeURIComponent(JSON.stringify(keys));
  const n = "&name=" + encodeURIComponent(name);
  return kind === "user" ? `https://dash.cloudflare.com/profile/api-tokens?${q}&accountId=*&zoneId=all${n}` : `https://dash.cloudflare.com/?to=/:account/api-tokens&${q}${n}`;
}

// ---- the configuration's canonical form (normalCFWeb in internal/server/cfweb.go) ----

const sortedSet = (xs: readonly string[] | undefined, lower: boolean): string[] => {
  const out: string[] = [];
  for (let x of xs ?? []) {
    x = x.trim();
    if (lower) x = x.toLowerCase().replace(/\.$/, "");
    if (x && !out.includes(x)) out.push(x);
  }
  return out.sort(cmp);
};
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const objects = (xs: readonly CFNamed[] | undefined) => (xs ?? []).map((o) => ({ name: o.name.trim(), id: o.id.trim() })).sort((a, b) => cmp(a.name, b.name));

export function emptyConfig(account = ""): CFWebConfig {
  return { account_id: account, zones: [], tunnels: [], d1_databases: [], worker_bindings: [], protected_access_hostnames: [], protected_dns_names: [], traefik_origin: "", traefik_plain_origins: [], email_forward_allow: [], scopes: {} };
}

export function normalConfig(c: CFWebConfig): CFWebConfig {
  const scopes: Record<string, CFWebScope> = {};
  for (const [name, o] of Object.entries(c.scopes ?? {})) {
    const s: CFWebScope = { disabled: !!o.disabled, max_ttl_seconds: o.max_ttl_seconds | 0, default_ttl_seconds: o.default_ttl_seconds | 0, no_auto_approve: !!o.no_auto_approve, no_standing: !!o.no_standing, extra_deny: sortedSet(o.extra_deny, false) };
    if (!s.disabled && !s.max_ttl_seconds && !s.default_ttl_seconds && !s.no_auto_approve && !s.no_standing && !s.extra_deny.length) continue;
    scopes[name.trim()] = s;
  }
  return {
    account_id: c.account_id.trim(),
    zones: objects(c.zones),
    tunnels: objects(c.tunnels),
    d1_databases: objects(c.d1_databases),
    worker_bindings: (c.worker_bindings ?? [])
      .map((b) => ({ script: b.script.trim(), pages_project: b.pages_project.trim(), allow: sortedSet(b.allow, false) }))
      .sort((a, b) => cmp(a.script, b.script) || cmp(a.pages_project, b.pages_project)),
    protected_access_hostnames: sortedSet(c.protected_access_hostnames, true),
    protected_dns_names: sortedSet(c.protected_dns_names, true),
    traefik_origin: c.traefik_origin.trim(),
    traefik_plain_origins: sortedSet(c.traefik_plain_origins, false),
    email_forward_allow: sortedSet(c.email_forward_allow, true),
    scopes,
    ...denyFields(c),
  };
}

/** The deny-list fields of the canonical form: only those that are set (normalCFWeb). */
function denyFields(c: CFWebConfig): Partial<CFWebConfig> {
  const out: Partial<CFWebConfig> = {};
  const deny = sortedSet(c.deny, false);
  if (deny.length) out.deny = deny;
  const preset = (c.deny_preset ?? "").trim();
  if (preset) out.deny_preset = preset;
  const exact = sortedSet(c.exact_call_only, false);
  if (exact.length) out.exact_call_only = exact;
  if (c.no_builtin_exact_call_only) out.no_builtin_exact_call_only = true;
  if (c.admin_guard_rails) out.admin_guard_rails = true;
  if (c.exact_call_only_shapes) out.exact_call_only_shapes = true;
  const guards = sortedSet(c.guards_not_requestable, true);
  if (guards.length) out.guards_not_requestable = guards;
  return out;
}

/** Whether the preset (the former built-in deny-list) applies to a configuration. */
export const presetApplies = (c: CFWebConfig, lists: CFDenyLists | undefined) => c.deny_preset === "on" || (!c.deny_preset && !!lists?.legacy_preset);
export const sameConfig = (a: CFWebConfig | null | undefined, b: CFWebConfig | null | undefined) => (a && b ? canonicalJSON(a) === canonicalJSON(b) : a === b);

/** A configuration name for a discovered object (lower case, the characters the broker
 * allows: letters, digits, dot, dash): the broker's cfObjName (internal/server/cfdiscover.go),
 * which proposes the names discovery offers. */
export function configName(n: string): string {
  return n
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, "-")
    .replace(/^[^a-z0-9]+/, "")
    .replace(/-+$/, "")
    .slice(0, 253);
}

/** The simple checks the broker makes (it decides; this only says so at once). */
export function configProblem(c: CFWebConfig): string | null {
  if (!/^[0-9a-f]{32}$/.test(c.account_id)) return "Choose the account.";
  const name = /^[a-z0-9][a-z0-9.-]{0,252}$/;
  for (const [what, list, idRE] of [["zone", c.zones, /^[0-9a-f]{32}$/], ["tunnel", c.tunnels, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/], ["D1 database", c.d1_databases, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/]] as const) {
    const seen = new Set<string>();
    for (const o of list) {
      if (!name.test(o.name)) return `The ${what} name “${o.name}”: lower-case letters, digits, dot and dash.`;
      if (!idRE.test(o.id)) return `The ${what} ${o.name} has an invalid ID.`;
      if (seen.has(o.name)) return `Two ${what}s are called ${o.name}.`;
      seen.add(o.name);
    }
  }
  for (const b of c.worker_bindings) {
    if (!b.script === !b.pages_project) return "Each binding entry names a Worker or a Pages project.";
    for (const a of b.allow) {
      const [k, v] = [a.slice(0, a.indexOf(":")), a.slice(a.indexOf(":") + 1)];
      if (a.indexOf(":") < 1 || !v) return `The binding “${a}”: write it as kind:value (d1:app-db, r2:assets, kv:<id>, service:auth, …).`;
      if (k === "d1" && !c.d1_databases.some((d) => d.name === v)) return `The binding “${a}” names a D1 database that is not in the list.`;
    }
  }
  for (const o of [c.traefik_origin, ...c.traefik_plain_origins].filter(Boolean)) if (!/^https?:\/\/[^/@?#\s]+$/.test(o)) return `The origin “${o}” is not an http(s) origin such as https://192.0.2.10:443.`;
  return null;
}

// ---- ceremonies ----

/** Seal the pasted token to a fresh broker key and ask Cloudflare (through the broker) about
 * it. The plaintext buffer is zeroed after sealing. */
export async function cfCheck(api: Api, v: SealView, setId: string, token: string): Promise<{ attempt_id: string; recipient: string; check: CFTokenCheck }> {
  const t = token.trim();
  if (!t) throw Error("Paste the token");
  if (/\s/.test(t)) throw Error("A token is one word: no spaces or line breaks");
  if (!/^[0-9a-f]{32}$/.test(setId)) throw Error("Invalid set ID");
  const { sent, recipient } = await upload(api, v, "cf-proxy", setId, new TextEncoder().encode(JSON.stringify({ token: t })));
  const c = await api.cloudflarePost!<CFTokenCheck>("token/check", sent);
  if (!c || typeof c.digest !== "string" || !Array.isArray(c.accounts) || !Array.isArray(c.dangerous)) throw Error("Invalid answer from the server");
  return { attempt_id: sent.attempt_id, recipient, check: c };
}

export interface Pasted {
  attempt_id: string;
  recipient: string;
  check: CFTokenCheck;
}

const factsOf = (c: CFTokenFacts): CFTokenFacts => ({ kind: c.kind, token_id: c.token_id, digest: c.digest, status: c.status, not_before: c.not_before, expires_on: c.expires_on });

/** The text the page expects for a change, before issued_at and nonce (cfweb.go textFields). */
export function expectedText(v: { installation: string; epoch: string }, ch: CFChange, p: CFPreview, setId: string, pasted: Pasted | undefined, old: { token_id: string; digest: string }, rollback?: CFRollback): Record<string, unknown> {
  const m: Record<string, unknown> = { v: 3, object: "cloudflare", action: ch.action, installation: v.installation, epoch: v.epoch };
  if (ch.action === "confirm") {
    if (!rollback) throw Error("Nothing to confirm");
    return { ...m, id: rollback.pinned_sha256, pinned_sha256: rollback.pinned_sha256, repins: rollback.repins, anchor_repins: rollback.anchor_repins, anchor_sha256: rollback.anchor_sha256, reason: rollback.reason, config: p.old ? canonicalJSON(p.old) : "", ends: p.ends };
  }
  let rev = ch.token_revision;
  if (pasted && (ch.action === "setup" || ch.action === "token-replace")) {
    const acct = pasted.check.accounts.find((a) => a.id === ch.account_id);
    if (!acct) throw Error("The token does not reach that account");
    Object.assign(m, { attempt_id: pasted.attempt_id, recipient: pasted.recipient, token: canonicalJSON(factsOf(pasted.check)), account: canonicalJSON({ id: acct.id, name: acct.name }), acknowledged: [...(ch.acknowledged ?? [])].sort() });
    rev++;
  }
  if (ch.action === "token-replace" || ch.action === "remove") m["old_token"] = canonicalJSON({ digest: old.digest, token_id: old.token_id });
  if (ch.action === "lookup") m["account_id"] = ch.account_id;
  if (ch.action !== "configure" && ch.action !== "remove") m["token_revision"] = rev;
  if (ch.action !== "lookup") m["ends"] = p.ends;
  m["id"] = setId;
  if (p.repin) {
    if (!p.config_sha256 || !p.review) throw Error("Invalid preview from the server");
    Object.assign(m, { id: p.config_sha256, pinned_sha256: p.pinned_sha256, config_sha256: p.config_sha256, review: p.review, old: p.old ? canonicalJSON(p.old) : "", new: p.new ? canonicalJSON(p.new) : "" });
  }
  return m;
}

/** What a change ends, in the words the card shows above the tap. */
export function endsWords(p: CFPreview): string {
  const c = p.counts;
  const n = (k: number, one: string) => `${k} ${one}${k === 1 ? "" : "s"}`;
  if (!p.repin || p.action === "setup") return "Ends " + p.ends;
  return `Ends ${p.ends}. Now: ${n(c.grants, "grant")}, ${n(c.standing, "rule")}, ${n(c.requests, "pending request")}, ${n(c.windows, "open window")}.`;
}

/** One change: preview (checked against what the owner edited), challenge (the text checked
 * against the preview before the tap), finish. */
export async function cfChange(api: Api, v: SealView, view: CFWebView, ch: CFChange, pasted: Pasted | undefined, rp: string) {
  if (ch.config) {
    const problem = configProblem(normalConfig(ch.config));
    if (problem) throw Error(problem);
  }
  const p = await api.cloudflarePost!<CFPreview>("preview", ch);
  if (!p || p.action !== ch.action || typeof p.repin !== "boolean") throw Error("Invalid preview from the server");
  // The configuration the server will sign is the one the owner edited, in its canonical form.
  if (ch.config && !sameConfig(p.new, normalConfig(ch.config))) throw Error("The server described another configuration than the one you edited");
  if (ch.action === "configure" && !sameConfig(p.old, view.config)) throw Error("The server described another current configuration: reload");
  const wantEnds = ch.action === "setup" ? ENDS_NOTHING : ch.action === "lookup" ? undefined : p.repin || ch.action === "confirm" ? ENDS_ALL : ENDS_NO_CHANGE;
  if (ch.action === "confirm" && !sameConfig(p.old, view.config)) throw Error("The server described another configuration than the one shown: reload");
  if (p.ends !== wantEnds) throw Error("The server described other consequences than this page expects");
  const body: CFChange = { ...ch, config: p.repin && p.new ? p.new : undefined };
  const b = await api.cloudflarePost!<{ canonical: string; challenge_id: string; public_key: unknown; open?: { descriptor: string } }>("challenge", body);
  const old = { token_id: view.token?.token_id ?? "", digest: view.token?.digest ?? "" };
  const tap = await checkTap(b, expectedText(v, ch, p, view.set_id, pasted, old, view.rollback), rp, { allowOpen: p.repin || ch.action === "lookup" });
  let used = false;
  return {
    preview: p,
    detail: endsWords(p),
    opens: tap.lines,
    async tap(auth: Authenticator): Promise<CFApplied> {
      if (used) throw Error("Ceremony already used");
      used = true;
      const out = await api.cloudflarePost!<CFApplied>("finish", { challenge_id: b.challenge_id, ...(await tap.sign(auth)) });
      if (!out?.ok || out.action !== ch.action) throw Error("The broker applied something else");
      return out;
    },
  };
}

/** A token that expires within ten days (or has), in words; null otherwise. */
export function expiryNote(expires: string, now = Date.now()): string | null {
  if (!expires) return null;
  const at = Date.parse(expires);
  if (Number.isNaN(at)) return null;
  const days = Math.ceil((at - now) / 86_400_000);
  if (at <= now) return "The token has expired: Cloudflare refuses it. Make a new one and Replace it.";
  return days <= 10 ? `The token expires in ${days} day${days === 1 ? "" : "s"}: make a new one and Replace it.` : null;
}
