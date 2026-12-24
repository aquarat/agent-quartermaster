// The canonical action text (docs/API.md "Approval challenge"). The UI describes the action
// to the owner FROM THE CANONICAL STRING the server returned, never from the card it was
// started from, and refuses to sign unless
//   1. canonical is well-formed canonical JSON (sorted keys, no whitespace, no duplicates),
//   2. SHA-256(canonical) equals the WebAuthn challenge the passkey will sign, and
//   3. its fields match what the owner chose (action, object, id, TTL, standing hours) and the
//      facts on the card (host, target, user, key).
// So what is shown is exactly what is signed, and what is signed is what was asked for.
// On a card approved in one click (decision 261210-140000-01) the owner decides from the card,
// which is drawn from the request; this description is then under "What your passkey signs",
// and check 3 is what ties the card's facts to the signed text.

import { bytesEqual, decode, encode } from "./b64url";
import { planRows,catalogueRows,joinAdmitRows } from './migration';
import {
  CF_GUARDS,
  ScopeParamsError,
  cfScope,
  paramPairs,
  paramProblems,
  parseIPCondition,
  parseScopeParams,
  unusualParams,
  wideCIDRs,
  type CFRisk,
} from "./cfscopes";
import { duration, hours, isPlainName, kindLabel } from "./format";
import { CERT_PROFILE, CERT_SECONDS, FLAG_ANALYSIS, FLAG_HIGH_RISK, MAX_STDIN, flagSentence, decodeList, encodeList, execFlags, isHigh, sortEnv, specProblem, splitFlags, validHelper } from "./execspec";
import { anyHigh, decodeFindings, type Finding } from "./cmdcheck";
import { parseTemplatesPlan, templatePlanRows } from "./execplan";
import { describeOrgRequest, describeOrgRequestSettings, parseOrgRequestPlan, parseOrgRequestSettingsPlan } from "./orgplan";
import { WORKLOAD_ACTIONS, describeWorkload, parseWorkloadParams } from "./workloadplan";
import { TREE_ACTIONS, describeTree, parseTreeParams } from "./treeplan";
import { AUTO_APPROVAL_ACTIONS, describeAutoApproval, parseAutoApprovalParams } from "./autoapprovalplan";

export interface Canonical {
  principal?: string; replaces_id?: string;
  class?: string; address?: string; target_address?: string; target_port?: number;
  v: number;
  action: string;
  object: string;
  id: string;
  requesting_host?: string;
  kind?: string;
  target?: string;
  login_user?: string;
  key_fingerprint?: string;
  ttl_seconds?: number;
  standing_hours?: number;
  replaces?: boolean;
  // kind "cloudflare" (API.md 5.4)
  scope?: string;
  scope_params?: string;
  mode?: string;
  ip_condition?: string;
  nickname?: string;
  new_nickname?: string;
  nonce?: string;
  issued_at?: string;
  [k: string]: unknown;
}

// Keys allowed per object. Anything else is refused: the owner can only judge what the UI
// knows how to describe, so an unknown field (say, a forced command) must not be signed blind.
const COMMON_KEYS = ["v", "action", "object", "id", "nonce", "issued_at"];
const UPDATE_KEYS = ['from_commit','to_commit','from_version','to_version','daemon_sha256','linux_arm64_sha256','linux_amd64_sha256','darwin_arm64_sha256'] as const;
type UpdateFields = Partial<Record<typeof UPDATE_KEYS[number], string>>;
const ALLOWED_KEYS: Record<string, string[]> = {
  migration:[...COMMON_KEYS,'plan','recovery_sha256'],
  update: [...COMMON_KEYS,...UPDATE_KEYS],
  host: [...COMMON_KEYS, 'address','class','requesting_host'],
  request: [...COMMON_KEYS,'address','principal', 'target_address','target_port',"requesting_host", "kind", "target", "login_user", "key_fingerprint", "ttl_seconds", "standing_hours"],
  enrollment: [...COMMON_KEYS,'replaces_id','address','class', "requesting_host", "kind", "key_fingerprint", "replaces", "ttl_seconds", "standing_hours"],
  standing: [...COMMON_KEYS, "requesting_host", "kind", "target", "login_user", "ttl_seconds", "standing_hours"],
  grant: [...COMMON_KEYS, "requesting_host", "kind", "target", "login_user", "ttl_seconds", "standing_hours"],
  passkey: [...COMMON_KEYS, "nickname", "new_nickname"],
  // A maintenance task for the root runner (docs/SETUP.md): id names the task.
  setup: [...COMMON_KEYS, "params", "secrets_sha256"],
  // LLM vetting, shadow mode (docs/API.md "LLM vetting"): id names the scope, the provider,
  // "global" or "all"; params is the complete new setting as canonical JSON text.
  vetting: [...COMMON_KEYS, "params"],
  // Fleet CLI upgrades (docs/UPDATES.md "Automatic fleet upgrades"): id "cli", params
  // {"mode":"follow","version":"X.Y.Z"}.
  fleet: [...COMMON_KEYS, "params"],
  // Workload grants (docs/WORKLOADS.md): id a principal's or a grant's ID, params the record
  // the card shows (web/src/workloadplan.ts).
  workload: [...COMMON_KEYS, "params"],
  // aqmas's own data tree (docs/TREE.md): id a read request's or a write batch's ID, params
  // the record the card shows (web/src/treeplan.ts).
  tree: [...COMMON_KEYS, "params"],
  // Renewing a policy automatic approval (issue #23): id the setting's ID, params the record
  // the Approvals page shows (web/src/autoapprovalplan.ts).
  auto_approval: [...COMMON_KEYS, "params"],
};
// kind "cloudflare" (API.md 5.4): a different, exact key set for request/standing/grant.
const CF_KEYS: Record<string, string[]> = {
  request: [...COMMON_KEYS, "requesting_host", "kind", "scope", "scope_params", "mode", "ip_condition", "ttl_seconds", "standing_hours"],
  standing: [...COMMON_KEYS, "requesting_host", "kind", "scope", "scope_params", "mode", "ttl_seconds", "standing_hours"],
  grant: [...COMMON_KEYS, "requesting_host", "kind", "scope", "scope_params", "mode", "ttl_seconds", "standing_hours"],
};
// kind "bastion" (docs/BASTION-ACCESS.md §5): a session on the bastion itself. Its request
// carries the level, the buckets open when the card was built and the close choice, and has
// no standing field. A grant of this kind is revoked with the ordinary grant key set.
const BASTION_KEYS = [...COMMON_KEYS, "kind", "level", "requesting_host", "host_id", "address", "target", "target_address", "target_port", "login_user", "principal",
  "key_fingerprint", "ssh_ca", "host_key", "cert_profile", "ttl_seconds", "sealed", "open_buckets", "close_buckets", "alert_channel"];
/** A root session certificate lasts at most this long (canon.BastionRootMaxSeconds). */
export const BASTION_ROOT_MAX_SECONDS = 3600;
/** The certificate profiles of an SSH target, as signed in cert_profile. The unbound one belongs
 * to a target configured with source_address = false: its certificate carries no source-address
 * option and works from any address until it expires. */
export const SSH_PROFILE = "source-address;permit-pty;permit-port-forwarding";
export const SSH_PROFILE_UNBOUND = "no-source-address;permit-pty;permit-port-forwarding";
export const SSH_UNBOUND_WARNING = "This certificate is NOT bound to the requesting host: a copy of it works from any address until it expires.";
/** Whether the signed text says the certificate is not bound to the requesting host. */
export function sshUnbound(c: { kind?: unknown; cert_profile?: unknown }): boolean {
  return c.kind === "ssh" && c.cert_profile === SSH_PROFILE_UNBOUND;
}
const BASTION_PROFILES: Record<string, string> = { inspect: "source-address;force-command", root: "source-address;permit-pty" };
const STRING_KEYS = ["requesting_host", "kind", "target", "login_user", "key_fingerprint", "nickname", "new_nickname", "scope", "scope_params", "mode", "ip_condition", "nonce", "issued_at", "level", "host_id", "ssh_ca", "host_key", "cert_profile", "open_buckets"] as const;
const ALLOWED_ACTIONS: Record<string, string[]> = {
  migration:['activate'],
  update:['approve'],
  host:['revoke'],
  request: ["approve", "deny"],
  enrollment: ["approve", "deny"],
  standing: ["revoke"],
  grant: ["revoke"],
  passkey: ["add", "rename", "remove"],
  setup: ["run"],
  vetting: ["set", "cap", "purge", "sign-in", "sign-out"],
  fleet: ["set"],
  workload: [...WORKLOAD_ACTIONS],
  tree: [...TREE_ACTIONS],
  auto_approval: [...AUTO_APPROVAL_ACTIONS],
};
export const catalogueVerbs={organisation:['create'],service:['create'],credential_set:['create'],org_policy:['replace'],org_host:['admit','remove']};
for(const [k,v] of Object.entries(catalogueVerbs)){ALLOWED_KEYS[k]=[...COMMON_KEYS,'plan'];ALLOWED_ACTIONS[k]=v;}
// Command templates (docs/EXEC.md §7): one organisation's whole list, replaced as one v2 plan.
ALLOWED_KEYS["exec_templates"] = [...COMMON_KEYS, "plan"];
ALLOWED_ACTIONS["exec_templates"] = ["replace"];
// Organisation requests (docs/API.md "Organisation requests"): create the organisation and admit
// the host, or deny; one v2 plan each. Admitting to an existing organisation is org_host:admit.
ALLOWED_KEYS["org_request"] = [...COMMON_KEYS, "plan"];
ALLOWED_ACTIONS["org_request"] = ["create", "deny"];
ALLOWED_KEYS["org_request_settings"] = [...COMMON_KEYS, "plan"];
ALLOWED_ACTIONS["org_request_settings"] = ["replace"];
// Kind "exec" (docs/EXEC.md §5): the SSH key set plus the command, at canonical v2 only.
const EXEC_KEYS: Record<string, string[]> = {
  request: ["argv", "cwd", "env", "stdin_bytes", "stdin_sha256", "exec_flags", "exec_analysis", "exec_helper", "template", "template_revision"],
  standing: ["argv", "cwd", "env", "stdin_bytes", "stdin_sha256"],
  grant: ["argv", "cwd", "env", "stdin_bytes", "stdin_sha256"],
};
const durationFlags=['indefinite','standing_indefinite','beyond_soft_cap','standing_beyond_soft_cap'];

export class CanonicalError extends Error {
  override name = "CanonicalError";
}

function sortedJSON(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(sortedJSON).join(",")}]`;
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${sortedJSON(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

/** Go's encoding/json escapes <, >, &, U+2028 and U+2029 by default. */
function goEscape(s: string): string {
  return s
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

const utf8Bytes = new TextEncoder();
function bytewise(a: string, b: string): number {
  const x = utf8Bytes.encode(a), y = utf8Bytes.encode(b);
  for (let i = 0; i < x.length && i < y.length; i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return x.length - y.length;
}

/** open_buckets as the broker encodes it (canon.OpenList): sorted bytewise, distinct, a JSON
 * array without whitespace or HTML escaping. */
export function openList(labels: readonly string[]): string {
  const l = [...new Set(labels)].sort(bytewise);
  return `[${l.map((s) => JSON.stringify(s).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029")).join(",")}]`;
}

/** Decode open_buckets; only the exact encoding of openList is accepted. */
export function parseOpenList(text: unknown): string[] {
  let v: unknown;
  try {
    v = typeof text === "string" && text.length <= 8192 ? JSON.parse(text) : null;
  } catch {
    v = null;
  }
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string") || openList(v as string[]) !== text) throw new CanonicalError("invalid open_buckets");
  return v as string[];
}

/** Kind "bastion": text that contradicts itself is refused, so a card cannot be signed that
 * says one thing and applies another (mirrors canon.validateBastion). */
function checkBastion(c: Canonical): void {
  if (c.v !== 1) throw new CanonicalError("a bastion session requires canonical v1");
  if (c.level !== "inspect" && c.level !== "root") throw new CanonicalError("unknown bastion level");
  for (const k of ["host_id", "address", "target", "target_address", "login_user", "principal", "key_fingerprint", "ssh_ca", "host_key", "requesting_host"]) {
    if (typeof c[k] !== "string" || c[k] === "") throw new CanonicalError(`incomplete bastion request (${k})`);
  }
  if (c.principal !== `${c.login_user}@${c.target}`) throw new CanonicalError("bastion principal does not match the login user and target");
  if (c.cert_profile !== BASTION_PROFILES[c.level]) throw new CanonicalError("wrong certificate profile for this level");
  for (const k of ["sealed", "close_buckets", "alert_channel"]) if (typeof c[k] !== "boolean") throw new CanonicalError(`canonical ${k} is not a boolean`);
  const open = parseOpenList(c.open_buckets);
  // A root session is approved twice: "approve", then "confirm" with the same choice (decision
  // 261210-190000-01). Nothing else is confirmed.
  if (c.action === "confirm" && c.level !== "root") throw new CanonicalError("only a root session on the bastion is confirmed");
  const grants = c.action === "approve" || c.action === "confirm";
  const approveRoot = c.level === "root" && grants;
  if ((!approveRoot && (open.length !== 0 || c.close_buckets || c.alert_channel)) || (!c.sealed && (open.length !== 0 || c.close_buckets))) {
    throw new CanonicalError("open_buckets, close_buckets and alert_channel belong to a root approval");
  }
  const ttl = c.ttl_seconds;
  if (typeof ttl !== "number" || !Number.isSafeInteger(ttl) || (!grants && ttl !== 0) || (grants && ttl <= 0) || (c.level === "root" && ttl > BASTION_ROOT_MAX_SECONDS)) {
    throw new CanonicalError("invalid bastion duration");
  }
}

/** Parse and validate canonical text. Throws CanonicalError. */
export function parseCanonical(text: string): Canonical {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new CanonicalError("canonical action is not valid JSON");
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new CanonicalError("canonical action is not an object");
  // Re-serialise with sorted keys: a mismatch means whitespace, unsorted or duplicate keys,
  // i.e. text whose meaning could be read two ways.
  const again = sortedJSON(v);
  if ((v as Canonical).v!==2 && text !== again && text !== goEscape(again)) throw new CanonicalError("canonical action is not in canonical form");
  const c = v as Canonical;
  if (c.v !== 1 && c.v!==2) throw new CanonicalError(`unsupported canonical version ${String(c.v)}`);
  if(c.object==='migration' && c.v!==2) throw new CanonicalError('migration requires canonical v2');
  if(c.v===2){if(text!==again.replace(/\u2028/g,'\\u2028').replace(/\u2029/g,'\\u2029') || typeof c.nonce!=='string' || decode(c.nonce).byteLength!==32 || encode(decode(c.nonce))!==c.nonce || typeof c.issued_at!=='string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(c.issued_at))throw new CanonicalError('invalid v2 encoding');}
  for (const k of ["action", "object", "id"] as const) {
    if (typeof c[k] !== "string" || c[k] === "") throw new CanonicalError(`canonical action has no ${k}`);
  }
  if (!Object.hasOwn(ALLOWED_KEYS,c.object)) throw new CanonicalError(`unknown object ${JSON.stringify(c.object)}`);
  // The key set depends on (object, kind): a Cloudflare request carries scope/params/mode
  // instead of target/user/key.
  const cf = c.kind === "cloudflare" && CF_KEYS[c.object] !== undefined;
  const bastion = c.kind === "bastion";
  if (bastion && c.object !== "request" && c.object !== "grant") throw new CanonicalError("a bastion session has no such object");
  let allowed = cf ? CF_KEYS[c.object]! : bastion && c.object === "request" ? BASTION_KEYS : ALLOWED_KEYS[c.object]!;
  if(c.object==='migration'){if(typeof c.recovery_sha256!=='string' || !/^[0-9a-f]{64}$/.test(c.recovery_sha256) || typeof c.plan!=='string')throw new CanonicalError('invalid migration');planRows(c.plan,c.id);}
  else if(Object.hasOwn(catalogueVerbs,c.object)){if(c.v!==2||typeof c.plan!=='string')throw new CanonicalError('invalid catalogue change');catalogueRows(c.plan,c.object);}
  else if (c.object === "org_request" || c.object === "org_request_settings") {
    if (c.v !== 2 || typeof c.plan !== "string") throw new CanonicalError("invalid organisation request decision");
    try {
      if (c.object === "org_request") parseOrgRequestPlan(c.plan, c.action, c.id);
      else parseOrgRequestSettingsPlan(c.plan, c.id);
    } catch (e) {
      throw new CanonicalError((e as Error).message);
    }
  }
  else if (c.object === "exec_templates") {
    if (c.v !== 2 || typeof c.plan !== "string") throw new CanonicalError("invalid template change");
    try {
      parseTemplatesPlan(c.plan, c.id);
    } catch (e) {
      throw new CanonicalError((e as Error).message);
    }
  }
  else if (c.v === 2 && c.object === "enrollment") {
    // Joining and admitting in one signature (decision 261210-160000-01): the enrolment's keys
    // and the admission, which names no host (the broker adds the one this text names).
    if (c.action !== "approve" || c.kind !== "enrollment" || typeof c.plan !== "string") throw new CanonicalError("invalid enrolment with admission");
    try {
      joinAdmitRows(c.plan);
    } catch (e) {
      throw new CanonicalError((e as Error).message);
    }
    allowed = [...allowed, "plan"];
  }
  else if(c.v===2){if(!['request','standing','grant'].includes(c.object)|| !['ssh','cloudflare','exec'].includes(c.kind??''))throw new CanonicalError('unsupported scoped action');allowed=[...new Set([...allowed,...(c.kind==='exec'?EXEC_KEYS[c.object]!:[]),...bindingKeys(c.kind),...durationFlags,'standing_seconds'])];validateBinding(c);}
  else if (c.kind === "exec") throw new CanonicalError("a command (exec) needs canonical v2");
  const actions = bastion && c.object === "request" && c.level === "root" ? [...ALLOWED_ACTIONS[c.object]!, "confirm"] : ALLOWED_ACTIONS[c.object]!;
  if (!actions.includes(c.action)) throw new CanonicalError(`unknown action ${JSON.stringify(c.action)} for ${c.object}`);
  const extra = Object.keys(c).filter((k) => !allowed.includes(k));
  if (extra.length) throw new CanonicalError(`canonical action has fields this page can't show (${extra.join(", ")})`);
  const missing = allowed.filter(k => !Object.hasOwn(c,k));
  if (missing.length) throw new CanonicalError(`canonical action lacks ${missing.join(', ')}`);
  if (c.object==='update') {
    for (const k of UPDATE_KEYS) {
      const re=k.endsWith('_commit')?/^[0-9a-f]{40}$/:k.endsWith('_version')?/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/:/^[0-9a-f]{64}$/;
      const v=c[k]; if(typeof v!=='string'||!re.test(v)||v.trim()!==v) throw new CanonicalError(`invalid ${k}`);
    }
    if(c.to_commit!==c.id) throw new CanonicalError('update id differs from commit');
  }
  if (c.object === "setup") checkSetup(c);
  if (c.object === "vetting") checkVetting(c);
  if (c.object === "fleet") checkFleet(c);
  if (c.object === "workload") {
    if (c.v !== 1) throw new CanonicalError("a workload decision requires canonical v1");
    try {
      parseWorkloadParams(c.params, c.action, c.id);
    } catch (e) {
      throw new CanonicalError((e as Error).message);
    }
  }
  if (c.object === "tree") {
    if (c.v !== 1) throw new CanonicalError("a tree decision requires canonical v1");
    try {
      parseTreeParams(c.params, c.action, c.id);
    } catch (e) {
      throw new CanonicalError((e as Error).message);
    }
  }
  if (c.object === "auto_approval") {
    if (c.v !== 1) throw new CanonicalError("an automatic approval renewal requires canonical v1");
    try {
      parseAutoApprovalParams(c.params, c.action, c.id);
    } catch (e) {
      throw new CanonicalError((e as Error).message);
    }
  }
  if (c.object==='request' && !cf && (typeof c.principal!=='string'||!c.principal||typeof c.address!=='string'||!c.address)) throw new CanonicalError('invalid SSH source or principal');
  if (c.object==='enrollment' && (typeof c.replaces_id!=='string'||Boolean(c.replaces_id)!==c.replaces||c.ttl_seconds!==0||c.standing_hours!==0)) throw new CanonicalError('inconsistent enrollment');
  if ((c.object==='host'||c.object==='enrollment') && (typeof c.address!=='string'||!c.address||!['owner-device','agent'].includes(c.class ?? ''))) throw new CanonicalError('invalid host address or class');
  if(c.object==='request' && !cf && (!c.target_address || typeof c.target_address!=='string'|| !Number.isInteger(c.target_port)||c.target_port!<1||c.target_port!>65535)) throw new CanonicalError('invalid SSH destination');
  for (const k of STRING_KEYS) {
    if (c[k] !== undefined && typeof c[k] !== "string") throw new CanonicalError(`canonical ${k} is not a string`);
  }
  if (c.replaces !== undefined && typeof c.replaces !== "boolean") throw new CanonicalError("canonical replaces is not a boolean");
  for (const k of ["ttl_seconds", "standing_hours"] as const) {
    if (c[k] !== undefined && (typeof c[k] !== "number" || !Number.isSafeInteger(c[k]) || c[k]! < 0)) {
      throw new CanonicalError(`canonical ${k} is not a whole number`);
    }
  }
  if (cf) checkCloudflare(c, allowed);
  if (c.kind === "exec") checkExec(c);
  if (bastion && c.object === "request") checkBastion(c);
  else for (const k of ["level", "host_id", "sealed", "open_buckets", "close_buckets", "alert_channel"]) if (c.v === 1 && Object.hasOwn(c, k)) throw new CanonicalError(`only a bastion session carries ${k}`);
  return c;
}

/** Kind "exec" (mirrors canon.validateExec): the command fields are canonical and agree with
 * each other, so what the card renders is exactly what the certificate's ticket will carry. */
function checkExec(c: Canonical): void {
  const argv = decodeList(c.argv);
  if (!argv) throw new CanonicalError("the command (argv) is not canonical");
  const env = decodeList(c.env);
  if (!env || encodeList(sortEnv(env)) !== c.env) throw new CanonicalError("the environment (env) is not canonical");
  if (typeof c.cwd !== "string") throw new CanonicalError("invalid cwd");
  const problem = specProblem(argv, c.cwd, env);
  if (problem) throw new CanonicalError(`exec ${problem}`);
  const n = c.stdin_bytes, sha = c.stdin_sha256;
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0 || n > MAX_STDIN || typeof sha !== "string" || !/^([0-9a-f]{64})?$/.test(sha) || (n === 0) !== (sha === ""))
    throw new CanonicalError("stdin size and digest disagree");
  if (c.cert_profile !== CERT_PROFILE) throw new CanonicalError("wrong certificate profile for a command");
  if (c.object !== "request") return;
  if (typeof c.exec_flags !== "string") throw new CanonicalError("invalid exec_flags");
  let findings: Finding[];
  try {
    findings = decodeFindings(c.exec_analysis, argv, n);
  } catch (e) {
    throw new CanonicalError((e as Error).message);
  }
  // The signed flags hold every flag this page derives (never fewer), plus "analysis" exactly
  // when a signed finding is high: the analysis can raise the tier, never lower it.
  const signed = splitFlags(c.exec_flags);
  const derived = execFlags(String(c.login_user ?? ""), signed.includes(FLAG_HIGH_RISK), argv, env, n > 0);
  if (signed.join(",") !== [...new Set(signed)].sort().join(",")) throw new CanonicalError("the risk flags are not canonical");
  const missing = derived.filter((f) => !signed.includes(f));
  if (missing.length) throw new CanonicalError(`the risk flags leave out ${missing.join(", ")}: the risk flags do not match the command`);
  const extra = signed.filter((f) => !derived.includes(f));
  if (extra.some((f) => f !== FLAG_ANALYSIS)) throw new CanonicalError("the risk flags do not match the command");
  if (extra.includes(FLAG_ANALYSIS) !== anyHigh(findings)) throw new CanonicalError("the analysis flag does not match the signed findings");
  const flags = signed;
  if (!validHelper(c.exec_helper)) throw new CanonicalError("invalid exec helper");
  const tr = c.template_revision;
  if (typeof c.template !== "string" || typeof tr !== "number" || !Number.isSafeInteger(tr) || tr < 0 || (c.template === "") !== (tr === 0) || (c.template !== "" && !/^[0-9a-f]{32}$/.test(c.template)))
    throw new CanonicalError("invalid template reference");
  if (c.standing_hours !== 0 || c.standing_indefinite || c.indefinite) throw new CanonicalError("a command takes no standing hours or indefinite choice");
  if (isHigh(flags) && c.standing_seconds !== 0) throw new CanonicalError("no standing rule for a high-tier command");
  if ((c.action === "approve" && c.ttl_seconds !== CERT_SECONDS) || (c.action === "deny" && c.ttl_seconds !== 0)) throw new CanonicalError("an exec certificate lives exactly one minute");
}

/** Object "setup": v1, the task's parameters as one JSON object text, and the digest of the
 * sealed secrets packet (or ""). The caller compares both with what it derived itself. */
function checkSetup(c: Canonical): void {
  if (c.v !== 1) throw new CanonicalError("setup requires canonical v1");
  if (typeof c.params !== "string" || typeof c.secrets_sha256 !== "string" || !/^([0-9a-f]{64})?$/.test(c.secrets_sha256)) throw new CanonicalError("invalid setup fields");
  let p: unknown;
  try {
    p = JSON.parse(c.params);
  } catch {
    p = null;
  }
  if (p === null || typeof p !== "object" || Array.isArray(p)) throw new CanonicalError("setup parameters are not a JSON object");
}

// ---- object "vetting" (LLM vetting, shadow mode) ----

/** The vetters, in display order (vetapi.Vetters). */
export const VETTERS = ["anthropic", "openai", "local"] as const;
/** The vetters that are paid cloud providers (the ones with a spending cap). */
export const CLOUD_VETTERS = ["anthropic", "openai"] as const;
/** The field groups a scope may withhold (vetapi.Groups). */
export const VET_GROUPS = ["paths", "key-names", "reason", "requester", "commands", "cloudflare-bodies", "artifact-names"] as const;
export const VET_MAX_RETENTION_DAYS = 3650;
export const VET_MAX_MONTH_USD = 100000;
const VET_ID = /^[A-Za-z0-9_-]{1,128}$/;
/** A ChatGPT sign-in attempt ID (vetapi.ChatGPTAttemptPattern). */
export const VET_ATTEMPT = /^[A-Za-z0-9_-]{24}$/;
const DAY_RE = /^(\d{4})-(\d\d)-(\d\d)$/;

/** The complete setting of one scope, as a signed `set` carries it. */
export interface VettingScopeParams {
  label: string;
  mode: string;
  retention_days: number;
  vetters: readonly string[];
  withheld: readonly string[];
}

/** True for a real calendar day written YYYY-MM-DD. */
export function isDay(s: unknown): s is string {
  const m = typeof s === "string" ? DAY_RE.exec(s) : null;
  if (!m) return false;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  return d.getUTCFullYear() === Number(m[1]) && d.getUTCMonth() === Number(m[2]) - 1 && d.getUTCDate() === Number(m[3]);
}

function vetString(s: string): string {
  return JSON.stringify(s).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}

/** A set of names from a fixed list: distinct, known, sorted bytewise (all ASCII). */
function vetList(v: unknown, allowed: readonly string[], what: string): string[] {
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) throw new CanonicalError(`${what} is not a list of names`);
  const l = v as string[];
  const unknown = l.filter((x) => !allowed.includes(x));
  if (unknown.length) throw new CanonicalError(`unknown ${what} ${unknown.map((x) => JSON.stringify(x)).join(", ")}`);
  if (new Set(l).size !== l.length) throw new CanonicalError(`${what} lists a name twice`);
  return [...l].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function vetInt(v: unknown, min: number, max: number, what: string): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max) throw new CanonicalError(`${what} must be a whole number from ${min} to ${max}`);
  return v;
}

function vetKeys(o: unknown, keys: string[], what: string): Record<string, unknown> {
  if (o === null || typeof o !== "object" || Array.isArray(o)) throw new CanonicalError(`${what}: the parameters are not a JSON object`);
  const r = o as Record<string, unknown>;
  const have = Object.keys(r).sort().join(",");
  if (have !== [...keys].sort().join(",")) throw new CanonicalError(`${what}: the parameters must be exactly ${keys.join(", ")}`);
  return r;
}

/** The one accepted encoding of the parameters of a signed vetting action: keys sorted, no
 * whitespace, lists sorted, no HTML escaping (the server's Go-escaped form of the same text is
 * also accepted where it is compared). Throws CanonicalError for anything outside the action's
 * schema (docs/API.md "LLM vetting (shadow mode)"). */
export function vettingParams(action: string, id: string, p: unknown): string {
  switch (action) {
    case "set": {
      if (id === "global") {
        const r = vetKeys(p, ["enabled"], "turn on");
        if (r["enabled"] !== true) throw new CanonicalError("a signed global setting can only turn vetting on");
        return `{"enabled":true}`;
      }
      if (!VET_ID.test(id) || id === "all") throw new CanonicalError(`invalid vetting scope ${JSON.stringify(id)}`);
      const r = vetKeys(p, ["label", "mode", "retention_days", "vetters", "withheld"], "scope setting");
      if (typeof r["label"] !== "string") throw new CanonicalError("the scope's label is not a string");
      if (r["mode"] !== "off" && r["mode"] !== "shadow") throw new CanonicalError(`unknown vetting mode ${JSON.stringify(r["mode"])}`);
      const days = vetInt(r["retention_days"], 1, VET_MAX_RETENTION_DAYS, "retention_days");
      const vetters = vetList(r["vetters"], VETTERS, "vetter");
      const withheld = vetList(r["withheld"], VET_GROUPS, "field group");
      return `{"label":${vetString(r["label"])},"mode":${vetString(r["mode"])},"retention_days":${days},"vetters":[${vetters.map(vetString).join(",")}],"withheld":[${withheld.map(vetString).join(",")}]}`;
    }
    case "cap": {
      if (!(CLOUD_VETTERS as readonly string[]).includes(id)) throw new CanonicalError(`no spending cap for ${JSON.stringify(id)}`);
      const r = vetKeys(p, ["month_usd"], "spending cap");
      return `{"month_usd":${vetInt(r["month_usd"], 0, VET_MAX_MONTH_USD, "month_usd")}}`;
    }
    case "purge": {
      if (id !== "all" && (!VET_ID.test(id) || id === "global")) throw new CanonicalError(`invalid vetting scope ${JSON.stringify(id)}`);
      const r = vetKeys(p, ["before", "label"], "delete");
      if (r["before"] !== "" && !isDay(r["before"])) throw new CanonicalError("before must be empty or a date YYYY-MM-DD");
      if (typeof r["label"] !== "string") throw new CanonicalError("the scope's label is not a string");
      return `{"before":${vetString(r["before"] as string)},"label":${vetString(r["label"])}}`;
    }
    case "sign-in": {
      // Finishing the OpenAI vetter's ChatGPT sign-in: the attempt and the SHA-256 of the
      // address the owner pasted (the address itself is sent beside the signature).
      if (id !== "chatgpt") throw new CanonicalError(`no sign-in for ${JSON.stringify(id)}`);
      const r = vetKeys(p, ["attempt", "callback_sha256"], "sign-in");
      if (typeof r["attempt"] !== "string" || !VET_ATTEMPT.test(r["attempt"])) throw new CanonicalError("the sign-in attempt is not an attempt ID");
      if (typeof r["callback_sha256"] !== "string" || !/^[0-9a-f]{64}$/.test(r["callback_sha256"])) throw new CanonicalError("callback_sha256 is not a SHA-256");
      return `{"attempt":${vetString(r["attempt"])},"callback_sha256":${vetString(r["callback_sha256"])}}`;
    }
    case "sign-out": {
      if (id !== "chatgpt") throw new CanonicalError(`no sign-out for ${JSON.stringify(id)}`);
      vetKeys(p, [], "sign-out");
      return "{}";
    }
    default:
      throw new CanonicalError(`unknown vetting action ${JSON.stringify(action)}`);
  }
}

/** Object "vetting": v1, params a JSON object text in exactly its canonical form. */
function checkVetting(c: Canonical): void {
  if (c.v !== 1) throw new CanonicalError("vetting requires canonical v1");
  if (typeof c.params !== "string" || c.params.length > 4096) throw new CanonicalError("invalid vetting parameters");
  let p: unknown;
  try {
    p = JSON.parse(c.params);
  } catch {
    throw new CanonicalError("vetting parameters are not JSON");
  }
  const want = vettingParams(c.action, c.id, p);
  if (c.params !== want && c.params !== goEscape(want)) throw new CanonicalError("vetting parameters are not in canonical form");
}

/** Kind "cloudflare": every key present, a scope this page can describe, well-formed
 * parameters for it, a consistent mode/ip_condition, and no standing approval where none can
 * exist. Throws CanonicalError. */
function checkCloudflare(c: Canonical, keys: string[]): void {
  const missing = keys.filter((k) => !(k in c));
  if (missing.length) throw new CanonicalError(`canonical action lacks ${missing.join(", ")}`);
  const scope = cfScope(c.scope);
  if (!scope) throw new CanonicalError(`this page has no description of Cloudflare scope ${JSON.stringify(c.scope)}, so it won't sign it`);
  let params: Record<string, string>;
  try {
    params = parseScopeParams(c.scope_params!);
  } catch (e) {
    throw new CanonicalError((e as Error).message);
  }
  const problems = paramProblems(scope, params);
  if (problems.length) throw new CanonicalError(`scope_params: ${problems.join("; ")}`);
  // A guard rail this page cannot describe is never passed with its signature.
  for (const g of (params["override"] ?? "").split("+").filter(Boolean)) {
    if (!Object.hasOwn(CF_GUARDS, g)) throw new CanonicalError(`this page has no description of guard rail ${JSON.stringify(g)}, so it won't sign passing it`);
  }
  if (c.mode !== "proxy" && c.mode !== "token") throw new CanonicalError(`unknown Cloudflare mode ${JSON.stringify(c.mode)}`);
  if (c.mode === "token" && !scope.token) throw new CanonicalError(`${scope.name} has no token mode`);
  if (c.object === "request") {
    let cidrs: string[];
    try {
      cidrs = parseIPCondition(c.ip_condition!);
    } catch (e) {
      throw new CanonicalError((e as Error).message);
    }
    if (c.mode === "proxy" && cidrs.length) throw new CanonicalError("ip_condition must be empty in proxy mode");
    if (c.mode === "token" && !cidrs.length) throw new CanonicalError("a token must carry an ip_condition");
  }
  if ((c.standing_hours ?? 0) > 0) {
    if (c.object !== "request" || c.action !== "approve") throw new CanonicalError("only an approval can carry standing_hours");
    if (!scope.standing) throw new CanonicalError(`${scope.name} never allows auto-approval (standing_hours must be 0)`);
    if (c.mode !== "proxy") throw new CanonicalError("token grants are never auto-approved (standing_hours must be 0)");
  }
  if (c.object === "request" && c.action === "approve" && (c.ttl_seconds ?? 0) > ((c.v===1||c.scope==='cf.admin'||c.scope==='cf.read.private')?scope.maxTTL:Number(c.hard_cap))) {
    throw new CanonicalError(`${scope.name} lasts at most ${duration(scope.maxTTL)}`);
  }
}

/** Parsed Cloudflare parameters of a (validated) canonical action; {} if absent or bad. */
export function canonicalParams(c: Canonical): Record<string, string> {
  try {
    return parseScopeParams(c.scope_params ?? "");
  } catch (e) {
    if (e instanceof ScopeParamsError) return {};
    throw e;
  }
}

export async function sha256(text: string): Promise<ArrayBuffer> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new CanonicalError("this page needs HTTPS (no Web Crypto) to check the challenge");
  return subtle.digest("SHA-256", new TextEncoder().encode(text));
}

/** True when the WebAuthn challenge (base64url) is SHA-256 of the canonical UTF-8 bytes. */
export async function challengeCommitsTo(canonical: string, challengeB64url: string): Promise<boolean> {
  return bytesEqual(await sha256(canonical), decode(challengeB64url));
}

/** What the owner chose plus the facts on the card. Unset fields are not checked. */
export interface Expectation extends UpdateFields {
  standing_seconds?:number;
  scoped_facts?: Record<string,string|number|boolean>;
  indefinite?:boolean;standing_indefinite?:boolean;
  plan?: string; recovery_sha256?:string;
  principal?: string; replaces_id?: string;
  class?: string; address?: string; target_address?: string; target_port?: number;
  action: string;
  object: string;
  id: string;
  ttl_seconds?: number;
  standing_hours?: number;
  requesting_host?: string;
  kind?: string;
  target?: string;
  login_user?: string;
  key_fingerprint?: string;
  replaces?: boolean;
  scope?: string;
  scope_params?: string;
  mode?: string;
  ip_condition?: string;
  /** Setup: the task's canonical parameters and the sealed packet's digest ("" for none). */
  params?: string;
  secrets_sha256?: string;
  /** Passkey actions: the passkey's current nickname ("" for add). */
  nickname?: string;
  /** Passkey rename: the new nickname ("" for add and remove). */
  new_nickname?: string;
  /** Kind "bastion": what the card showed (level, authority, the open buckets) and the
   * owner's close choice. All are compared whenever the canonical or the card is a bastion one. */
  level?: string;
  host_id?: string;
  ssh_ca?: string;
  host_key?: string;
  cert_profile?: string;
  sealed?: boolean;
  open_buckets?: readonly string[];
  close_buckets?: boolean;
  alert_channel?: boolean;
  /** Kind "exec": the command exactly as the card showed it. Required for a request: a card
   * that did not show the command cannot approve it. */
  exec?: ExecExpect;
}

/** What an exec card showed (from api.PendingExec). */
export interface ExecExpect {
  argv: readonly string[];
  cwd: string;
  env: readonly string[];
  stdin_bytes: number;
  stdin_sha256: string;
  exec_flags: readonly string[];
  /** The analysis findings the card showed, encoded as exec_analysis is. */
  exec_analysis: string;
  exec_helper: string;
  template: string;
  template_revision: number;
}

/** List of human-readable mismatches between canonical and the expectation (empty = ok). */
export function mismatches(c: Canonical, e: Expectation): string[] {
  const out: string[] = [];
  const cmp = (field: string, got: unknown, want: unknown) => {
    if (want === undefined) return;
    if (got !== want) out.push(`${field}: expected ${JSON.stringify(want)}, server sent ${JSON.stringify(got ?? null)}`);
  };
  cmp("action", c.action, e.action);
  cmp("object", c.object, e.object);
  cmp("id", c.id, e.id);
  if(e.scoped_facts)cmp('standing_seconds',c.standing_seconds,e.standing_seconds??0);
  if(c.object==='migration'){cmp('plan',c.plan,e.plan??'');cmp('recovery_sha256',c.recovery_sha256,e.recovery_sha256??'');}
  else if(Object.hasOwn(catalogueVerbs,c.object)||c.object==='exec_templates'||e.object==='exec_templates'||c.object==='org_request'||e.object==='org_request'||c.object==='org_request_settings'||e.object==='org_request_settings')cmp('plan',c.plan,e.plan??'');
  else if (c.object === "enrollment" || e.object === "enrollment") {
    // An admission rides along only when the page asked for exactly that one (decision
    // 261210-160000-01); otherwise the text is the plain v1 approval.
    cmp("v", c.v, e.plan ? 2 : 1);
    if (e.plan) cmp("plan", c.plan, e.plan);
    else if (c.plan !== undefined) out.push("plan: the server added an admission the page did not ask for");
  }
  else if(e.scoped_facts || c.v===2){cmp('v',c.v,2);cmp('indefinite',c.indefinite,e.indefinite??false);cmp('standing_indefinite',c.standing_indefinite,e.standing_indefinite??false);for(const k of bindingKeys(c.kind)){if(!e.scoped_facts || !Object.hasOwn(e.scoped_facts,k))out.push(`card lacks ${k}`);else cmp(k,c[k],e.scoped_facts[k]);}}
  if (e.object==='update') for (const k of UPDATE_KEYS) cmp(k,c[k],e[k]??'');
  if (e.object === "setup" || c.object === "setup") {
    cmp("params", c.params, e.params ?? "");
    cmp("secrets_sha256", c.secrets_sha256, e.secrets_sha256 ?? "");
  }
  if (e.object === "vetting" || c.object === "vetting") {
    // Exactly the parameters the page chose (the Go-escaped spelling of the same text is the
    // same text); nothing is optional.
    cmp("v", c.v, 1);
    const want = e.params ?? "";
    if (c.params !== want && c.params !== goEscape(want)) out.push(`params: expected ${JSON.stringify(want)}, server sent ${JSON.stringify(c.params ?? null)}`);
  }
  if (e.object === "fleet" || c.object === "fleet") {
    // Exactly the order the page chose; nothing is optional.
    cmp("v", c.v, 1);
    cmp("params", c.params, e.params ?? "");
  }
  if (e.object === "workload" || c.object === "workload") {
    // Exactly the record the card showed (workloadplan.ts principalParams, grantParams).
    cmp("v", c.v, 1);
    cmp("params", c.params, e.params ?? "");
  }
  if (e.object === "tree" || c.object === "tree") {
    // Exactly the record the card showed (treeplan.ts readParams, writeParams).
    cmp("v", c.v, 1);
    cmp("params", c.params, e.params ?? "");
  }
  if (e.object === "auto_approval" || c.object === "auto_approval") {
    // Exactly the setting the Approvals page shows (autoapprovalplan.ts autoApprovalParams).
    cmp("v", c.v, 1);
    cmp("params", c.params, e.params ?? "");
  }
  cmp("requesting_host", c.requesting_host, e.requesting_host);
  cmp("kind", c.kind, e.kind);
  cmp("target", c.target, e.target);
  for(const k of ['replaces_id','principal','address','class','target_address','target_port'] as const) cmp(k,c[k],e[k]);
  cmp("login_user", c.login_user, e.login_user);
  cmp("key_fingerprint", c.key_fingerprint, e.key_fingerprint);
  cmp("scope", c.scope, e.scope);
  cmp("scope_params", c.scope_params, e.scope_params);
  cmp("mode", c.mode, e.mode);
  cmp("ip_condition", c.ip_condition, e.ip_condition);
  if ((c.kind === "bastion" || e.kind === "bastion") && (c.object === "request" || e.object === "request")) {
    // Nothing here is optional: a card that did not show a fact cannot approve it.
    const grants = e.action === "approve" || e.action === "confirm";
    const root = e.level === "root" && grants;
    cmp("kind", c.kind, "bastion");
    cmp("level", c.level, e.level ?? "");
    for (const k of ["host_id", "ssh_ca", "host_key", "cert_profile"] as const) cmp(k, c[k], e[k] ?? "");
    cmp("sealed", c.sealed, e.sealed ?? false);
    cmp("open_buckets", c.open_buckets, openList(root && e.sealed ? (e.open_buckets ?? []) : []));
    cmp("close_buckets", c.close_buckets, root && e.sealed ? (e.close_buckets ?? false) : false);
    cmp("alert_channel", c.alert_channel, root ? (e.alert_channel ?? false) : false);
    if (!grants) cmp("ttl_seconds", c.ttl_seconds, 0);
    else if (e.ttl_seconds === undefined) out.push("ttl_seconds: no duration was chosen");
  }
  if (c.kind === "exec" || e.kind === "exec") {
    cmp("kind", c.kind, "exec");
    const x = e.exec;
    if (!x) {
      if (c.object === "request" || e.object === "request") out.push("the card did not show the command");
    } else {
      cmp("argv", c.argv, encodeList(x.argv));
      cmp("cwd", c.cwd, x.cwd);
      cmp("env", c.env, encodeList(sortEnv(x.env)));
      cmp("stdin_bytes", c.stdin_bytes, x.stdin_bytes);
      cmp("stdin_sha256", c.stdin_sha256, x.stdin_sha256);
      if (c.object === "request") {
        cmp("exec_flags", c.exec_flags, x.exec_flags.join(","));
        cmp("exec_analysis", c.exec_analysis, x.exec_analysis);
        cmp("exec_helper", c.exec_helper, x.exec_helper);
        cmp("template", c.template, x.template);
        cmp("template_revision", c.template_revision, x.template_revision);
      }
    }
  }
  if (e.object === "enrollment") cmp("replaces", c.replaces ?? false, e.replaces ?? false);
  if (e.object === "passkey") {
    // Every passkey action carries both nicknames; add and remove must not rename anything.
    cmp("nickname", c.nickname, e.nickname ?? "");
    cmp("new_nickname", c.new_nickname, e.action === "rename" || e.action === "add" ? (e.new_nickname ?? "") : "");
  }
  if (e.action === "approve") {
    cmp("ttl_seconds", c.ttl_seconds ?? 0, e.ttl_seconds);
    cmp("standing_hours", c.standing_hours ?? 0, e.standing_hours ?? 0);
  } else {
    // Revoking a Cloudflare standing approval names the rule's max TTL; a grant revoke 0.
    cmp("ttl_seconds", c.ttl_seconds ?? 0, e.ttl_seconds);
    // Deny/revoke must not carry a standing approval.
    cmp("standing_hours", c.standing_hours ?? 0, 0);
  }
  return out;
}

/** A headline piece: our own words (string) or a value from canonical, rendered isolated
 * (<bdi>) so right-to-left text in one value can't reorder the rest of the sentence. */
export type Part = string | { value: string };

export interface Description {
  /** One sentence, e.g. "Approve SSH as alice@db-1 for 30 min, requested by web-1." */
  headline: string;
  headlineParts: Part[];
  /** Extra sentence for a standing approval, shown as a warning. */
  standing?: string;
  standingParts?: Part[];
  /** Things the owner must notice (replacing a host, unusual characters in names). */
  warnings: string[];
  /** Every canonical field, in the order the owner should read them. */
  fields: Array<[string, string]>;
  /** Kind "cloudflare": one line per parameter, then the mode, each from canonical. */
  details?: Part[][];
  /** Kind "cloudflare": the scope's risk (this page's own table). */
  risk?: CFRisk;
  /** cf.admin: show the confirmation as break-glass. */
  breakGlass?: boolean;
  /** Kind "bastion": the signed facts the card is drawn from. */
  bastion?: BastionFacts;
}

/** A bastion decision, from the signed text only. */
export interface BastionFacts {
  level: "inspect" | "root";
  action: string;
  host: string;
  target: string;
  user: string;
  address: string;
  ttl: number;
  sealed: boolean;
  /** The buckets the signed text lists as open (root approval). */
  open: string[];
  close: boolean;
  alert: boolean;
}

/** The fixed words of the red card (docs/BASTION-ACCESS.md §6). */
export const ROOT_TITLE = "ROOT ON THE BASTION";
export const ROOT_CONSEQUENCES =
  "This is not an ordinary grant. Root on the bastion can read every bucket that is open while the session lasts, mint certificates for the whole fleet and replace aqmasd itself. Approving this is approving everything until the session ends.";
export const ROOT_UNSEALED = "The store is not sealed: root on the bastion can read every credential outright. There are no buckets to close.";
export const ROOT_CLOSE_LABEL = "Close all open buckets before the certificate is issued (also ends approval windows)";
export const ROOT_NO_ALERT = "No alert channel is configured: nobody will be alerted.";
export const ROOT_ALERT = "You will be alerted when it is issued.";
export const INSPECT_NOTE = "The read-only inspect account: it can only run a fixed set of log and status commands. No shell, no forwarding, no sudo.";

function describeBastion(c: Canonical): Description {
  const b: BastionFacts = {
    level: c.level as "inspect" | "root", action: c.action, host: c.requesting_host ?? "?", target: c.target ?? "?", user: c.login_user ?? "?", address: c.address ?? "?",
    ttl: c.ttl_seconds ?? 0, sealed: c.sealed === true, open: parseOpenList(c.open_buckets), close: c.close_buckets === true, alert: c.alert_channel === true,
  };
  const root = b.level === "root";
  const warnings: string[] = [];
  let headline: Part[];
  if (c.action === "approve" || c.action === "confirm") {
    // Two signatures for root (decision 261210-190000-01): each says which one it is.
    const step = !root ? "" : c.action === "confirm" ? " Step 2 of 2: this issues the certificate." : " Step 1 of 2: a second confirmation follows.";
    headline = root
      ? [...t`${ROOT_TITLE}: let ${b.host} log in to ${b.target} as ${b.user} (your admin account, sudo) for ${duration(b.ttl)}.`, step]
      : t`Approve read-only inspect access to the bastion ${b.target} as ${b.user} for ${duration(b.ttl)}, requested by ${b.host}.`;
    if (root) {
      warnings.push(ROOT_CONSEQUENCES);
      if (!b.sealed) warnings.push(ROOT_UNSEALED);
      else if (b.open.length === 0) warnings.push("No bucket is open.");
      else warnings.push(`Open right now: ${b.open.join(" · ")}. ${b.close ? "They are closed before the certificate is issued." : "They STAY OPEN: the root session can read them."}`);
      warnings.push(b.alert ? ROOT_ALERT : ROOT_NO_ALERT);
    } else warnings.push(INSPECT_NOTE);
  } else {
    headline = root ? t`Deny root on the bastion ${b.target} as ${b.user}, requested by ${b.host}.` : t`Deny inspect access to the bastion ${b.target}, requested by ${b.host}.`;
  }
  for (const [k, label] of [["requesting_host", "requesting host"], ["target", "bastion"], ["login_user", "login user"]] as const) {
    if (!isPlainName(c[k])) warnings.push(`The ${label} name contains unusual characters: check it letter by letter.`);
  }
  return {
    headline: partsText(headline),
    headlineParts: headline,
    warnings,
    details: [t`Address: ${c.target_address!}, port ${String(c.target_port)}.`, t`Certificate principal ${c.principal!}, usable from ${c.address!} only (${String(c.cert_profile)}).`],
    fields: fieldList(c),
    bastion: b,
  };
}

const FIELD_LABELS: Record<string, string> = {
  address:'Source address',class:'Host class',target_address:'Target address',target_port:'Target port',principal:'Certificate principal',replaces_id:'Enrollment replaced',
  action: "Action",
  object: "Applies to",
  kind: "Kind",
  scope: "Cloudflare scope",
  scope_params: "Parameters",
  mode: "Mode",
  ip_condition: "Token usable from",
  login_user: "Log in as",
  target: "On host",
  requesting_host: "Requested by",
  ttl_seconds: "Access lasts",
  standing_hours: "Auto-approve similar",
  replaces: "Replaces existing host",
  nickname: "Passkey",
  new_nickname: "New name",
  key_fingerprint: "Key",
  level: "Bastion level",
  host_id: "Requester's enrollment",
  ssh_ca: "Signing CA",
  host_key: "Bastion host key",
  cert_profile: "Certificate profile",
  sealed: "Store sealed",
  open_buckets: "Buckets open",
  close_buckets: "Close them first",
  alert_channel: "Alert channel",
  argv: "Command",
  cwd: "In directory",
  env: "Environment",
  stdin_bytes: "Stdin bytes",
  stdin_sha256: "Stdin SHA-256",
  exec_flags: "Risk flags",
  exec_analysis: "Analysis findings",
  exec_helper: "Target's aqmas",
  template: "Template",
  template_revision: "Template revision",
  params: "Task parameters",
  secrets_sha256: "Sealed secrets (SHA-256)",
  id: "ID",
  issued_at: "Issued",
  nonce: "Nonce",
  v: "Format",
};
const FIELD_ORDER = Object.keys(FIELD_LABELS);

function fieldValue(k: string, v: unknown): string {
  if (k === "ttl_seconds" && typeof v === "number") return v > 0 ? duration(v) : "n/a";
  if (k === "standing_hours" && typeof v === "number") return v > 0 ? `for ${hours(v)}` : "no";
  if ((k === "replaces" || k === "sealed" || k === "close_buckets" || k === "alert_channel") && typeof v === "boolean") return v ? "yes" : "no";
  if (k === "open_buckets" && v === "[]") return "none";
  if (k === "scope_params" && v === "") return "none";
  if (k === "ip_condition" && v === "") return "n/a (proxy)";
  if ((k === "nickname" || k === "new_nickname") && v === "") return "(none)";
  if (k === "secrets_sha256" && v === "") return "none";
  if (typeof v === "string") return v;
  return JSON.stringify(v);
}

function t(strings: TemplateStringsArray, ...vals: Array<string | Part[]>): Part[] {
  const out: Part[] = [];
  strings.forEach((str, i) => {
    if (str) out.push(str);
    if (i < vals.length) {
      const v = vals[i]!;
      if (Array.isArray(v)) out.push(...v);
      else out.push({ value: v });
    }
  });
  return out;
}

export function partsText(parts: Part[]): string {
  return parts.map((p) => (typeof p === "string" ? p : p.value)).join("");
}

/** Short id of a passkey as the UI shows it on the tile: the last 6 hex digits, upper case. */
export function shortId(id: string): string {
  return id.slice(-6).toUpperCase();
}

function who(c: Canonical): Part[] {
  return [{ value: c.login_user ?? "?" }, "@", { value: c.target ?? "?" }];
}

/** What a policy replacement changes about listing and `aqmas get`, from the signed plan. */
function policySwitchNotes(p: { old_policy?: Record<string, unknown>; new_policy?: Record<string, unknown> }): string[] {
  const was = p.old_policy ?? {}, now = p.new_policy ?? {};
  const out: string[] = [];
  if (!!was["discovery"] !== !!now["discovery"])
    out.push(now["discovery"] ? "Listing ON: every host admitted to this organisation can list the names of its items, their key names and its SSH targets. Values are never listed." : "Listing OFF: admitted hosts can no longer list what this organisation holds.");
  if (!!was["deny_get"] !== !!now["deny_get"])
    out.push(now["deny_get"] ? "aqmas get OFF: this organisation's secrets are only delivered into a command's environment (aqmas run)." : "aqmas get ON: a host may ask for a secret's value itself; each request still needs your approval.");
  return out;
}

/** Describe the canonical action in plain words. Built only from canonical's own fields. */
export function describe(c: Canonical): Description {
  if(Object.hasOwn(catalogueVerbs,c.object)){const p=JSON.parse(String(c.plan));const headline=`${p.organisation.title}: ${c.action} ${c.object.replace('_',' ')}.`;return {headline,headlineParts:[{value:p.organisation.title},`: ${c.action} ${c.object.replace('_',' ')}.`],warnings:[...(c.object==='org_policy'||c.action==='remove'?['Affected pending work expires; broker grants and standing approvals end. Issued SSH certificates can still work until expiry, and sessions can continue.']:[]),...(c.object==='org_policy'?policySwitchNotes(p):[])],fields:catalogueRows(String(c.plan),c.object)};}
  if (c.object === "exec_templates") return describeExecTemplates(c);
  if (c.object === "org_request" || c.object === "org_request_settings") {
    const d = c.object === "org_request" ? describeOrgRequest(String(c.plan), c.action, c.id) : describeOrgRequestSettings(String(c.plan), c.id);
    return { headline: d.headline, headlineParts: [d.headline], warnings: d.warnings, fields: d.rows };
  }
  if(c.object==='migration'){const headline='personal: activate organisation admissions and retire previous authority.';return {headline,headlineParts:[headline],warnings:['Pending requests expire; standing approvals and broker grants end. Issued SSH certificates and unverified children can still work until their original expiry.'],fields:[['Recovery SHA-256',String(c.recovery_sha256)],...planRows(String(c.plan),c.id)]};}
  // An enrolment with its admission is v2 for its plan, not organisation-scoped: described below.
  if(c.v===2 && c.object!=='enrollment'){const d=describe({...c,v:1});const path=[c.org_title,c.service_title,c.set_title].map(String).join(' › ');
    // A Cloudflare item: titles are not unique across organisations, so the signed path (the
    // slugs agents use) and the signed account lead.
    if(c.kind==='cloudflare'){const slugs=[c.org_slug,c.service_slug,c.set_slug].map(String).join('/');const acct=String(c.account_id??'');d.headline=`${slugs} (${path}), account ${acct}: ${d.headline}`;d.headlineParts=[{value:slugs},' (',{value:path},'), account ',{value:acct},': ',...d.headlineParts];}
    else{d.headline=`${path}: ${d.headline}`;d.headlineParts=[{value:path},': ',...d.headlineParts];}if(c.indefinite||c.standing_indefinite)d.warnings.push(`INDEFINITE ${c.indefinite?'grant':'standing approval'} — active until revoked.`);if(Number(c.standing_seconds)>0)d.warnings.push(c.kind==='exec'?`Don't ask again for exactly this command, from this host and address, for ${duration(Number(c.standing_seconds))}.`:`Also auto-approve matching requests for ${duration(Number(c.standing_seconds))}.`);if(c.beyond_soft_cap||c.standing_beyond_soft_cap)d.warnings.push('Beyond soft cap: check the duration before approving.');d.fields=fieldList(c);return d;}
  if (c.kind === "cloudflare" && CF_KEYS[c.object]) return describeCloudflare(c);
  if (c.kind === "bastion" && c.object === "request") return describeBastion(c);
  if (c.object === "vetting") return describeVetting(c);
  if (c.object === "fleet") return describeFleet(c);
  if (c.object === "workload") {
    const d = describeWorkload(c.params, c.action, c.id);
    return { headline: d.headline, headlineParts: d.parts, warnings: d.warnings, fields: d.rows };
  }
  if (c.object === "tree") {
    const d = describeTree(c.params, c.action, c.id);
    return { headline: d.headline, headlineParts: d.parts, warnings: d.warnings, fields: d.rows };
  }
  if (c.object === "auto_approval") {
    const d = describeAutoApproval(c.params, c.action, c.id);
    return { headline: d.headline, headlineParts: d.parts, warnings: d.warnings, fields: d.rows };
  }
  if (c.kind === "exec") return describeExec(c);
  const kind = kindLabel(c.kind ?? "ssh");
  const host = c.requesting_host ?? "?";
  let headline: Part[];
  let standing: Part[] | undefined;
  const warnings: string[] = [];
  switch (`${c.object}:${c.action}`) {
    case 'update:approve':
      headline=t`Install aqmasd ${String(c.to_version)} on the bastion, replacing ${String(c.from_version)}.`;
      warnings.push('The updater will rebuild this commit, verify all four binaries, and restart the credential broker.');
      break;
    case "setup:run":
      headline = t`Run the setup task ${c.id} on the bastion.`;
      warnings.push("The root maintenance runner checks this signature itself and carries the task out.");
      break;
    case "request:approve":
      headline = t`Approve ${kind} as ${who(c)} for ${duration(c.ttl_seconds ?? 0)}, requested by ${host}.`;
      if ((c.standing_hours ?? 0) > 0) {
        standing = t`Also auto-approve the same request (${host} to ${who(c)}) for the next ${hours(c.standing_hours!)}.`;
      }
      if (sshUnbound(c)) warnings.push(SSH_UNBOUND_WARNING);
      break;
    case "request:deny":
      headline = t`Deny ${kind} as ${who(c)}, requested by ${host}.`;
      break;
    case "enrollment:approve": {
      // With an admission (v2), the same signature admits it: said in the headline.
      const org = c.v === 2 && typeof c.plan === "string" ? (JSON.parse(c.plan) as { organisation: { title: string } }).organisation.title : "";
      headline = org
        ? c.replaces
          ? t`Let ${host} join the fleet, replacing the existing host of that name, and admit it to ${org}.`
          : t`Let ${host} join the fleet and admit it to ${org}.`
        : c.replaces
          ? t`Let ${host} join the fleet, replacing the existing host of that name.`
          : t`Let ${host} join the fleet as a trusted host.`;
      if (c.replaces) warnings.push(`The current ${host} loses its client certificate. Only approve if you re-installed or re-keyed that host yourself.`);
      break;
    }
    case 'host:revoke':
      headline=t`Revoke host ${host} (${c.class!}, enrolled from ${c.address!}, enrollment ${c.id}).`;
      warnings.push('Pending requests expire; standing approvals and proxy grants stop. Child tokens may work until deleted upstream. Issued SSH certificates remain valid until expiry. Existing SSH and mosh sessions are not disconnected.');
      break;
    case "enrollment:deny":
      headline = t`Refuse ${host} joining the fleet.`;
      break;
    case "standing:revoke":
      headline = t`Stop auto-approving ${kind} as ${who(c)} for ${host}.`;
      break;
    case "grant:revoke":
      headline = t`Revoke ${host}'s ${kind} access as ${who(c)}.`;
      if (c.kind === "bastion") warnings.push("This marks the session revoked and stops a certificate that was not collected yet. A certificate that was already collected cannot be recalled, and a session that is open stays open.");
      break;
    case "passkey:add":
      headline = c.new_nickname ? t`Allow adding a new passkey named ${c.new_nickname} to aqmas.` : ["Allow adding a new passkey to aqmas (named after its authenticator)."];
      break;
    case "passkey:rename":
      headline = t`Rename the passkey ${c.nickname ?? "?"} (id ${shortId(c.id)}) to ${c.new_nickname ?? "?"}.`;
      break;
    case "passkey:remove":
      headline = t`Remove the passkey ${c.nickname ?? "?"} (id ${shortId(c.id)}). It can no longer sign in or approve anything.`;
      break;
    default:
      headline = t`${c.action} ${c.object} ${c.id}.`;
  }
  for (const k of ["nickname", "new_nickname"] as const) {
    const v = c[k];
    if (typeof v === "string" && v !== "" && !/^[\x20-\x7e]+$/.test(v)) {
      warnings.push(`The passkey name ${JSON.stringify(v)} has characters outside plain ASCII, which can look like other letters: go by the id.`);
    }
  }
  for (const [k, label] of [
    ["requesting_host", "requesting host"],
    ["target", "target host"],
    ["login_user", "login user"],
  ] as const) {
    if (c[k] !== undefined && !isPlainName(c[k])) warnings.push(`The ${label} name contains unusual characters: check it letter by letter.`);
  }
  return {
    headline: partsText(headline),
    headlineParts: headline,
    standing: standing ? partsText(standing) : undefined,
    standingParts: standing,
    warnings,
    details: c.object==='enrollment' ? [t`Class: ${c.class!}. Enrolling from ${c.address!}.`, ...(c.replaces ? [t`Replaces enrollment ${c.replaces_id!}.`] : [])] : c.object==='request' ? [t`Resolved address: ${c.target_address!}, port ${String(c.target_port)}.`,sshUnbound(c) ? t`Certificate principal ${c.principal!}, requested from ${c.address!} but usable from any address.` : t`Certificate principal ${c.principal!}, usable from ${c.address!}.`] : undefined,
    // An enrolment's admission (v2): its plan row by row, as an org_host admit is shown.
    fields: c.object === "enrollment" && typeof c.plan === "string" ? joinAdmitFields(c, c.plan) : fieldList(c),
  };
}

/** The facts of a command (exec) decision, from the signed text only. */
export interface ExecFacts {
  action: string;
  object: string;
  host: string;
  target: string;
  user: string;
  argv: string[];
  cwd: string;
  env: string[];
  stdinBytes: number;
  stdinSHA256: string;
  flags: string[];
  high: boolean;
  helper: string;
  /** The signed analysis findings (requests only; [] otherwise). */
  analysis: Finding[];
}

export const EXEC_ONCE = "The certificate is valid for one minute and the target's aqmas runs this command once.";

/** Read the command fields of a parsed exec canonical (parseCanonical has checked them). */
export function execFacts(c: Canonical): ExecFacts {
  const flags = typeof c.exec_flags === "string" ? splitFlags(c.exec_flags) : [];
  return {
    action: c.action, object: c.object, host: c.requesting_host ?? "?", target: c.target ?? "?", user: c.login_user ?? "?",
    argv: decodeList(c.argv) ?? [], cwd: String(c.cwd ?? ""), env: decodeList(c.env) ?? [],
    stdinBytes: Number(c.stdin_bytes ?? 0), stdinSHA256: String(c.stdin_sha256 ?? ""), flags, high: isHigh(flags), helper: String(c.exec_helper ?? ""),
    analysis: c.object === "request" && typeof c.exec_analysis === "string" ? signedFindings(c) : [],
  };
}

/** The findings of a parsed exec request (parseCanonical has checked them). */
function signedFindings(c: Canonical): Finding[] {
  try {
    return decodeFindings(c.exec_analysis, decodeList(c.argv) ?? [], Number(c.stdin_bytes ?? 0));
  } catch {
    return [];
  }
}

/** A command, word by word, each value isolated: "systemctl" "status" "nginx.service". */
function wordsParts(argv: readonly string[]): Part[] {
  const out: Part[] = [];
  argv.forEach((w, i) => {
    if (i) out.push(" ");
    out.push({ value: w === "" ? "''" : w });
  });
  return out;
}

function describeExec(c: Canonical): Description {
  const x = execFacts(c);
  const cmd = wordsParts(x.argv);
  let headline: Part[];
  switch (`${c.object}:${c.action}`) {
    case "request:approve":
      headline = t`Run on ${x.target} as ${x.user}, for ${x.host}: ${cmd}.`;
      break;
    case "request:deny":
      headline = t`Deny running on ${x.target} as ${x.user}, for ${x.host}: ${cmd}.`;
      break;
    case "standing:revoke":
      headline = t`Stop approving this command on ${x.target} as ${x.user} for ${x.host} without asking: ${cmd}.`;
      break;
    case "grant:revoke":
      headline = t`Revoke ${x.host}'s command on ${x.target} as ${x.user}: ${cmd}.`;
      break;
    default:
      headline = t`${c.action} ${c.object} ${c.id}.`;
  }
  const warnings: string[] = [];
  if (c.object === "request" && c.action === "approve") {
    for (const f of x.flags) warnings.push(flagSentence(f));
    if (x.analysis.length) {
      const n = (s: string) => x.analysis.filter((f) => f.severity === s).length;
      warnings.push(`The command analysis found ${x.analysis.length} thing${x.analysis.length === 1 ? "" : "s"} (${n("high")} high risk, ${n("warn")} to check, ${n("info")} notes): they are listed with the command.`);
    }
    if (x.high) warnings.push("High risk: this is never approved by a template, a window, a batch or a standing rule.");
    warnings.push(`Output goes to ${x.host}. ${EXEC_ONCE}`);
  }
  if (c.object === "grant" && c.action === "revoke") warnings.push("A certificate that was already collected stays valid for its minute; the target's aqmas runs the command at most once.");
  for (const [k, label] of [["requesting_host", "requesting host"], ["target", "target host"], ["login_user", "login user"]] as const) {
    if (c[k] !== undefined && !isPlainName(c[k])) warnings.push(`The ${label} name contains unusual characters: check it letter by letter.`);
  }
  if (x.argv.some((w) => !/^[\x20-\x7e]*$/.test(w)) || x.env.some((w) => !/^[\x20-\x7e]*$/.test(w))) warnings.push("The command contains characters outside plain ASCII: check it letter by letter.");
  const details: Part[][] = [];
  if (x.cwd) details.push(t`In directory ${x.cwd}.`);
  for (const e of x.env) details.push(t`Environment ${e}.`);
  details.push(x.stdinBytes ? t`Reads ${String(x.stdinBytes)} bytes on stdin, SHA-256 ${x.stdinSHA256}.` : ["Reads nothing on stdin."]);
  if (c.object === "request") {
    details.push(t`Resolved address: ${c.target_address!}, port ${String(c.target_port)}.`, t`Certificate principal ${c.principal!}, usable from ${c.address!} only, for this command only (${String(c.cert_profile)}).`);
    details.push(t`Started on the target by its aqmas at ${x.helper}.`);
    if (c.template) details.push(t`Matches the command template ${String(c.template)} (revision ${String(c.template_revision)}).`);
  }
  return { headline: partsText(headline), headlineParts: headline, warnings, details, fields: fieldList(c) };
}

function describeExecTemplates(c: Canonical): Description {
  const p = parseTemplatesPlan(String(c.plan), c.id);
  const headline: Part[] = [{ value: p.organisation.title }, ": replace the command templates."];
  const warnings: string[] = [];
  const autos = p.new_templates.filter((x) => x.approval === "auto");
  if (autos.length) warnings.push(`${autos.length} template${autos.length === 1 ? "" : "s"} approve matching commands WITHOUT a tap, up to their hourly limits, while the SSH CA is open: ${autos.map((x) => x.name).join(", ")}.`);
  return { headline: partsText(headline), headlineParts: headline, warnings, fields: templatePlanRows(p) };
}

const revisions=['set_revision','service_revision','policy_revision','admission_generation'];
const offerFlags=['offers_indefinite','offers_standing','offers_standing_indefinite'];const policyNumbers=['soft_cap','hard_cap','standing_soft_cap','standing_default','max_standing_hours'];
function bindingKeys(kind:unknown):string[]{return ['org_id','org_slug','org_title','service_id','service_slug','service_title','set_id','set_slug','set_title',...revisions,'host_id','class','address','profile_revision',...policyNumbers,...offerFlags,...(kind==='ssh'||kind==='exec'?['ssh_ca','host_key','cert_profile','principal','target_address','target_port','key_fingerprint']:['account_id','resource_ids','ip_condition'])];}
function validateBinding(c:Canonical){for(const k of [...bindingKeys(c.kind),...durationFlags]){const x=c[k];if(offerFlags.includes(k)||durationFlags.includes(k)){if(typeof x!=='boolean')throw new CanonicalError(`invalid ${k}`);}else if(revisions.includes(k)||policyNumbers.includes(k)||k==='target_port'){if(typeof x!=='number'||!Number.isSafeInteger(x)||x<(policyNumbers.includes(k)?0:1))throw new CanonicalError(`invalid ${k}`);}else if(typeof x!=='string'||(!x && k!=='resource_ids'&&k!=='ip_condition'))throw new CanonicalError(`invalid ${k}`);}
 const seconds=c.standing_seconds;if(typeof seconds!=='number'||!Number.isSafeInteger(seconds)||seconds<0||seconds>0&&(c.standing_hours!==0||!c.offers_standing||c.standing_indefinite||c.indefinite||c.object!=='request'||c.action!=='approve'||seconds>Number(c.max_standing_hours)*3600))throw new CanonicalError('invalid standing seconds');
 if(c.indefinite && (!c.offers_indefinite||c.kind==='ssh'||c.kind==='exec'||c.scope==='cf.admin'||c.scope==='cf.read.private'||c.ttl_seconds!==0) || c.standing_indefinite && (!c.offers_standing_indefinite||!c.offers_standing||c.standing_hours!==0) || c.beyond_soft_cap!==(c.indefinite||Number(c.ttl_seconds)>Number(c.soft_cap)) || c.standing_beyond_soft_cap!==(c.standing_indefinite||Math.max(seconds,Number(c.standing_hours)*3600)>Number(c.standing_soft_cap)))throw new CanonicalError('inconsistent duration policy');
 if(c.kind==='cloudflare' && (c.mode!=='proxy'|| c.ip_condition!=='' || !/^[0-9a-f]{32}$/.test(String(c.account_id))))throw new CanonicalError('unverified Cloudflare template');if(!['agent','owner-device'].includes(c.class??''))throw new CanonicalError('unknown host class');if(c.kind==='ssh'&&c.cert_profile!==SSH_PROFILE&&c.cert_profile!==SSH_PROFILE_UNBOUND)throw new CanonicalError('unknown certificate profile');if(c.kind==='exec'&&c.cert_profile!==CERT_PROFILE)throw new CanonicalError('wrong certificate profile for a command');
 // Not bound to the requesting host: at most an hour, and never with an auto-approval.
 if(sshUnbound(c)&&(Number(c.ttl_seconds)>3600||c.offers_standing||c.standing_hours||seconds>0||c.standing_indefinite))throw new CanonicalError('an unbound certificate is at most an hour and takes no standing approval');}

/** An enrolment with its admission: the enrolment's fields, then the admission's own rows. */
function joinAdmitFields(c: Canonical, plan: string): Array<[string, string]> {
  const { plan: _plan, ...rest } = c;
  return [...fieldList(rest as Canonical), ...joinAdmitRows(plan).map(([k, v]): [string, string] => [`Admission › ${k}`, v])];
}

function fieldList(c: Canonical): Array<[string, string]> {
  const keys = Object.keys(c).sort((a, b) => {
    const ia = FIELD_ORDER.indexOf(a);
    const ib = FIELD_ORDER.indexOf(b);
    return (ia < 0 ? 999 : ia) - (ib < 0 ? 999 : ib) || a.localeCompare(b);
  });
  return keys.map((k) => [FIELD_LABELS[k] ?? k, fieldValue(k, c[k])]);
}

/** Plain words for a Cloudflare action, from canonical and this page's scope table only.
 * parseCanonical has already refused unknown scopes and malformed parameters. */
function describeCloudflare(c: Canonical): Description {
  const scope = cfScope(c.scope);
  const params = canonicalParams(c);
  const host = c.requesting_host ?? "?";
  const what: Part[] = scope ? scope.phrase(params) : [{ value: c.scope ?? "?" }];
  const token = c.mode === "token";
  const cidrs = token ? (c.ip_condition ?? "").split(",").filter(Boolean) : [];
  const modeWords: Part[] = token
    ? ["as a real API token that leaves aqmas, limited to ", { value: cidrs.join(", ") || "?" }]
    : ["through the aqmas proxy (no secret leaves aqmas)"];
  let headline: Part[];
  let standing: Part[] | undefined;
  const warnings: string[] = [];
  const breakGlass = c.scope === "cf.admin";
  switch (`${c.object}:${c.action}`) {
    case "request:approve":
      headline = t`Approve Cloudflare for ${host}: ${what} for ${duration(c.ttl_seconds ?? 0)}, ${modeWords}.`;
      if ((c.standing_hours ?? 0) > 0) {
        standing = t`Also auto-approve the same Cloudflare request from ${host} (${c.scope ?? "?"} ${c.scope_params || "without parameters"}, proxy) for the next ${hours(c.standing_hours!)}.`;
      }
      break;
    case "request:deny":
      headline = t`Deny Cloudflare for ${host}: ${what}.`;
      break;
    case "standing:revoke":
      headline =
        (c.ttl_seconds ?? 0) > 0
          ? t`Stop auto-approving Cloudflare for ${host}: ${what} (each grant up to ${duration(c.ttl_seconds!)}).`
          : t`Stop auto-approving Cloudflare for ${host}: ${what}.`;
      break;
    case "grant:revoke":
      headline = token ? t`Revoke ${host}'s Cloudflare token (deleted at Cloudflare at once): ${what}.` : t`Revoke ${host}'s Cloudflare access: ${what}.`;
      break;
    default:
      headline = t`${c.action} ${c.object} ${c.id}.`;
  }
  if (breakGlass && c.action === "approve") {
    warnings.push(
      "BREAK-GLASS: full Cloudflare access for up to 1 hour. Every API call on every zone, tunnel and app except your deny-list and the calls only a card of their own can grant (API tokens, members, tunnel run tokens), and aqmas's guard rails do not apply unless your configuration keeps them for cf.admin. Approve only if you asked for this yourself.",
    );
  }
  if (c.scope === "cf.call" && c.action === "approve") {
    warnings.push(
      `ONE CALL: exactly ${params["method"] ?? "?"} ${params["path"] ?? "?"} (any query string), as often as the agent likes for up to ${params["override"] ? "15 minutes" : "1 hour"}. If it creates or returns a credential (an API token, a tunnel token, R2 keys, a service token, a secret), that credential keeps working after the grant ends: aqmas cannot revoke it, only Cloudflare can. Approve only if you know what the call does.`,
    );
    for (const g of (params["override"] ?? "").split("+").filter(Boolean)) {
      warnings.push(`GUARD RAIL PASSED for this call: ${g}. It protects: ${CF_GUARDS[g] ?? "?"}. Pass it only if you mean this call to do exactly that.`);
    }
  }
  if (token && c.action === "approve") {
    warnings.push(
      "A real Cloudflare API token leaves aqmas. aqmas's guard rails and snapshots do not apply to calls made with it; it expires with the grant and revoking deletes it.",
    );
    const note = scope?.tokenNote?.(params);
    if (note) warnings.push(note);
    const wide = wideCIDRs(cidrs);
    if (wide.length) warnings.push(`The token works from whole networks, not one address: ${wide.join(", ")}.`);
  }
  if (!isPlainName(host)) warnings.push("The requesting host name contains unusual characters: check it letter by letter.");
  if (scope) {
    for (const label of unusualParams(scope, params)) warnings.push(`The ${label} value contains unusual characters: check it letter by letter.`);
  }
  for (const cidr of cidrs) {
    if (!/^[0-9a-f.:/]+$/.test(cidr)) warnings.push("The token's IP condition contains unusual characters: check it letter by letter.");
  }
  const details: Part[][] = paramPairs(scope, params).map(([label, val]) => [`${label}: `, { value: val }]);
  details.push(token ? ["Mode: real API token, usable only from ", { value: cidrs.join(", ") || "?" }] : ["Mode: through the aqmas proxy"]);
  return {
    headline: partsText(headline),
    headlineParts: headline,
    standing: standing ? partsText(standing) : undefined,
    standingParts: standing,
    warnings,
    fields: fieldList(c),
    details,
    risk: scope?.risk,
    breakGlass,
  };
}

function dayCount(n: number): string {
  return n === 1 ? "1 day" : `${n} days`;
}

/** Plain words for a signed vetting action, from its signed parameters only (parseCanonical
 * has checked them against the schema). */
function describeVetting(c: Canonical): Description {
  const p = JSON.parse(String(c.params)) as Record<string, unknown>;
  const warnings: string[] = [];
  let headline: Part[];
  const label = typeof p["label"] === "string" ? p["label"] : "";
  const unusual = (s: string) => s !== "" && !/^[\x20-\x7e]+$/.test(s);
  switch (c.action) {
    case "set": {
      if (c.id === "global") {
        headline = ["Turn LLM vetting back on."];
        warnings.push("Every scope set to shadow sends request metadata to the vetters it allows again. The votes are only recorded; they never decide a request.");
        break;
      }
      const vetters = p["vetters"] as string[];
      const withheld = p["withheld"] as string[];
      const n = p["retention_days"] as number;
      const by = vetters.length ? vetters.join(", ") : "no vetter";
      const held = withheld.length ? `withholding ${withheld.join(", ")}` : "nothing withheld";
      headline =
        p["mode"] === "shadow"
          ? ["Vetting for ", { value: label }, `: shadow votes by ${by}; ${held}; kept ${dayCount(n)}.`]
          : ["Vetting for ", { value: label }, `: off (nothing is sent); vetters allowed when on: ${by}; ${held}; kept ${dayCount(n)}.`];
      const cloud = vetters.filter((v) => (CLOUD_VETTERS as readonly string[]).includes(v));
      if (p["mode"] === "shadow" && cloud.length) warnings.push(`Request metadata of this scope will be sent to the providers named (${cloud.join(", ")}).`);
      else if (p["mode"] === "shadow" && vetters.length) warnings.push("Request metadata of this scope is sent to the local vetter only.");
      if (p["mode"] === "shadow") warnings.push("The votes are only recorded for study: they never decide a request and are not shown on approval cards.");
      if (unusual(label)) warnings.push("The scope's name has characters outside plain ASCII, which can look like other letters: go by its ID.");
      break;
    }
    case "cap": {
      const usd = p["month_usd"] as number;
      if (usd === 0) {
        headline = [`Remove the ${c.id} spending cap.`];
        warnings.push(`Calls to ${c.id} are no longer limited by what they cost.`);
      } else {
        headline = [`Raise the ${c.id} spending cap to USD ${usd} a month.`];
        warnings.push(`The daily limit is a tenth of it: USD ${(usd / 10).toFixed(usd % 10 === 0 ? 0 : 1)}.`);
      }
      break;
    }
    case "purge": {
      const before = p["before"] as string;
      const who: Part[] = c.id === "all" ? ["every scope"] : [{ value: label || c.id }];
      headline = before ? ["Delete shadow data of ", ...who, ` before ${before}.`] : ["Delete all shadow data of ", ...who, "."];
      warnings.push("This cannot be undone: the stored inputs, votes and outcome labels are deleted from the vetting log.");
      if (c.id !== "all" && unusual(label)) warnings.push("The scope's name has characters outside plain ASCII, which can look like other letters: go by its ID.");
      break;
    }
    case "sign-in":
      headline = ["Sign the OpenAI vetter in to your ChatGPT plan with the address you pasted."];
      warnings.push("From the next request on, request metadata of every scope that allows openai is sent to OpenAI under the ChatGPT account you signed in with, and the votes count against that plan's usage limits.");
      warnings.push("Make sure the address comes from the sign-in you just started, in a browser signed in to your own ChatGPT account.");
      break;
    case "sign-out":
      headline = ["Sign the OpenAI vetter out of ChatGPT."];
      warnings.push("The sign-in is removed from the vetting service and revoked at OpenAI; the OpenAI vetter is not called until you sign in again.");
      break;
    default:
      headline = [`${c.action} vetting ${c.id}.`];
  }
  const fields = fieldList(c).map(([k, v]): [string, string] => (k === FIELD_LABELS["params"] ? ["Parameters", v] : k === FIELD_LABELS["id"] ? [c.action === "cap" ? "Provider" : c.action === "sign-in" || c.action === "sign-out" ? "Sign-in" : "Scope", v] : [k, v]));
  return { headline: partsText(headline), headlineParts: headline, warnings, fields };
}

// ---- object "fleet" (automatic fleet CLI upgrades) ----

const RELEASE_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

/** The one accepted encoding of a fleet order's parameters (canon.FleetParams): the only
 * signed order is "follow the bastion's verified release", which is `version` now. */
export function fleetParams(version: string): string {
  if (!RELEASE_RE.test(version) || version.length > 64) throw new CanonicalError(`invalid release version ${JSON.stringify(version)}`);
  return `{"mode":"follow","version":"${version}"}`;
}

/** The version a fleet order's parameters name (they must be in exactly their canonical form). */
export function fleetVersion(params: unknown): string {
  const m = typeof params === "string" ? /^\{"mode":"follow","version":"([0-9.]{5,64})"\}$/.exec(params) : null;
  if (!m || fleetParams(m[1]!) !== params) throw new CanonicalError("fleet parameters are not in canonical form");
  return m[1]!;
}

/** Object "fleet": v1, id "cli", params exactly fleetParams(version). */
function checkFleet(c: Canonical): void {
  if (c.v !== 1) throw new CanonicalError("a fleet order requires canonical v1");
  if (c.id !== "cli") throw new CanonicalError(`unknown fleet order ${JSON.stringify(c.id)}`);
  fleetVersion(c.params);
}

/** Plain words for the owner's fleet order, from its signed parameters only. */
function describeFleet(c: Canonical): Description {
  const version = fleetVersion(c.params);
  const headline: Part[] = ["Upgrade fleet CLIs to ", { value: version }, " and keep them at the bastion's release."];
  const warnings = [
    "Every enrolled host that has opted in (aqmas autoupgrade enable) upgrades its aqmas to the bastion's verified release within minutes: now this one, later each release you approve for the bastion.",
    "Each host still checks the release against GitHub itself, never downgrades and keeps the old executable as aqmas.prev. Turning this off needs no passkey.",
  ];
  const fields = fieldList(c).map(([k, v]): [string, string] => (k === FIELD_LABELS["params"] ? ["Parameters", v] : k === FIELD_LABELS["id"] ? ["Order", `${v} (aqmas on opted-in hosts)`] : [k, v]));
  return { headline: partsText(headline), headlineParts: headline, warnings, fields };
}
