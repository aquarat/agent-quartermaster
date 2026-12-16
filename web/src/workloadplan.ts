// Workload grants (docs/WORKLOADS.md, decision 261213-235700-01), without the DOM: the
// server's answers, the records the passkey signs (canon object "workload", key "params") and
// their checks and descriptions, built from the signed fields only.
import { duration } from "./format";

// ---- the server's answers (internal/api/workload.go) ----

export interface WorkloadCeiling {
  audiences: string[];
  max_ttl_seconds: number;
  max_uses: number;
  operations: string[];
  organisations: string[];
  projects: string[];
  resources: string[];
}

export interface WorkloadPrincipal {
  id: string;
  ref: string;
  role: string; // launcher | resource
  name: string;
  host: string;
  enrollment: string;
  address: string;
  key_fingerprint: string;
  ceiling?: WorkloadCeiling | null;
  audience?: string;
  reason: string;
  status: string;
  created: number;
  expires: number;
  decided?: number;
  /** A launcher's automatic approval while it is on (decision 261215-160000-01). */
  automatic?: WorkloadAutomaticState | null;
}

/** The subset of a launcher's ceiling whose grants need no tap (api.WorkloadAutomatic). */
export interface WorkloadAutomatic {
  audiences: string[];
  duration_seconds: number;
  max_grants_per_hour: number;
  max_ttl_seconds: number;
  max_uses: number;
  operations: string[];
  organisations: string[];
  projects: string[];
  resources: string[];
}

export interface WorkloadAutomaticState {
  id: string;
  subset: WorkloadAutomatic;
  since: number;
  until: number;
  grants_last_hour: number;
}

export interface WorkloadGrant {
  id: string;
  ref: string;
  workload: string;
  label: string;
  launcher: string;
  launcher_id: string;
  launcher_key: string;
  host: string;
  enrollment: string;
  address: string;
  org_id: string;
  organisation: string;
  project: string;
  proof_key_fingerprint: string;
  audience: string;
  resource: string;
  operation: string;
  ttl_seconds: number;
  max_uses: number;
  uses: number;
  reason: string;
  status: string;
  created: number;
  deadline: number;
  not_after?: number;
  decided?: number;
  /** The automatic approval that approved it without a tap; absent when a person did. */
  automatic?: string;
}

export interface Workload {
  id: string;
  ref: string;
  launcher: string;
  launcher_id: string;
  host: string;
  organisation: string;
  project: string;
  label: string;
  proof_key_fingerprint: string;
  status: string;
  created: number;
  ended?: number;
  end_reason?: string;
}

export interface WorkloadView {
  principals: WorkloadPrincipal[];
  grants: WorkloadGrant[];
  workloads: Workload[];
  /** The session is the owner's; otherwise an organisation's approver (no principals then). */
  owner?: boolean;
  /** Project tags on live Vault items, by organisation slug. */
  projects?: Record<string, string[]>;
}

export const WORKLOAD_ACTIONS = ["principal-approve", "principal-deny", "grant-approve", "grant-deny", "automatic-on"] as const;
export type WorkloadAction = (typeof WORKLOAD_ACTIONS)[number];

// ---- the signed records (api.WorkloadPrincipalRecord, api.WorkloadGrantRecord) ----

const PRINCIPAL_KEYS = ["address", "audience", "ceiling", "enrollment", "host", "key", "name", "principal", "role"];
const GRANT_KEYS = ["audience", "enrollment", "grant", "host", "launcher", "launcher_id", "launcher_key", "max_uses", "operation", "org_id", "organisation", "project", "proof_key", "resource", "ttl_seconds", "workload"];
const AUTOMATIC_RECORD_KEYS = ["automatic", "enrollment", "host", "key", "name", "principal"];
const AUTOMATIC_KEYS = ["audiences", "duration_seconds", "max_grants_per_hour", "max_ttl_seconds", "max_uses", "operations", "organisations", "projects", "resources"];
const CEILING_KEYS = ["audiences", "max_ttl_seconds", "max_uses", "operations", "organisations", "projects", "resources"];
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;

/** Go's encoding/json without HTML escaping still escapes U+2028 and U+2029. */
function goJSON(v: unknown): string {
  return JSON.stringify(v).replace(new RegExp(String.fromCharCode(0x2028), "g"), "\\u2028").replace(new RegExp(String.fromCharCode(0x2029), "g"), "\\u2029");
}

function ceilingRecord(c: WorkloadCeiling): Record<string, unknown> {
  return { audiences: c.audiences, max_ttl_seconds: c.max_ttl_seconds, max_uses: c.max_uses, operations: c.operations, organisations: c.organisations, projects: c.projects, resources: c.resources };
}

/** The params a principal's card signs, from what the card shows (keys in Go's order). */
export function principalParams(p: WorkloadPrincipal): string {
  return goJSON({
    address: p.address,
    audience: p.audience ?? "",
    ceiling: p.ceiling ? ceilingRecord(p.ceiling) : null,
    enrollment: p.enrollment,
    host: p.host,
    key: p.key_fingerprint,
    name: p.name,
    principal: p.id,
    role: p.role,
  });
}

/** The params a grant's card signs, from what the card shows. The reason and the label are
 * not signed: free text a host wrote never is. */
export function grantParams(g: WorkloadGrant): string {
  return goJSON({
    audience: g.audience,
    enrollment: g.enrollment,
    grant: g.id,
    host: g.host,
    launcher: g.launcher,
    launcher_id: g.launcher_id,
    launcher_key: g.launcher_key,
    max_uses: g.max_uses,
    operation: g.operation,
    org_id: g.org_id,
    organisation: g.organisation,
    project: g.project,
    proof_key: g.proof_key_fingerprint,
    resource: g.resource,
    ttl_seconds: g.ttl_seconds,
    workload: g.workload,
  });
}

const sortedDistinct = (l: string[]): string[] => [...new Set(l)].sort();

/** The subset in its canonical form: lists sorted and distinct, keys in Go's order. */
export function normalAutomatic(a: WorkloadAutomatic): WorkloadAutomatic {
  return {
    audiences: sortedDistinct(a.audiences),
    duration_seconds: a.duration_seconds,
    max_grants_per_hour: a.max_grants_per_hour,
    max_ttl_seconds: a.max_ttl_seconds,
    max_uses: a.max_uses,
    operations: sortedDistinct(a.operations),
    organisations: sortedDistinct(a.organisations),
    projects: sortedDistinct(a.projects),
    resources: sortedDistinct(a.resources),
  };
}

export type AutomaticLauncher = Pick<WorkloadPrincipal, "id" | "enrollment" | "host" | "key_fingerprint" | "name">;

/** The params automatic-on signs (api.WorkloadAutomaticRecord): the launcher and the subset of
 * its ceiling the owner chose, lists sorted. */
export function automaticParams(p: AutomaticLauncher, a: WorkloadAutomatic): string {
  return goJSON({ automatic: normalAutomatic(a), enrollment: p.enrollment, host: p.host, key: p.key_fingerprint, name: p.name, principal: p.id });
}

function exactKeys(o: unknown, keys: string[], what: string): Record<string, unknown> {
  if (o === null || typeof o !== "object" || Array.isArray(o)) throw Error(`${what} is not an object`);
  const got = Object.keys(o).sort();
  if (got.length !== keys.length || got.some((k, i) => k !== [...keys].sort()[i])) throw Error(`${what} has other fields than this page can show`);
  return o as Record<string, unknown>;
}

function str(o: Record<string, unknown>, k: string, what: string, allowEmpty = false): string {
  const v = o[k];
  if (typeof v !== "string" || (!allowEmpty && v === "")) throw Error(`${what}: ${k} is not a name`);
  return v;
}

function int(o: Record<string, unknown>, k: string, what: string): number {
  const v = o[k];
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v <= 0) throw Error(`${what}: ${k} is not a positive whole number`);
  return v;
}

function strList(o: Record<string, unknown>, k: string, what = "ceiling"): string[] {
  const v = o[k];
  if (!Array.isArray(v) || v.length === 0 || v.some((x) => typeof x !== "string" || x === "")) throw Error(`${what}: ${k} is not a list of names`);
  const sorted = [...v].sort();
  if (sorted.some((x, i) => x !== v[i] || (i > 0 && x === sorted[i - 1]))) throw Error(`${what}: ${k} is not sorted and distinct`);
  return v as string[];
}

export type ParsedWorkload =
  | { kind: "principal"; p: WorkloadPrincipal }
  | { kind: "automatic"; p: AutomaticLauncher; a: WorkloadAutomatic }
  | { kind: "grant"; g: Pick<WorkloadGrant, "id" | "audience" | "enrollment" | "host" | "launcher" | "launcher_id" | "launcher_key" | "max_uses" | "operation" | "org_id" | "organisation" | "project" | "proof_key_fingerprint" | "resource" | "ttl_seconds" | "workload"> };

/** Parses a workload decision's params exactly as canon.validateWorkload checks them: the
 * record its action takes, naming the action's id, in its one encoding. Throws otherwise. */
export function parseWorkloadParams(params: unknown, action: string, id: string): ParsedWorkload {
  if (typeof params !== "string" || params.length > 8192) throw Error("workload params are missing or too long");
  if (!(WORKLOAD_ACTIONS as readonly string[]).includes(action)) throw Error(`unknown workload action ${JSON.stringify(action)}`);
  if (!ULID.test(id)) throw Error("a workload decision names an ID");
  let v: unknown;
  try {
    v = JSON.parse(params);
  } catch {
    throw Error("workload params are not JSON");
  }
  if (action === "automatic-on") {
    const r = "automatic record", w = "automatic subset";
    const o = exactKeys(v, AUTOMATIC_RECORD_KEYS, r);
    const x = exactKeys(o["automatic"], AUTOMATIC_KEYS, w);
    const a: WorkloadAutomatic = {
      audiences: strList(x, "audiences", w), duration_seconds: int(x, "duration_seconds", w), max_grants_per_hour: int(x, "max_grants_per_hour", w), max_ttl_seconds: int(x, "max_ttl_seconds", w),
      max_uses: int(x, "max_uses", w), operations: strList(x, "operations", w), organisations: strList(x, "organisations", w), projects: strList(x, "projects", w), resources: strList(x, "resources", w),
    };
    const p: AutomaticLauncher = { id: str(o, "principal", r), enrollment: str(o, "enrollment", r), host: str(o, "host", r), key_fingerprint: str(o, "key", r), name: str(o, "name", r) };
    if (p.id !== id) throw Error("the record names another launcher");
    if (automaticParams(p, a) !== params) throw Error("workload params are not in canonical form");
    return { kind: "automatic", p, a };
  }
  if (action.startsWith("principal-")) {
    const o = exactKeys(v, PRINCIPAL_KEYS, "principal");
    const role = str(o, "role", "principal");
    const launcher = role === "launcher";
    if (!launcher && role !== "resource") throw Error("unknown principal role");
    let ceiling: WorkloadCeiling | null = null;
    if (launcher) {
      const c = exactKeys(o["ceiling"], CEILING_KEYS, "ceiling");
      ceiling = { audiences: strList(c, "audiences"), max_ttl_seconds: int(c, "max_ttl_seconds", "ceiling"), max_uses: int(c, "max_uses", "ceiling"), operations: strList(c, "operations"), organisations: strList(c, "organisations"), projects: strList(c, "projects"), resources: strList(c, "resources") };
    } else if (o["ceiling"] !== null) throw Error("a resource has no ceiling");
    const audience = str(o, "audience", "principal", launcher);
    if (launcher !== (audience === "")) throw Error("a launcher has no audience, a resource one");
    const p: WorkloadPrincipal = {
      id: str(o, "principal", "principal"), ref: "", role, name: str(o, "name", "principal"), host: str(o, "host", "principal"), enrollment: str(o, "enrollment", "principal"),
      address: str(o, "address", "principal"), key_fingerprint: str(o, "key", "principal"), ceiling, audience, reason: "", status: "", created: 0, expires: 0,
    };
    if (p.id !== id) throw Error("the record names another principal");
    if (principalParams(p) !== params) throw Error("workload params are not in canonical form");
    return { kind: "principal", p };
  }
  const o = exactKeys(v, GRANT_KEYS, "grant");
  const g = {
    id: str(o, "grant", "grant"), audience: str(o, "audience", "grant"), enrollment: str(o, "enrollment", "grant"), host: str(o, "host", "grant"), launcher: str(o, "launcher", "grant"),
    launcher_id: str(o, "launcher_id", "grant"), launcher_key: str(o, "launcher_key", "grant"), max_uses: int(o, "max_uses", "grant"), operation: str(o, "operation", "grant"),
    org_id: str(o, "org_id", "grant"), organisation: str(o, "organisation", "grant"), project: str(o, "project", "grant"), proof_key_fingerprint: str(o, "proof_key", "grant"),
    resource: str(o, "resource", "grant"), ttl_seconds: int(o, "ttl_seconds", "grant"), workload: str(o, "workload", "grant"),
  };
  if (g.id !== id) throw Error("the record names another grant");
  if (grantParams(g as WorkloadGrant) !== params) throw Error("workload params are not in canonical form");
  return { kind: "grant", g };
}

/** The owner's words for a signed workload decision, from its params only. */
export function describeWorkload(params: unknown, action: string, id: string): { headline: string; parts: Array<string | { value: string }>; warnings: string[]; rows: Array<[string, string]> } {
  const d = parseWorkloadParams(params, action, id);
  const approve = action.endsWith("-approve");
  if (d.kind === "automatic") {
    const { p, a } = d;
    const parts: Array<string | { value: string }> = ["Approve, without asking you, grants of launcher ", { value: p.name }, " on ", { value: p.host }, ` inside this subset, for ${duration(a.duration_seconds)}.`];
    const rows: Array<[string, string]> = [
      ["Launcher", `${p.name} (${p.id}, key ${p.key_fingerprint})`],
      ["Host", `${p.host} (enrolment ${p.enrollment})`],
      ["Organisations", a.organisations.join(", ")],
      ["Projects", a.projects.join(", ")],
      ["Audiences", a.audiences.join(", ")],
      ["Resources", a.resources.join(", ")],
      ["Operations", a.operations.join(", ")],
      ["Longest automatic grant", duration(a.max_ttl_seconds)],
      ["Most uses an automatic grant", String(a.max_uses)],
      ["Automatic grants an hour", `at most ${a.max_grants_per_hour}`],
      ["Stays on for", duration(a.duration_seconds)],
    ];
    const warnings = [
      "Within this subset the launcher, not you, decides which of its workloads get a grant: a compromised launcher can use all of it.",
      "Each automatic grant is still audited, announced and listed here, and you can revoke it.",
      "Anything outside this subset, or over the hourly cap, still needs your passkey.",
      "You can turn it off at any time without a passkey.",
    ];
    return { headline: parts.map((x) => (typeof x === "string" ? x : x.value)).join(""), parts, warnings, rows };
  }
  if (d.kind === "principal") {
    const p = d.p;
    const what = p.role === "launcher" ? "workload launcher" : "resource service";
    const parts: Array<string | { value: string }> = [approve ? "Accept " : "Refuse ", { value: p.name }, ` as a ${what} on `, { value: p.host }, "."];
    const rows: Array<[string, string]> = [
      ["Role", p.role],
      ["Name", p.name],
      ["Host", `${p.host} (enrolment ${p.enrollment}, from ${p.address})`],
      ["Key", p.key_fingerprint],
    ];
    const warnings: string[] = [];
    if (p.ceiling) {
      const c = p.ceiling;
      rows.push(["Organisations", c.organisations.join(", ")], ["Projects", c.projects.join(", ")], ["Audiences", c.audiences.join(", ")], ["Resources", c.resources.join(", ")], ["Operations", c.operations.join(", ")],
        ["Longest grant", duration(c.max_ttl_seconds)], ["Most uses a grant", String(c.max_uses)]);
      if (approve) warnings.push("A launcher is trusted to keep each workload's proof key out of the job and to use it for that job only. It can ask for grants within this ceiling; each grant still needs your passkey.");
    } else {
      rows.push(["Audience", p.audience ?? ""]);
      if (approve) warnings.push("A resource service checks proofs for its audience before serving each request. It holds its own credentials; aqmas gives it none.");
    }
    return { headline: parts.map((x) => (typeof x === "string" ? x : x.value)).join(""), parts, warnings, rows };
  }
  const g = d.g;
  const parts: Array<string | { value: string }> = [
    approve ? "Allow workload " : "Refuse workload ", { value: g.workload.slice(-6) }, " of ", { value: g.launcher }, " on ", { value: g.host }, " to ", { value: g.operation }, " ", { value: g.resource }, " at ", { value: g.audience },
    approve ? `, at most ${g.max_uses} time${g.max_uses === 1 ? "" : "s"}, for ${duration(g.ttl_seconds)} from now.` : ".",
  ];
  const rows: Array<[string, string]> = [
    ["Workload", g.workload],
    ["Launcher", `${g.launcher} (${g.launcher_id}, key ${g.launcher_key})`],
    ["Host", `${g.host} (enrolment ${g.enrollment})`],
    ["Organisation", `${g.organisation} (${g.org_id})`],
    ["Project", g.project],
    ["Audience", g.audience],
    ["Resource", g.resource],
    ["Operation", g.operation],
    ["Uses", String(g.max_uses)],
    ["Expires", `${duration(g.ttl_seconds)} after approval`],
    ["Proof key", g.proof_key_fingerprint],
  ];
  const warnings = approve ? ["Only requests signed with this workload's proof key count; no other workload, run or host grant can use this grant. Revoking it stops the next request, not one the resource already accepted."] : [];
  return { headline: parts.map((x) => (typeof x === "string" ? x : x.value)).join(""), parts, warnings, rows };
}
