// aqmas's own data tree (docs/TREE.md), without the DOM: the server's answers, the records the
// passkey signs (canon object "tree", key "params") and their checks and descriptions, built
// from the signed fields only.
import { duration } from "./format";

// ---- the server's answers (internal/api/tree.go) ----

export interface TreeChange {
  action: string; // one of TREE_WRITE_ACTIONS
  new: unknown;
  /** null only for an action that creates something (TREE_CREATES). */
  old: unknown;
  path: string;
  revision: number;
}

export interface TreeRequest {
  id: string;
  ref: string;
  kind: string; // read | write
  status: string;
  host: string;
  enrollment: string;
  address: string;
  reason: string;
  created: number;
  expires: number;
  decided?: number;
  path?: string;
  ttl_seconds?: number;
  grant_seconds?: number;
  until?: number;
  standing_until?: number;
  rule?: string;
  /** The "don't ask again" rule waits for a tap after a restart or Close all. */
  rule_paused?: boolean;
  writes?: TreeChange[];
  note?: string;
}

export interface TreeView {
  pending: TreeRequest[];
  live: TreeRequest[];
  max_rule_seconds: number;
}

export const TREE_ACTIONS = ["read-approve", "read-deny", "write-approve", "write-deny"] as const;
export type TreeAction = (typeof TREE_ACTIONS)[number];

/** The canonical actions a write maps to (canon.TreeAction*), with what applying one does. */
export const TREE_WRITE_ACTIONS: Record<string, string> = {
  "fleet:off": "Turns automatic fleet CLI upgrades off for every host.",
  "org_policy:replace": "Replaces the organisation's policy: this ENDS ITS LIVE GRANTS AND \"DON'T ASK AGAIN\" RULES, also the ones that would still fit.",
  "vault:policy": "Turns the organisation's Reveal off: your browser can no longer show its stored values (agents never could).",
  "vault:standing-cap": "Lowers the item's longest \"don't ask again\": the item's live \"DON'T ASK AGAIN\" RULES END.",
  "vault:ssh-key-handout": "Stops the SSH key's private key from being handed out to hosts.",
  "vault:github-bounds": "Narrows the GitHub item's bounds: a new revision, which ENDS THE ITEM'S GRANTS, \"DON'T ASK AGAIN\" RULES AND PENDING REQUESTS.",
  "vault:forgejo-bounds": "Narrows the Forgejo item's bounds: a new revision, which ENDS THE ITEM'S GRANTS, \"DON'T ASK AGAIN\" RULES AND PENDING REQUESTS.",
  "window-policy:replace": "Replaces the organisation's approval window settings: windows off, or shorter.",
  "grant:revoke": "Revokes the host's grant now, and the \"don't ask again\" rule that came with it. An SSH certificate already issued stays valid until it expires.",
  "standing:revoke": "Ends the host's \"don't ask again\" rule now.",
  "workload_grant:revoke": "Revokes the workload's grant now.",
  "workload:end": "Ends the workload now, and its grants.",
  "workload_principal:revoke": "Revokes the workload principal: a launcher's workloads and their grants end, and it can start no more.",
  "seal-control:close-all": "CLOSES EVERY OPEN BUCKET now: every later approval needs your tap again, and every \"don't ask again\" rule waits for one.",
  "service:create": "Creates an empty application service with this name as its title.",
  "credential_set:create": "Creates an empty env set with this name as its title: it holds nothing until you commit values in the Vault.",
};

/** The actions that create something: their old value is null (nothing there yet). */
export const TREE_CREATES = ["service:create", "credential_set:create"];

/** The only value a creation at path may write (canon.TreeCreateTitle): the new item's name,
 * the path's segment before "title", as JSON. An item made through the tree is titled with
 * its name (owner, 2026-12-17). */
export function createTitle(path: string): string {
  const segs = path.split("/");
  return JSON.stringify(segs[segs.length - 2] ?? "");
}

/** A change's old value as the card shows it: "nothing yet" for what a write creates. */
export function oldText(c: TreeChange): string {
  return c.old === null ? "nothing yet" : (valueText(c.old) ?? "?");
}

const READ_KEYS = ["address", "enrollment", "host", "path", "request", "standing_seconds", "ttl_seconds"];
const WRITE_KEYS = ["address", "enrollment", "host", "request", "writes"];
const CHANGE_KEYS = ["action", "new", "old", "path", "revision"];
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const ROOTS = ["approvals", "audit", "catalogue", "fleet", "hosts", "seal"];
const VALUE = /^(true|false|-?(0|[1-9][0-9]{0,17})|"[a-z][a-z0-9-]{0,31}")$/;
const MAX_READ = 86400;
/** The most a read rule can be ([ttl] rule_max_hours at its highest; api.TreeMaxRuleSeconds). */
const MAX_RULE = 720 * 3600;

/** Go's encoding/json without HTML escaping still escapes U+2028 and U+2029. */
function goJSON(v: unknown): string {
  return JSON.stringify(v).replace(new RegExp(String.fromCharCode(0x2028), "g"), "\\u2028").replace(new RegExp(String.fromCharCode(0x2029), "g"), "\\u2029");
}

/** A tree path in canonical form (treepath.Parse). */
export function validPath(p: unknown): p is string {
  if (typeof p !== "string" || p === "" || p.length > 256) return false;
  const segs = p.split("/");
  return segs.length <= 10 && ROOTS.includes(segs[0]!) && segs.every((s) => SEGMENT.test(s));
}

/** A written value's one canonical JSON spelling (treepath.Value), or null. */
export function valueText(v: unknown): string | null {
  const t = JSON.stringify(v);
  return typeof t === "string" && VALUE.test(t) && t !== "-0" ? t : null;
}

/** The params a read card signs, from what the card shows and the owner's choice. The reason
 * is not signed: free text a host wrote never is. */
export function readParams(r: TreeRequest, ttl: number, standing: number): string {
  return goJSON({ address: r.address, enrollment: r.enrollment, host: r.host, path: r.path, request: r.id, standing_seconds: standing, ttl_seconds: ttl });
}

function changeRecord(c: TreeChange): Record<string, unknown> {
  return { action: c.action, new: c.new, old: c.old, path: c.path, revision: c.revision };
}

/** The params a write card signs: every change as the card shows it. */
export function writeParams(r: TreeRequest): string {
  return goJSON({ address: r.address, enrollment: r.enrollment, host: r.host, request: r.id, writes: (r.writes ?? []).map(changeRecord) });
}

function exactKeys(o: unknown, keys: string[], what: string): Record<string, unknown> {
  if (o === null || typeof o !== "object" || Array.isArray(o)) throw Error(`${what} is not an object`);
  const got = Object.keys(o).sort();
  if (got.length !== keys.length || got.some((k, i) => k !== keys[i])) throw Error(`${what} has other fields than this page can show`);
  return o as Record<string, unknown>;
}

function str(o: Record<string, unknown>, k: string, what: string): string {
  const v = o[k];
  if (typeof v !== "string" || v === "") throw Error(`${what}: ${k} is not a name`);
  return v;
}

function whole(o: Record<string, unknown>, k: string, what: string, min: number, max: number): number {
  const v = o[k];
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max) throw Error(`${what}: ${k} is out of range`);
  return v;
}

export type ParsedTree =
  | { kind: "read"; host: string; enrollment: string; address: string; path: string; ttl: number; standing: number }
  | { kind: "write"; host: string; enrollment: string; address: string; writes: TreeChange[] };

/** Parses a tree decision's params exactly as canon.validateTree checks them. Throws otherwise. */
export function parseTreeParams(params: unknown, action: string, id: string): ParsedTree {
  if (typeof params !== "string" || params.length > 16384) throw Error("tree params are missing or too long");
  if (!(TREE_ACTIONS as readonly string[]).includes(action)) throw Error(`unknown tree action ${JSON.stringify(action)}`);
  if (!ULID.test(id)) throw Error("a tree decision names a request ID");
  let v: unknown;
  try {
    v = JSON.parse(params);
  } catch {
    throw Error("tree params are not JSON");
  }
  if (action.startsWith("read-")) {
    const o = exactKeys(v, READ_KEYS, "read");
    const r = {
      kind: "read" as const, host: str(o, "host", "read"), enrollment: str(o, "enrollment", "read"), address: str(o, "address", "read"), path: str(o, "path", "read"),
      ttl: whole(o, "ttl_seconds", "read", 1, MAX_READ), standing: whole(o, "standing_seconds", "read", 0, MAX_RULE),
    };
    if (!validPath(r.path)) throw Error("read: the path is not in canonical form");
    if (str(o, "request", "read") !== id) throw Error("the record names another request");
    if (action === "read-deny" && r.standing !== 0) throw Error("a refusal adds no \"don't ask again\"");
    const back = readParams({ id, host: r.host, enrollment: r.enrollment, address: r.address, path: r.path } as TreeRequest, r.ttl, r.standing);
    if (back !== params) throw Error("tree params are not in canonical form");
    return r;
  }
  const o = exactKeys(v, WRITE_KEYS, "write");
  const list = o["writes"];
  if (!Array.isArray(list) || list.length < 1 || list.length > 16) throw Error("write: 1 to 16 changes");
  const seen = new Set<string>();
  const approve = action === "write-approve";
  const writes = list.map((x): TreeChange => {
    const c = exactKeys(x, CHANGE_KEYS, "change");
    const path = str(c, "path", "change");
    const action = str(c, "action", "change");
    if (!validPath(path) || seen.has(path)) throw Error("change: a path is invalid or repeated");
    seen.add(path);
    if (!Object.hasOwn(TREE_WRITE_ACTIONS, action)) throw Error(`change: unknown action ${JSON.stringify(action)}`);
    const creates = TREE_CREATES.includes(action);
    const o2 = creates && c["old"] === null ? "null" : valueText(c["old"]), n2 = valueText(c["new"]);
    if (o2 === null || n2 === null || o2 === n2) throw Error(`change ${path}: old and new must be different plain values`);
    if ((o2 === "null") !== creates) throw Error(`change ${path}: only a creation replaces nothing`);
    // An approval creates nothing titled other than its name (canon.TreeCreateTitle); a
    // refusal of a batch proposed before that rule stays possible.
    if (creates && approve && n2 !== createTitle(path)) throw Error(`change ${path}: a new item's title is its name, ${createTitle(path)}`);
    return { action, new: c["new"], old: c["old"], path, revision: whole(c, "revision", "change", 0, Number.MAX_SAFE_INTEGER) };
  });
  const r = { kind: "write" as const, host: str(o, "host", "write"), enrollment: str(o, "enrollment", "write"), address: str(o, "address", "write"), writes };
  if (str(o, "request", "write") !== id) throw Error("the record names another request");
  if (writeParams({ id, host: r.host, enrollment: r.enrollment, address: r.address, writes } as TreeRequest) !== params) throw Error("tree params are not in canonical form");
  return r;
}

/** The owner's words for a signed tree decision, from its params only. */
export function describeTree(params: unknown, action: string, id: string): { headline: string; parts: Array<string | { value: string }>; warnings: string[]; rows: Array<[string, string]> } {
  const d = parseTreeParams(params, action, id);
  const approve = action.endsWith("-approve");
  if (d.kind === "read") {
    const parts: Array<string | { value: string }> = [approve ? "Let " : "Refuse ", { value: d.host }, approve ? " read " : " reading ", { value: d.path }, approve ? ` and everything below it for ${duration(d.ttl)}.` : "."];
    const rows: Array<[string, string]> = [
      ["Host", `${d.host} (enrolment ${d.enrollment}, from ${d.address})`],
      ["Branch", d.path],
    ];
    const warnings: string[] = [];
    if (approve) {
      rows.push(["Grant", duration(d.ttl)], ["Don't ask again", d.standing > 0 ? duration(d.standing) : "no"]);
      warnings.push("Reads stop at the organisation boundary and never include secrets. Titles, reasons and audit details in the branch become readable to this host's agents.");
      if (d.standing > 0) warnings.push(`For ${duration(d.standing)}, this host may read ${d.path} (or anything below it) again from the same address, for up to ${duration(d.ttl)} at a time, without asking you.`);
    }
    return { headline: parts.map((x) => (typeof x === "string" ? x : x.value)).join(""), parts, warnings, rows };
  }
  const n = d.writes.length;
  const parts: Array<string | { value: string }> = [approve ? "Apply " : "Refuse ", `${n} change${n === 1 ? "" : "s"} proposed by `, { value: d.host }, approve ? ", all or none." : "."];
  const rows: Array<[string, string]> = [["Host", `${d.host} (enrolment ${d.enrollment}, from ${d.address})`]];
  for (const c of d.writes) rows.push([c.path, `${c.old === null ? "null" : valueText(c.old)} → ${valueText(c.new)} (revision ${c.revision}, ${c.action})`]);
  const warnings: string[] = [];
  if (approve) {
    for (const a of new Set(d.writes.map((c) => c.action))) warnings.push(TREE_WRITE_ACTIONS[a]!);
    warnings.push("If any value is no longer the old value shown here when you tap, nothing is applied.");
  }
  return { headline: parts.map((x) => (typeof x === "string" ? x : x.value)).join(""), parts, warnings, rows };
}
