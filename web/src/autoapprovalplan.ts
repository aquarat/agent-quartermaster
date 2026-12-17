// Policy automatic approvals lapse (issue #23 follow-up, decision 261217-120000-01), without the
// DOM: the server's answer (GET /api/ui/auto-approvals), the record the passkey signs to renew
// one (canon object "auto_approval", action "renew", key "params") and its check and
// description, built from the signed fields only.
import { duration } from "./format";

/** One setting in a signed policy that approves without asking: a Cloudflare scope marked
 * automatic, or an exec template whose approval is automatic (internal/api/standing.go). */
export interface AutoApproval {
  /** 32 hex digits: SHA-256 of its kind and key. */
  id: string;
  kind: "cloudflare" | "exec";
  key: string;
  org_id: string;
  /** The organisation's slug. */
  organisation: string;
  /** e.g. "cf.read on client-a/cloudflare/main" or "exec template uptime". */
  what: string;
  /** When its time limit started (ms; 0 when it has none yet). */
  armed_at: number;
  /** "upgrade", "policy", "renew" or "turned-on". */
  armed_by: string;
  /** When it lapses (ms; 0 when it has no time limit yet). */
  expires_at: number;
  /** It approves now: not lapsed, not turned off. */
  live: boolean;
  /** The owner turned it off. */
  off: boolean;
}

export interface AutoApprovalView {
  items: AutoApproval[];
  /** How long a renewal keeps a setting on. */
  seconds: number;
}

/** What the owner signs to renew a setting: its kind, key, organisation, words, and for how long. */
export interface AutoApprovalRecord {
  kind: string;
  key: string;
  org_id: string;
  organisation: string;
  what: string;
  seconds: number;
}

const RECORD_KEYS = ["kind", "key", "org_id", "organisation", "what", "seconds"];
const ID = /^[0-9a-f]{32}$/;
export const AUTO_APPROVAL_ACTIONS = ["renew"] as const;

/** Go's encoding/json with HTML escaping off (canon marshalCompact): what JSON.stringify gives,
 * with U+2028 and U+2029 escaped. */
function goJSON(v: unknown): string {
  return JSON.stringify(v).replace(new RegExp(String.fromCharCode(0x2028), "g"), "\\u2028").replace(new RegExp(String.fromCharCode(0x2029), "g"), "\\u2029");
}

/** The params a renewal of `a` signs, in the Go struct's field order. */
export function autoApprovalParams(a: Pick<AutoApprovalRecord, "kind" | "key" | "org_id" | "organisation" | "what">, seconds: number): string {
  return goJSON({ kind: a.kind, key: a.key, org_id: a.org_id, organisation: a.organisation, what: a.what, seconds });
}

/** Checks a renewal's params: exactly the record's fields, a known kind, a positive number of
 * seconds, in canonical form. */
export function parseAutoApprovalParams(params: unknown, action: string, id: string): AutoApprovalRecord {
  if (typeof params !== "string" || params.length > 2048) throw Error("automatic approval params are missing or too long");
  if (!(AUTO_APPROVAL_ACTIONS as readonly string[]).includes(action)) throw Error(`unknown automatic approval action ${JSON.stringify(action)}`);
  if (!ID.test(id)) throw Error("an automatic approval renewal names an ID");
  let v: unknown;
  try {
    v = JSON.parse(params);
  } catch {
    throw Error("automatic approval params are not JSON");
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw Error("the automatic approval record is not an object");
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o);
  if (keys.length !== RECORD_KEYS.length || keys.some((k, i) => k !== RECORD_KEYS[i])) throw Error("the automatic approval record has other fields than this page can show");
  for (const k of ["kind", "key", "org_id", "organisation", "what"]) if (typeof o[k] !== "string" || !o[k]) throw Error(`the automatic approval record has no ${k}`);
  if (o["kind"] !== "cloudflare" && o["kind"] !== "exec") throw Error("the automatic approval record is of a kind this page does not know");
  const seconds = o["seconds"];
  if (typeof seconds !== "number" || !Number.isSafeInteger(seconds) || seconds <= 0) throw Error("the automatic approval record has no positive seconds");
  const r = o as unknown as AutoApprovalRecord;
  if (autoApprovalParams(r, r.seconds) !== params) throw Error("the automatic approval record is not in canonical form");
  return r;
}

/** The words of a renewal, from the signed fields only. */
export function describeAutoApproval(params: unknown, action: string, id: string): { headline: string; parts: Array<string | { value: string }>; warnings: string[]; rows: Array<[string, string]> } {
  const r = parseAutoApprovalParams(params, action, id);
  const parts: Array<string | { value: string }> = ["Keep approving without asking you: ", { value: r.what }, " in ", { value: r.organisation }, `, for ${duration(r.seconds)} from now.`];
  return {
    headline: parts.map((p) => (typeof p === "string" ? p : p.value)).join(""),
    parts,
    warnings: [`Matching requests are approved without asking you for ${duration(r.seconds)}; then they ask you again unless you renew it.`],
    rows: [
      ["Setting", r.what],
      ["Kind", r.kind === "cloudflare" ? "Cloudflare scope marked automatic" : "Command template approved automatically"],
      ["Key", r.key],
      ["Organisation", `${r.organisation} (${r.org_id})`],
      ["Stays on for", duration(r.seconds)],
      ["Setting ID", id],
    ],
  };
}
