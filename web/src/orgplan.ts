// The signed plans of organisation requests (docs/API.md "Organisation requests"), without the
// DOM: parsed and checked as canon.validateOrgRequest checks them, and described in the
// owner's words from the signed fields only.
import { orgRequestRows } from "./migration";
import { duration } from "./format";

const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const TITLE = /^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/;
const HEX32 = /^[0-9a-f]{32}$/;

export type OrgRequestRecord = { id: string; ref: string; host: string; address: string; slug: string; title: string; create: boolean };
type Node = { id: string; slug: string; title: string; revision: number };
type Policy = {
  default_seconds: number;
  soft_cap_seconds: number;
  indefinite: boolean;
  standing_default_seconds: number;
  standing_soft_cap_seconds: number;
  standing_indefinite: boolean;
  discovery?: boolean;
  deny_get?: boolean;
};
type Host = { row_id: number; enrollment: string; name: string; fingerprint: string; class: string; active: boolean; generation: number };
export type CreatePlan = { owner_id: string; request: OrgRequestRecord; organisation: Node; new_policy: Policy; result_revision: number; host: Host; admission_generation: number; auto_access: unknown[] };
export type DenyPlan = { owner_id: string; request: OrgRequestRecord };

function validRecord(r: OrgRequestRecord, id: string): boolean {
  const title = r.create ? TITLE.test(r.title) && r.title.trim() === r.title : r.title === "";
  return r.id === id && ULID.test(r.id) && r.ref === r.id.slice(-6) && SLUG.test(r.host) && r.address !== "" && SLUG.test(r.slug) && title;
}

/** Parses an org_request plan exactly as the broker checks it; throws on anything else. */
export function parseOrgRequestPlan(text: string, action: string, id: string): { plan: CreatePlan | DenyPlan; rows: Array<[string, string]> } {
  if (new TextEncoder().encode(text).length > 16384) throw Error("oversize organisation request plan");
  const rows = orgRequestRows(text, action);
  const p = JSON.parse(text) as CreatePlan;
  if (!HEX32.test(p.owner_id) || !validRecord(p.request, id)) throw Error("invalid organisation request binding");
  if (action === "deny") return { plan: p as DenyPlan, rows };
  const o = p.organisation, h = p.host, pol = p.new_policy;
  if (!HEX32.test(o.id) || o.slug !== p.request.slug || o.revision !== 0 || !TITLE.test(o.title) || o.title.trim() !== o.title || p.result_revision !== 1)
    throw Error("invalid organisation request binding");
  if (h.row_id <= 0 || !h.enrollment || h.name !== p.request.host || !h.fingerprint || !["agent", "owner-device"].includes(h.class) || h.active || h.generation !== 0 || p.admission_generation !== 1 || !Array.isArray(p.auto_access) || p.auto_access.length !== 0)
    throw Error("invalid organisation request admission");
  if (pol.default_seconds <= 0 || pol.default_seconds > pol.soft_cap_seconds || pol.soft_cap_seconds > 315360000 || pol.standing_default_seconds < 0 || pol.standing_default_seconds > pol.standing_soft_cap_seconds || pol.standing_soft_cap_seconds > 315360000)
    throw Error("invalid organisation request policy");
  // A switch is encoded only while it is on (as aqmasd encodes it).
  if ((Object.hasOwn(pol, "discovery") && pol.discovery !== true) || (Object.hasOwn(pol, "deny_get") && pol.deny_get !== true)) throw Error("noncanonical organisation request policy");
  return { plan: p, rows };
}

/** The confirmation, from the signed plan only. */
export function describeOrgRequest(text: string, action: string, id: string): { headline: string; warnings: string[]; rows: Array<[string, string]> } {
  const { plan, rows } = parseOrgRequestPlan(text, action, id);
  const r = plan.request;
  if (action === "deny") {
    const headline = r.create ? `Deny ${r.host}'s proposal of a new organisation ${r.slug}.` : `Deny ${r.host}'s request to join ${r.slug}.`;
    return { headline, warnings: [`${r.host} is told it was denied, which tells it nothing about whether ${r.slug} exists.`], rows };
  }
  const p = plan as CreatePlan;
  const pol = p.new_policy;
  const warnings = [
    `${p.host.name} (${p.host.class === "owner-device" ? "owner device" : "agent"}) is admitted at once: it may ask for everything this organisation will hold. Nothing is granted without asking.`,
    `Grants default to ${duration(pol.default_seconds)}, at most ${duration(pol.soft_cap_seconds)}${pol.indefinite ? ", “until revoked” offered" : ""}.`,
    pol.discovery ? "Listing ON: every host admitted to this organisation can list the names of its items, their key names and its SSH targets. Values are never listed." : "Listing off: admitted hosts have to be told each path.",
    pol.deny_get ? "aqmas get OFF: this organisation's secrets are only delivered into a command's environment (aqmas run)." : "aqmas get allowed: a host may ask for a secret's value itself; each request still needs your approval.",
    "The new organisation has no encryption key yet: nothing can be stored in it until you create one.",
  ];
  return { headline: `Create the organisation ${p.organisation.title} (${p.organisation.slug}) and admit ${p.host.name}.`, warnings, rows };
}
