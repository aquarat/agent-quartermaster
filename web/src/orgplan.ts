// The signed plans of organisation requests (docs/API.md "Organisation requests"), without the
// DOM: parsed and checked as canon.validateOrgRequest checks them, and described in the
// owner's words from the signed fields only.
import { orgRequestRows, orgRequestSettingsRows } from "./migration";
import { duration } from "./format";
import { decode, encode } from "./b64url";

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
/** The scope key created in the same tap (0.15.0): the wrapping passkey, the PRF input and the
 * scope's public key, chosen by the broker before the plan is signed. Raw base64url. */
export type OrgScopeKey = { credential_id: string; salt: string; public: string };
export type CreatePlan = { owner_id: string; request: OrgRequestRecord; organisation: Node; new_policy: Policy; result_revision: number; host: Host; admission_generation: number; auto_access: unknown[]; scope_key?: OrgScopeKey };

/** Canonical unpadded base64url of min..max bytes; the bytes, or null. */
function rawB64(s: unknown, min: number, max: number): Uint8Array | null {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) return null;
  try {
    const b = new Uint8Array(decode(s));
    return encode(b) === s && b.length >= min && b.length <= max ? b : null;
  } catch {
    return null;
  }
}
/** A scope key binding as aqmasd checks it. */
export function validScopeKey(k: OrgScopeKey): boolean {
  const pub = rawB64(k.public, 65, 65);
  return !!rawB64(k.credential_id, 1, 1023) && !!rawB64(k.salt, 32, 32) && !!pub && pub[0] === 4;
}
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
  if (!canonicalSwitches(pol)) throw Error("noncanonical organisation request policy");
  if (p.scope_key && !validScopeKey(p.scope_key)) throw Error("invalid organisation scope key binding");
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
    p.scope_key
      ? "This tap also creates the organisation's encryption key, wrapped for this passkey and to the recovery key. One more tap right after (Test) lets values be stored in it."
      : "The new organisation has no encryption key yet: nothing can be stored in it until you create one.",
  ];
  return { headline: `Create the organisation ${p.organisation.title} (${p.organisation.slug}) and admit ${p.host.name}.`, warnings, rows };
}

/** A switch is encoded only while it is on (as aqmasd encodes it). */
function canonicalSwitches(p: Policy): boolean {
  return !((Object.hasOwn(p, "discovery") && p.discovery !== true) || (Object.hasOwn(p, "deny_get") && p.deny_get !== true));
}

function validPolicy(p: Policy): boolean {
  return p.default_seconds > 0 && p.default_seconds <= p.soft_cap_seconds && p.soft_cap_seconds <= 315360000 && p.standing_default_seconds >= 0 && p.standing_default_seconds <= p.standing_soft_cap_seconds && p.standing_soft_cap_seconds <= 315360000 && canonicalSwitches(p);
}

/** The broker-wide settings of organisation requests (api.OrgRequestSettings). */
export type OrgRequestSettings = { hosts_see_org_names: boolean; default_policy?: Policy };
export type SettingsPlan = { owner_id: string; old: OrgRequestSettings; new: OrgRequestSettings; result_revision: number };
export const ORG_REQUEST_SETTINGS_ID = "org-requests";

/** Parses an org_request_settings plan as the broker checks it; throws on anything else. */
export function parseOrgRequestSettingsPlan(text: string, id: string): { plan: SettingsPlan; rows: Array<[string, string]> } {
  if (new TextEncoder().encode(text).length > 8192) throw Error("oversize organisation request settings");
  const rows = orgRequestSettingsRows(text);
  const p = JSON.parse(text) as SettingsPlan;
  if (id !== ORG_REQUEST_SETTINGS_ID || !HEX32.test(p.owner_id) || !Number.isSafeInteger(p.result_revision) || p.result_revision < 1) throw Error("invalid organisation request settings binding");
  for (const s of [p.old, p.new]) if (s.default_policy && !validPolicy(s.default_policy)) throw Error("invalid default policy");
  return { plan: p, rows };
}

function policyWords(p: Policy | undefined): string {
  if (!p) return "none: the card starts from the defaults of Create organisation";
  return `grants ${duration(p.default_seconds)} by default, at most ${duration(p.soft_cap_seconds)}${p.indefinite ? ", “until revoked” offered" : ""}; auto-approval ${duration(p.standing_default_seconds)} by default, at most ${duration(p.standing_soft_cap_seconds)}${p.standing_indefinite ? ", “until revoked” offered" : ""}; listing ${p.discovery ? "ON" : "off"}; aqmas get ${p.deny_get ? "OFF" : "allowed"}`;
}

/** The confirmation of a settings replacement, from the signed plan only. */
export function describeOrgRequestSettings(text: string, id: string): { headline: string; warnings: string[]; rows: Array<[string, string]> } {
  const { plan, rows } = parseOrgRequestSettingsPlan(text, id);
  const warnings: string[] = [];
  if (plan.old.hosts_see_org_names !== plan.new.hosts_see_org_names)
    warnings.push(
      plan.new.hosts_see_org_names
        ? "Organisation names ON: every enrolled host, admitted anywhere or not, can list the name and title of every organisation that is not archived (aqmas org ls). Nothing else about an organisation it is not admitted to is shown."
        : "Organisation names OFF: a host lists only the organisations it is admitted to.",
    );
  if (JSON.stringify(plan.old.default_policy ?? null) !== JSON.stringify(plan.new.default_policy ?? null))
    warnings.push(`Policy that the card of a proposed organisation starts from: ${policyWords(plan.new.default_policy)} (was: ${policyWords(plan.old.default_policy)}). What you sign on each card is the policy on that card.`);
  return { headline: `Organisation requests: replace the settings (revision ${plan.result_revision}).`, warnings, rows };
}
