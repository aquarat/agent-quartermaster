// Linear items and grant requests (docs/LINEAR.md): the browser half. No DOM here. The owner's
// personal API key leaves this module only as HPKE ciphertext (Vault transport encryption,
// purpose "linear-key"); every action builds the complete metadata it expects from what the
// owner chose and what `state` showed (internal/server/linear_vault.go reviewLinear is the
// source of each field), and refuses a canonical that differs by one byte.
import { type Api } from "./api";
import { type Access, type Bounds, type Team, CAPABILITIES, HIGH_RISK_MAX_SECONDS, LEVELS, MIN_TTL_SECONDS, accessHighRisk, accessProblem, boundsProblem, boundsRecord, isHighRisk, levelRank, sortedSet } from "./linaccess";
import { type SealView } from "./sealPanel";
import type { LinCheck, LinItemView, LinKeyStatus, LinOwnerRequest, LinRecheck } from "./types";
import { review, targetFields, upload, type VaultSet } from "./vault";
import { type Authenticator } from "./webauthn";

const utf8 = new TextEncoder();
const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
const isStrings = (x: unknown): x is string[] => Array.isArray(x) && x.every((s) => typeof s === "string");

/** What the owner chose on a grant card. */
export interface LinChoice {
  level: string;
  caps: string[];
  ttl_seconds: number;
  standing_seconds: number;
}
export type LinDecision = "linear-approve" | "linear-deny" | "linear-revoke" | "linear-standing-revoke";

/** "Don't ask again" lengths a card offers, up to the item's limit. */
export const STANDING_CHOICES = [3600, 21600, 86400] as const;

// ---- the item ----

/** The item's Linear part, or a refusal: every action on an item needs it. */
export function itemOf(set: VaultSet): LinItemView {
  if (set.kind !== "linear") throw Error("Not a Linear item");
  if (!set.linear) throw Error("This server did not describe the Linear item; reload");
  return set.linear;
}

/** The key the owner pasted: one line of printable ASCII, not an OAuth token (as the broker
 * refuses otherwise). */
export function keyProblem(raw: string): string | null {
  const t = raw.trim();
  if (!t) return "Paste the key";
  if (/\s/.test(t)) return "A key is one word: no spaces or line breaks";
  if (t.length > 255 || !/^[!-~]+$/.test(t)) return "A key is one line of printable ASCII";
  if (t.startsWith("lin_oauth_")) return "This is an OAuth access token; aqmas holds a personal API key (lin_api_…)";
  return null;
}

/** A warning about a key's shape (not a refusal): Linear's personal keys start with lin_api_. */
export function keyWarning(raw: string): string | null {
  const t = raw.trim();
  return t && !keyProblem(t) && !t.startsWith("lin_api_") ? "This does not look like a Linear personal API key (they start with lin_api_)" : null;
}

const ID_RE = /^[0-9A-Za-z-]{1,64}$/;
const TEAM_KEY_RE = /^[A-Za-z0-9_]{1,20}$/;
const URL_KEY_RE = /^[a-z0-9-]{1,64}$/;
/** A name Linear gave, as the broker accepts it: one line, printable, at most 200 characters. */
const nameOK = (s: unknown): s is string => typeof s === "string" && s.trim() === s && s.length > 0 && [...s].length <= 200 && !/[\p{Cc}]/u.test(s);

/** The teams of an answer, checked as the broker checks them: valid, sorted by key. */
export function teamsOf(x: unknown): Team[] {
  if (!Array.isArray(x)) throw Error("Invalid teams from the server");
  const out = x.map((t) => {
    const r = t as Team;
    if (!r || typeof r !== "object" || typeof r.id !== "string" || !ID_RE.test(r.id) || typeof r.key !== "string" || !TEAM_KEY_RE.test(r.key) || !nameOK(r.name)) throw Error("Invalid team from the server");
    return { id: r.id, key: r.key, name: r.name };
  });
  for (let i = 1; i < out.length; i++) if (out[i - 1]!.key > out[i]!.key) throw Error("Teams from the server are not sorted");
  return out;
}

/** "ENG (Engineering), OPS (Operations)". */
export const teamsText = (t: readonly Team[]): string => (t.length ? t.map((x) => `${x.key} (${x.name})`).join(", ") : "no team");

/** The team keys in `now` but not in `was` (added) and in `was` but not in `now` (gone). */
export function teamDiff(was: readonly Team[], now: readonly Team[]): { added: string[]; gone: string[] } {
  const has = (l: readonly Team[], t: Team) => l.some((x) => x.id === t.id && x.key === t.key);
  return { added: now.filter((t) => !has(was, t)).map((t) => t.key), gone: was.filter((t) => !has(now, t)).map((t) => t.key) };
}

/** The key this page sealed, and what Linear said about it. The attempt is spent by the create
 * or key tap that names it. */
export interface SealedKey {
  setId: string;
  attempt_id: string;
  recipient: string;
  check: LinCheck;
}

/** Seal the pasted key to a fresh broker key and ask Linear (through the broker) who it is. The
 * key string is not kept: the plaintext buffer is zeroed after sealing. */
export async function linearCheck(api: Api, v: SealView, setId: string, key: string): Promise<SealedKey> {
  if (!/^[0-9a-f]{32}$/.test(setId)) throw Error("Invalid set ID");
  const p = keyProblem(key);
  if (p) throw Error(p);
  const { sent, recipient } = await upload(api, v, "linear-key", setId, utf8.encode(JSON.stringify({ key: key.trim() })));
  const c = await api.linearPost!<LinCheck>("check", { set_id: setId, ...sent });
  if (!c || typeof c.viewer_id !== "string" || !ID_RE.test(c.viewer_id) || !nameOK(c.viewer_name) || typeof c.admin !== "boolean") throw Error("Invalid answer from the server");
  if (!nameOK(c.workspace) || typeof c.workspace_id !== "string" || !ID_RE.test(c.workspace_id) || typeof c.workspace_key !== "string" || !URL_KEY_RE.test(c.workspace_key)) throw Error("Invalid workspace from the server");
  if (typeof c.digest !== "string" || !/^[0-9a-f]{16}$/.test(c.digest)) throw Error("Invalid key digest from the server");
  const check: LinCheck = { viewer_id: c.viewer_id, viewer_name: c.viewer_name, admin: c.admin, workspace: c.workspace, workspace_id: c.workspace_id, workspace_key: c.workspace_key, teams: teamsOf(c.teams), digest: c.digest, warnings: isStrings(c.warnings) ? [...c.warnings] : [] };
  return { setId, attempt_id: sent.attempt_id, recipient, check };
}

const STATUSES: readonly string[] = ["ok", "refused", "other_user", "other_workspace", "linear_error", "unreachable"];
/** Only these say the key itself is bad; Linear being away or failing says nothing about it. */
export const KEY_BAD: readonly LinKeyStatus[] = ["refused", "other_user", "other_workspace"];

/** "Check again": no tap, nothing signed changes; the item's bucket must be open (else 423). */
export async function linearRecheck(api: Api, set: VaultSet): Promise<LinRecheck> {
  itemOf(set);
  const r = await api.linearPost!<LinRecheck>("recheck", { set_id: set.set_id });
  if (!r || r.set_id !== set.set_id || typeof r.ok !== "boolean" || typeof r.checked_at !== "number" || !STATUSES.includes(r.status) || !isStrings(r.problems) || r.ok !== (r.status === "ok")) throw Error("Invalid answer from the server");
  return { set_id: r.set_id, checked_at: r.checked_at, ok: r.ok, status: r.status, problems: [...r.problems], teams: r.ok ? teamsOf(r.teams ?? []) : [] };
}

export interface ItemParent {
  org_id: string;
  org_slug: string;
  org_title: string;
  service_id: string;
  service_slug: string;
  service_title: string;
}
export interface LinearCreated {
  set_id: string;
  path: string;
  viewer_name: string;
  workspace: string;
}

const teamRecords = (t: readonly Team[]) => t.map((x) => ({ id: x.id, key: x.key, name: x.name }));

/** The record linear-create signs (reviewLinear). */
export function createRecord(parent: ItemParent, set: { id: string; slug: string; title: string }, sealed: SealedKey, bounds: Bounds): Record<string, unknown> {
  const c = sealed.check;
  return {
    ...parent, set_id: set.id, set_slug: set.slug, set_title: set.title, kind: "linear", revision: 0,
    attempt_id: sealed.attempt_id, recipient: sealed.recipient, viewer_id: c.viewer_id, viewer_name: c.viewer_name, admin: c.admin,
    workspace: c.workspace, workspace_id: c.workspace_id, workspace_key: c.workspace_key, teams: teamRecords(c.teams),
    digest: c.digest, bounds: boundsRecord(bounds), result_revision: 0,
  };
}

/** linear-create: one tap stores the checked key, who it acts as, its teams and the bounds. */
export async function linearCreate(api: Api, v: SealView, parent: ItemParent, set: { id: string; slug: string; title: string }, sealed: SealedKey, bounds: Bounds, rp: string) {
  if (sealed.setId !== set.id) throw Error("This key was sealed for another item");
  const b = boundsRecord(bounds);
  const p = boundsProblem(b);
  if (p) throw Error("Bounds: " + p);
  const c = sealed.check;
  const r = await review(api, v, "linear-create", set.id, { service_id: parent.service_id, set_slug: set.slug, set_title: set.title, attempt_id: sealed.attempt_id, linear_bounds: b }, () => createRecord(parent, set, sealed, b), rp);
  return {
    canonical: r.canonical,
    detail: `Create Linear item ${parent.org_slug}/${parent.service_slug}/${set.slug}: calls act as YOU (${c.viewer_name}) in the workspace ${c.workspace}, reaching ${teamsText(c.teams)}; key ${c.digest}`,
    async tap(auth: Authenticator): Promise<LinearCreated> {
      const out = await r.finish<LinearCreated>(auth);
      if (out?.set_id !== set.id) throw Error("The created item differs from the one you approved");
      return out;
    },
  };
}

/** The record linear-key signs (reviewLinear). */
export function keyRecord(set: VaultSet, sealed: SealedKey): Record<string, unknown> {
  const g = itemOf(set);
  const c = sealed.check;
  return {
    ...targetFields(set), viewer_id: g.viewer_id, viewer_name: g.viewer_name, workspace_id: g.workspace_id, workspace: g.workspace,
    attempt_id: sealed.attempt_id, recipient: sealed.recipient, old_digest: g.digest, digest: c.digest,
    new_viewer_name: c.viewer_name, admin: c.admin, new_workspace: c.workspace, workspace_key: c.workspace_key,
    old_teams: teamRecords(g.teams), teams: teamRecords(c.teams), result_revision: set.revision + 1,
  };
}

/** linear-key: a key of the same user in the same workspace (the same key will do, to record
 * the teams it reaches now); the revision moves, the item's grants, rules and waiting requests
 * end. */
export async function linearKey(api: Api, v: SealView, set: VaultSet, sealed: SealedKey, rp: string) {
  const g = itemOf(set);
  if (sealed.setId !== set.set_id) throw Error("This key was sealed for another item");
  const c = sealed.check;
  if (c.viewer_id !== g.viewer_id || c.workspace_id !== g.workspace_id) throw Error(`This key acts as ${c.viewer_name} in ${c.workspace}, not ${g.viewer_name} in ${g.workspace}: add a new item for another user or workspace`);
  const rec = keyRecord(set, sealed);
  const r = await review(api, v, "linear-key", set.set_id, { attempt_id: sealed.attempt_id }, () => rec, rp);
  const d = teamDiff(g.teams, c.teams);
  const teams = d.added.length || d.gone.length ? ` Teams: ${teamsText(c.teams)}${d.added.length ? `; now also ${d.added.join(", ")}` : ""}${d.gone.length ? `; no longer ${d.gone.join(", ")}` : ""}.` : "";
  return {
    canonical: r.canonical,
    detail: `${c.digest === g.digest ? "Record what the key of" : "Replace the key of"} ${pathOf(set)} (${g.viewer_name}): ${g.digest} → ${c.digest}.${teams} Its grants, rules and waiting requests end.`,
    tap: (auth: Authenticator) => r.finish<unknown>(auth),
  };
}

/** linear-bounds: what hosts may ask for; the revision moves, grants, rules and requests end. */
export async function linearBounds(api: Api, v: SealView, set: VaultSet, bounds: Bounds, rp: string) {
  const g = itemOf(set);
  const b = boundsRecord(bounds);
  const p = boundsProblem(b);
  if (p) throw Error("Bounds: " + p);
  const old = boundsRecord(g.bounds);
  if (JSON.stringify(b) === JSON.stringify(old)) throw Error("The bounds already have these values");
  const r = await review(api, v, "linear-bounds", set.set_id, { linear_bounds: b }, () => ({ ...targetFields(set), viewer_id: g.viewer_id, viewer_name: g.viewer_name, workspace_id: g.workspace_id, workspace: g.workspace, old_bounds: old, bounds: b, result_revision: set.revision + 1 }), rp);
  return { canonical: r.canonical, detail: `New bounds for ${pathOf(set)}: ${describeBounds(b)}. Its grants, rules and waiting requests end.`, tap: (auth: Authenticator) => r.finish<unknown>(auth) };
}

export function describeBounds(b: Bounds): string {
  const caps = b.caps.length ? b.caps.map((c) => (isHighRisk(c) ? c.toUpperCase() : c)).join(", ") : "none";
  return `levels ${b.levels.join(", ")}; capabilities ${caps}; ${b.default_ttl_seconds / 60} min by default, ${b.max_ttl_seconds / 60} min at most; don't ask again ${b.standing_cap_seconds ? b.standing_cap_seconds / 3600 + " h at most" : "off"}`;
}

// ---- grant decisions ----

const isSubset = (a: readonly string[], b: readonly string[]) => a.every((x) => b.includes(x));

/** Why a choice cannot be signed for this request (null = fine): only ever narrower. */
export function choiceProblem(req: LinOwnerRequest, c: LinChoice): string | null {
  const a: Access = { level: c.level, caps: c.caps };
  const p = accessProblem(a);
  if (p) return p;
  if (!isSubset(c.caps, req.caps)) return "only capabilities the host asked for";
  if (levelRank(c.level) > levelRank(req.level)) return "the level can only be lowered";
  const high = accessHighRisk(a);
  if (!Number.isSafeInteger(c.ttl_seconds) || c.ttl_seconds < MIN_TTL_SECONDS || c.ttl_seconds > req.ttl_seconds) return "a duration from one minute up to what was asked for";
  if (high && c.ttl_seconds > HIGH_RISK_MAX_SECONDS) return "at most one hour with a high-risk capability";
  if (!Number.isSafeInteger(c.standing_seconds) || c.standing_seconds < 0) return "invalid don't-ask-again duration";
  if (c.standing_seconds > 0 && (high || c.standing_seconds < 60 || c.standing_seconds % 60 !== 0 || c.standing_seconds > req.standing_cap_seconds)) return high ? "never “don't ask again” with a high-risk capability" : "“don't ask again” is off for this item, or longer than its limit";
  return null;
}

/** The fields naming who asked and what the key acts as, as the request's binding recorded them. */
function askedBy(r: LinOwnerRequest) {
  return {
    request_id: r.id, host: r.host, enrollment: r.enrollment, address: r.address, class: r.class,
    admission_generation: r.admission_generation, policy_revision: r.policy_revision, service_revision: r.service_revision,
    viewer_id: r.viewer_id, viewer_name: r.viewer_name, workspace: r.workspace,
  };
}

/** The record this page signs for one grant decision. Its keys are encoded sorted, at every
 * level, like every Vault metadata. */
export function requestRecord(set: VaultSet, req: LinOwnerRequest, action: LinDecision, choice?: LinChoice): Record<string, unknown> {
  if (set.kind !== "linear" || set.set_id !== req.set_id) throw Error("This request is for another Linear item");
  let level: string, caps: string[], ttl: number, standing: number;
  switch (action) {
    case "linear-approve":
      if (req.status !== "pending") throw Error("This request is no longer waiting");
      if (!choice) throw Error("Choose what to approve");
      ({ level, caps, ttl_seconds: ttl, standing_seconds: standing } = { ...choice, caps: sortedSet(choice.caps) });
      {
        const p = choiceProblem(req, { level, caps, ttl_seconds: ttl, standing_seconds: standing });
        if (p) throw Error("Choose within what was asked for: " + p);
      }
      if (set.linear && (req.viewer_id !== set.linear.viewer_id || req.workspace !== set.linear.workspace)) throw Error(`This request names ${req.viewer_name} in ${req.workspace}, but the item acts as ${set.linear.viewer_name} in ${set.linear.workspace}; reload`);
      break;
    case "linear-deny":
      if (req.status !== "pending") throw Error("This request is no longer waiting");
      if (choice) throw Error("A denial has no choices");
      [level, caps, ttl, standing] = ["", [], 0, 0];
      break;
    case "linear-revoke":
    case "linear-standing-revoke":
      if (req.status !== "approved" || !req.grant_level) throw Error("This grant is no longer live");
      if (action === "linear-standing-revoke" && !(req.standing_until && req.standing_until > 0)) throw Error("This grant has no “don't ask again” rule");
      if (choice) throw Error("A revocation has no choices");
      // A revocation signs the granted values, with standing_seconds 0.
      [level, caps, ttl, standing] = [req.grant_level, [...(req.grant_caps ?? [])], req.grant_ttl_seconds ?? 0, 0];
      break;
    default:
      throw Error("Unknown Linear decision");
  }
  const rec: Record<string, unknown> = {
    ...targetFields(set),
    ...askedBy(req),
    requested_level: req.level, level, requested_caps: [...req.caps], caps,
    high_risk: accessHighRisk({ caps }), requested_ttl_seconds: req.ttl_seconds, ttl_seconds: ttl,
    soft_cap_seconds: req.soft_cap_seconds, beyond_soft_cap: ttl > req.soft_cap_seconds, standing_seconds: standing,
  };
  if (action === "linear-standing-revoke") rec.standing_until = req.standing_until;
  return rec;
}

const LEVEL_DOING: Record<string, string> = { read: "reading", comment: "reading and COMMENTING", write: "reading, commenting and WRITING" };

/** Plain words for what a decision allows (the confirmation before the passkey prompt). */
export function decisionWords(set: VaultSet, req: LinOwnerRequest, action: LinDecision, rec: Record<string, unknown>): string {
  const who = `${req.host} (${req.address})`;
  if (action === "linear-deny") return `Deny ${who} Linear access through ${pathOf(set)}.`;
  const caps = (rec.caps as string[]).map((c) => (isHighRisk(c) ? c.toUpperCase() : c)).join(", ");
  if (action === "linear-revoke") return `End ${who}'s Linear ${rec.level} grant${caps ? ` with ${caps}` : ""} now${req.standing_until ? ", and its “don't ask again” rule" : ""}. The next call through aqmas is refused.`;
  if (action === "linear-standing-revoke") return `Stop “don't ask again” for ${who} on Linear. The current grant runs on until it ends.`;
  const ttl = rec.ttl_seconds as number, st = rec.standing_seconds as number;
  const teams = set.linear ? ` (teams ${teamsText(set.linear.teams)})` : "";
  return `${who} may act AS YOU (${req.viewer_name}) in the Linear workspace ${req.workspace}${teams}, ${LEVEL_DOING[rec.level as string] ?? rec.level}${caps ? `, with ${caps}` : ""}, for ${Math.round(ttl / 60)} min${rec.beyond_soft_cap ? " — BEYOND SOFT CAP" : ""}${st ? `; the same request from this host is approved without asking you for ${Math.round(st / 3600)} h` : ""}.${rec.high_risk ? " HIGH RISK." : ""}`;
}

/** Approve, deny, revoke a Linear request (or end its rule). The page builds the record itself;
 * a canonical that differs by one byte is refused before the tap. */
export async function linearDecision(api: Api, v: SealView, set: VaultSet, req: LinOwnerRequest, action: LinDecision, choice: LinChoice | undefined, rp: string) {
  const rec = requestRecord(set, req, action, choice);
  const body = action === "linear-approve" ? { level: rec.level, caps: rec.caps, ttl_seconds: rec.ttl_seconds, standing_seconds: rec.standing_seconds } : {};
  const r = await review(api, v, action, req.id, body, () => rec, rp);
  return { opens: r.opens, canonical: r.canonical, record: rec, detail: decisionWords(set, req, action, rec), tap: (auth: Authenticator, note?: string) => r.finish<unknown>(auth, note) };
}

/** The levels a card may lower a request to. */
export const levelsUpTo = (level: string): string[] => LEVELS.filter((l) => levelRank(l) <= levelRank(level));

/** The broker's capability catalogue must be the page's own (names and risk): the page
 * describes every capability in its own words and refuses one it does not know. */
export function catalogueMismatch(server: { name: string; title: string; high_risk: boolean }[] | undefined): string | null {
  if (!server) return null;
  const mine = CAPABILITIES.map((c) => `${c.name}|${c.high_risk}`).join(",");
  const theirs = server.map((c) => `${c.name}|${c.high_risk}`).join(",");
  return mine === theirs ? null : "The broker's Linear capabilities differ from this page's. Reload; do not approve.";
}
