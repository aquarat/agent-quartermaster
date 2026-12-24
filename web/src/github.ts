// GitHub items and requests (docs/GITHUB.md, docs/API.md "GitHub proxy"): the browser half.
// No DOM here. The owner's tokens leave this module only as HPKE ciphertext (Vault transport
// encryption, purpose "github-pat"); every action builds the complete metadata it expects
// from what the owner chose and what `state` showed, and refuses a canonical that differs by
// one byte. The token itself never comes back to the page.
import { type Api } from "./api";
import { type Access, type Bounds, accessHighRisk, accessProblem, boundsProblem, boundsRecord, CAPABILITIES, CAP_WORKFLOWS, HIGH_RISK_MAX_SECONDS, isHighRisk, levelRank, MIN_TTL_SECONDS, sortedSet, TOKEN_EXPIRY_WARN_DAYS } from "./ghaccess";
import { type SealView } from "./sealPanel";
import { review, targetFields, upload, type VaultSet } from "./vault";
import { type Authenticator } from "./webauthn";

const utf8 = new TextEncoder();

/** The public description of one stored token (signed in Vault metadata). An absent workflow
 * token is `{digest: "", expires_at: "", scopes: []}`. */
export interface GHTokenRecord {
  digest: string;
  expires_at: string;
  scopes: string[];
}
export const NO_TOKEN: GHTokenRecord = { digest: "", expires_at: "", scopes: [] };

/** POST /api/ui/github/check: who the pasted tokens are on GitHub. */
export interface GHCheck {
  login: string;
  user_id: number;
  main: GHTokenRecord;
  workflow: GHTokenRecord;
  warnings: string[];
}

/** A GitHub request, grant or "don't ask again" rule on the owner's page (api.GHOwnerRequest).
 * `repositories`, `level`, `caps` and `ttl_seconds` are as requested; `grant_*` as approved. */
export interface GHOwnerRequest {
  id: string;
  ref: string;
  kind: "github";
  status: string;
  path: string;
  set_id: string;
  host: string;
  address: string;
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
  /** The GitHub login the item acts as (the record signs the item's own `login`). */
  login?: string;
  /** The host binding the request record signs (immutable enrolment ID, class, revisions). */
  enrollment: string;
  class: string;
  admission_generation: number;
  policy_revision: number;
  service_revision: number;
  grant_repositories?: string[];
  grant_level?: string;
  grant_caps?: string[];
  grant_ttl_seconds?: number;
  until?: number;
  standing_until?: number;
  calls: number;
  writes: number;
  /** Set when a "don't ask again" rule approved it: the rule's request ID. */
  rule?: string;
  main_has_workflow_scope: boolean;
}

/** What the owner chose on a card. */
export interface GHChoice {
  repositories: string[];
  level: string;
  caps: string[];
  ttl_seconds: number;
  standing_seconds: number;
}
export type GHDecision = "github-approve" | "github-deny" | "github-revoke" | "github-standing-revoke";


// ---- tokens ----

/** Whether the item can use the `workflows` capability: a workflow token, or a main token with
 * the `workflow` scope (then GitHub no longer keeps workflow files behind that capability). */
export function workflowCapable(main: GHTokenRecord | undefined, workflow: GHTokenRecord | undefined): boolean {
  return !!workflow?.digest || !!main?.scopes.includes("workflow");
}

const DAY = 86_400_000;
/** "expires in 4 days" for a token within TOKEN_EXPIRY_WARN_DAYS of its expiry (or past it); null otherwise. */
export function expiryWarning(rec: GHTokenRecord | undefined, now = Date.now()): string | null {
  if (!rec?.expires_at) return null;
  const at = Date.parse(rec.expires_at);
  if (!Number.isFinite(at)) return "its expiry date cannot be read";
  if (at <= now) return "it has expired: GitHub refuses it; replace it";
  const days = Math.ceil((at - now) / DAY);
  return days <= TOKEN_EXPIRY_WARN_DAYS ? `it expires in ${days === 1 ? "1 day" : `${days} days`}: create a new one on GitHub and Replace` : null;
}

function checkRecord(r: unknown, optional: boolean): GHTokenRecord {
  const x = r as GHTokenRecord;
  if (!x || typeof x !== "object" || typeof x.digest !== "string" || typeof x.expires_at !== "string" || !Array.isArray(x.scopes) || x.scopes.some((s) => typeof s !== "string")) throw Error("Invalid token record from the server");
  if (!(optional && x.digest === "") && !/^[0-9a-f]{16}$/.test(x.digest)) throw Error("Invalid token digest from the server");
  if (x.digest === "" && (x.expires_at !== "" || x.scopes.length)) throw Error("Invalid empty token record from the server");
  if (x.expires_at && !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(x.expires_at)) throw Error("Invalid token expiry from the server");
  if (x.scopes.join("\n") !== sortedSet(x.scopes).join("\n")) throw Error("Token scopes are not sorted");
  return { digest: x.digest, expires_at: x.expires_at, scopes: [...x.scopes] };
}

/** The tokens this page sealed, and what GitHub said about them. The attempt is spent by the
 * create or replace tap that names it. */
export interface SealedTokens {
  setId: string;
  attempt_id: string;
  recipient: string;
  check: GHCheck;
}

/** Seal the pasted tokens to a fresh broker key and ask GitHub (through the broker) who they
 * are. The token strings are not kept: the plaintext buffer is zeroed after sealing. */
export async function githubCheck(api: Api, v: SealView, setId: string, main: string, workflow: string): Promise<SealedTokens> {
  if (!/^[0-9a-f]{32}$/.test(setId)) throw Error("Invalid set ID");
  const m = main.trim(), w = workflow.trim();
  if (!m) throw Error("Paste the main token");
  if (/\s/.test(m) || /\s/.test(w)) throw Error("A token is one word: no spaces or line breaks");
  if (w && w === m) throw Error("The workflow token must be a second token, not the main one again");
  const { sent, recipient } = await upload(api, v, "github-pat", setId, utf8.encode(JSON.stringify({ main: m, workflow: w })));
  const c = await api.githubPost!<GHCheck>("check", { set_id: setId, ...sent });
  if (!c || typeof c.login !== "string" || !c.login || typeof c.user_id !== "number" || !Number.isSafeInteger(c.user_id) || c.user_id <= 0) throw Error("Invalid answer from the server");
  const check: GHCheck = { login: c.login, user_id: c.user_id, main: checkRecord(c.main, false), workflow: checkRecord(c.workflow, true), warnings: Array.isArray(c.warnings) ? c.warnings.filter((x) => typeof x === "string") : [] };
  if (!w !== !check.workflow.digest) throw Error("The server described another set of tokens");
  return { setId, attempt_id: sent.attempt_id, recipient, check };
}

/** POST /api/ui/github/recheck: what GitHub says now about an item's sealed tokens. */
/** Only "refused" (GitHub's 401) and "other_user" say the token itself is bad. */
export type GHTokenStatus = "ok" | "refused" | "other_user" | "rate_limited" | "github_error" | "unreachable" | "none";
export interface GHRecheck {
  set_id: string;
  checked_at: number;
  ok: boolean;
  main: GHTokenRecord;
  workflow: GHTokenRecord;
  main_status: GHTokenStatus;
  workflow_status: GHTokenStatus;
  problems: string[];
}
const STATUSES: readonly string[] = ["ok", "refused", "other_user", "rate_limited", "github_error", "unreachable", "none"];

/** "Check again": no tap, nothing signed changes; the item's bucket must be open (else 423). */
export async function githubRecheck(api: Api, set: VaultSet): Promise<GHRecheck> {
  if (set.kind !== "github") throw Error("Not a GitHub item");
  const r = await api.githubPost!<GHRecheck>("recheck", { set_id: set.set_id });
  if (!r || r.set_id !== set.set_id || typeof r.ok !== "boolean" || typeof r.checked_at !== "number" || !STATUSES.includes(r.main_status) || !STATUSES.includes(r.workflow_status) || !Array.isArray(r.problems)) throw Error("Invalid answer from the server");
  // The records keep the item's own digests; scopes and expiry are GitHub's answer now (none
  // for a token GitHub refused).
  const main = checkRecord(r.main, false);
  const workflow = checkRecord(r.workflow, true);
  if (main.digest !== set.main?.digest || workflow.digest !== (set.workflow?.digest ?? "")) throw Error("The server described other tokens");
  return { ...r, main, workflow, problems: r.problems.filter((x) => typeof x === "string") };
}

export interface ItemParent {
  org_id: string;
  org_slug: string;
  org_title: string;
  service_id: string;
  service_slug: string;
  service_title: string;
}
export interface GitHubCreated {
  set_id: string;
  path: string;
}

/** github-create: one tap stores the checked tokens and the initial bounds. */
export async function githubCreate(api: Api, v: SealView, parent: ItemParent, set: { id: string; slug: string; title: string }, sealed: SealedTokens, bounds: Bounds, rp: string) {
  if (sealed.setId !== set.id) throw Error("These tokens were sealed for another item");
  const b = boundsRecord(bounds);
  const p = boundsProblem(b, workflowCapable(sealed.check.main, sealed.check.workflow));
  if (p) throw Error("Bounds: " + p);
  const c = sealed.check;
  const r = await review(api, v, "github-create", set.id, { service_id: parent.service_id, set_slug: set.slug, set_title: set.title, attempt_id: sealed.attempt_id, bounds: b }, () => ({
    ...parent, set_id: set.id, set_slug: set.slug, set_title: set.title, kind: "github", revision: 0,
    attempt_id: sealed.attempt_id, recipient: sealed.recipient, login: c.login, user_id: c.user_id, main: c.main, workflow: c.workflow, bounds: b, result_revision: 0,
  }), rp);
  return {
    detail: `Create GitHub item ${parent.org_slug}/${parent.service_slug}/${set.slug}: acts as ${c.login} (user ${c.user_id}), main token ${c.main.digest}${c.workflow.digest ? `, workflow token ${c.workflow.digest}` : ""}`,
    async tap(auth: Authenticator): Promise<GitHubCreated> {
      const out = await r.finish<GitHubCreated>(auth);
      if (out?.set_id !== set.id) throw Error("The created item differs from the one you approved");
      return out;
    },
  };
}

/** github-replace: new tokens of the same GitHub user; the revision moves, grants end. */
export async function githubReplace(api: Api, v: SealView, set: VaultSet, sealed: SealedTokens, rp: string) {
  if (set.kind !== "github") throw Error("Not a GitHub item");
  if (sealed.setId !== set.set_id) throw Error("These tokens were sealed for another item");
  const c = sealed.check;
  if (c.user_id !== set.user_id || c.login !== set.login) throw Error(`These tokens belong to ${c.login}, not to ${set.login ?? "the item's user"}: create a new item for another account`);
  if (set.bounds?.caps.includes(CAP_WORKFLOWS) && !workflowCapable(c.main, c.workflow)) throw Error("The bounds offer workflows: keep a token with the workflow scope, or edit the bounds first");
  const r = await review(api, v, "github-replace", set.set_id, { attempt_id: sealed.attempt_id }, () => ({
    ...targetFields(set), attempt_id: sealed.attempt_id, recipient: sealed.recipient, login: c.login, user_id: c.user_id,
    old_main_digest: set.main?.digest ?? "", old_workflow_digest: set.workflow?.digest ?? "", main: c.main, workflow: c.workflow, result_revision: set.revision + 1,
  }), rp);
  return {
    detail: `Replace the tokens of ${pathOf(set)}: main ${set.main?.digest ?? "?"} → ${c.main.digest}, workflow ${set.workflow?.digest || "none"} → ${c.workflow.digest || "none"}. Its grants and rules end.`,
    tap: (auth: Authenticator) => r.finish<unknown>(auth),
  };
}

/** github-bounds: what hosts may ask for; the revision moves, grants, rules and requests end. */
export async function githubBounds(api: Api, v: SealView, set: VaultSet, bounds: Bounds, rp: string) {
  if (set.kind !== "github" || !set.bounds) throw Error("Not a GitHub item");
  const b = boundsRecord(bounds);
  const p = boundsProblem(b, workflowCapable(set.main, set.workflow));
  if (p) throw Error("Bounds: " + p);
  if (JSON.stringify(b) === JSON.stringify(boundsRecord(set.bounds))) throw Error("The bounds already have these values");
  const r = await review(api, v, "github-bounds", set.set_id, { bounds: b }, () => ({ ...targetFields(set), login: set.login ?? "", old_bounds: boundsRecord(set.bounds!), bounds: b, result_revision: set.revision + 1 }), rp);
  return { detail: `New bounds for ${pathOf(set)}: ${describeBounds(b)}. Its grants, rules and waiting requests end.`, tap: (auth: Authenticator) => r.finish<unknown>(auth) };
}

export function describeBounds(b: Bounds): string {
  const caps = b.caps.length ? b.caps.map((c) => (isHighRisk(c) ? c.toUpperCase() : c)).join(", ") : "none";
  return `repositories ${b.repositories.join(", ")}; levels ${b.levels.join(", ")}; capabilities ${caps}; wildcards ${b.wildcards ? "allowed" : "off"}; at most ${b.max_repositories} repositories; ${b.default_ttl_seconds / 60} min by default, ${b.max_ttl_seconds / 60} min at most; don't ask again ${b.standing_cap_seconds ? b.standing_cap_seconds / 3600 + " h at most" : "off"}`;
}

const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;

// ---- decisions ----

const isSubset = (a: readonly string[], b: readonly string[]) => a.every((x) => b.includes(x));

/** Why a choice cannot be signed for this request (null = fine): only ever narrower. */
export function choiceProblem(req: GHOwnerRequest, c: GHChoice): string | null {
  const a: Access = { repositories: c.repositories, level: c.level, caps: c.caps };
  // Sorted, distinct, known; a wildcard here is one the request named, which the bounds allowed.
  const p = accessProblem(a, true);
  if (p) return p;
  if (!isSubset(c.repositories, req.repositories)) return "only repositories the host asked for";
  if (!isSubset(c.caps, req.caps)) return "only capabilities the host asked for";
  if (levelRank(c.level) > levelRank(req.level)) return "the level can only be lowered";
  const high = accessHighRisk(a);
  if (!Number.isSafeInteger(c.ttl_seconds) || c.ttl_seconds < MIN_TTL_SECONDS || c.ttl_seconds > req.ttl_seconds) return "a duration from one minute up to what was asked for";
  if (high && c.ttl_seconds > HIGH_RISK_MAX_SECONDS) return "at most one hour with a high-risk capability";
  if (!Number.isSafeInteger(c.standing_seconds) || c.standing_seconds < 0) return "invalid don't-ask-again duration";
  if (c.standing_seconds > 0 && (high || c.standing_seconds < 60 || c.standing_seconds % 60 !== 0 || c.standing_seconds > req.standing_cap_seconds)) return high ? "never “don't ask again” with a high-risk capability" : "“don't ask again” is off for this item, or longer than its limit";
  return null;
}

/** The request record (docs/API.md "Request record") this page signs for one decision. Its
 * keys are encoded sorted, at every level, like every Vault metadata. */
export function requestRecord(set: VaultSet, req: GHOwnerRequest, action: GHDecision, choice?: GHChoice): Record<string, unknown> {
  if (set.kind !== "github" || set.set_id !== req.set_id) throw Error("This request is for another GitHub item");
  let repositories: string[], level: string, caps: string[], ttl: number, standing: number;
  switch (action) {
    case "github-approve":
      if (req.status !== "pending") throw Error("This request is no longer waiting");
      if (!choice) throw Error("Choose what to approve");
      ({ repositories, level, caps, ttl_seconds: ttl, standing_seconds: standing } = { ...choice, repositories: sortedSet(choice.repositories), caps: sortedSet(choice.caps) });
      {
        const p = choiceProblem(req, { repositories, level, caps, ttl_seconds: ttl, standing_seconds: standing });
        if (p) throw Error("Choose within what was asked for: " + p);
      }
      break;
    case "github-deny":
      if (req.status !== "pending") throw Error("This request is no longer waiting");
      if (choice) throw Error("A denial has no choices");
      [repositories, level, caps, ttl, standing] = [[], "", [], 0, 0];
      break;
    case "github-revoke":
    case "github-standing-revoke":
      if (req.status !== "approved" || !req.grant_level) throw Error("This grant is no longer live");
      if (action === "github-standing-revoke" && !(req.standing_until && req.standing_until > 0)) throw Error("This grant has no “don't ask again” rule");
      if (choice) throw Error("A revocation has no choices");
      // A revocation signs the granted values, with standing_seconds 0.
      [repositories, level, caps, ttl, standing] = [[...(req.grant_repositories ?? [])], req.grant_level, [...(req.grant_caps ?? [])], req.grant_ttl_seconds ?? 0, 0];
      break;
    default:
      throw Error("Unknown GitHub decision");
  }
  const rec: Record<string, unknown> = {
    ...targetFields(set),
    request_id: req.id, host: req.host, enrollment: req.enrollment, address: req.address, class: req.class,
    admission_generation: req.admission_generation, policy_revision: req.policy_revision, service_revision: req.service_revision,
    login: set.login ?? "",
    requested_repositories: [...req.repositories], repositories, requested_level: req.level, level, requested_caps: [...req.caps], caps,
    high_risk: accessHighRisk({ caps }), requested_ttl_seconds: req.ttl_seconds, ttl_seconds: ttl,
    soft_cap_seconds: req.soft_cap_seconds, beyond_soft_cap: ttl > req.soft_cap_seconds, standing_seconds: standing,
  };
  if (action === "github-standing-revoke") rec.standing_until = req.standing_until;
  return rec;
}

/** Plain words for what a decision allows (the confirmation before the passkey prompt). */
export function decisionWords(set: VaultSet, req: GHOwnerRequest, action: GHDecision, rec: Record<string, unknown>): string {
  const who = `${req.host} (${req.address})`;
  if (action === "github-deny") return `Deny ${who} GitHub access through ${pathOf(set)}.`;
  const repos = (rec.repositories as string[]).join(", ") || "no repository";
  const caps = (rec.caps as string[]).map((c) => (isHighRisk(c) ? c.toUpperCase() : c)).join(", ");
  if (action === "github-revoke") return `End ${who}'s ${rec.level} grant on ${repos}${caps ? ` with ${caps}` : ""} now${req.standing_until ? ", and its “don't ask again” rule" : req.rule ? ", and the “don't ask again” rule that approved it, with that rule's other grants" : ""}. The next call through aqmas is refused.`;
  if (action === "github-standing-revoke") return `Stop “don't ask again” for ${who} on ${repos}. The current grant runs on until it ends.`;
  const ttl = rec.ttl_seconds as number, st = rec.standing_seconds as number;
  return `${who} may act AS ${set.login} on GitHub, ${rec.level === "write" ? "reading and WRITING" : "reading"} ${repos}${caps ? `, with ${caps}` : ""}, for ${Math.round(ttl / 60)} min${rec.beyond_soft_cap ? " — BEYOND SOFT CAP" : ""}${st ? `; the same request from this host is approved without asking you for ${Math.round(st / 3600)} h` : ""}.${rec.high_risk ? " HIGH RISK." : ""}`;
}

/** Approve, deny, revoke a GitHub request (or end its rule). The page builds the request
 * record itself; a canonical that differs by one byte is refused before the tap. */
export async function githubDecision(api: Api, v: SealView, set: VaultSet, req: GHOwnerRequest, action: GHDecision, choice: GHChoice | undefined, rp: string) {
  const rec = requestRecord(set, req, action, choice);
  const body = action === "github-approve" ? { repositories: rec.repositories, level: rec.level, caps: rec.caps, ttl_seconds: rec.ttl_seconds, standing_seconds: rec.standing_seconds } : {};
  const r = await review(api, v, action, req.id, body, () => rec, rp);
  return { opens: r.opens, canonical: r.canonical, record: rec, detail: decisionWords(set, req, action, rec), tap: (auth: Authenticator, note?: string) => r.finish<unknown>(auth, note) };
}

/** The broker's capability catalogue must be the page's own (names, titles, risk): the page
 * describes every capability in its own words and refuses one it does not know. */
export function catalogueMismatch(server: { name: string; title: string; high_risk: boolean }[] | undefined): string | null {
  if (!server) return null;
  const mine = CAPABILITIES.map((c) => `${c.name}|${c.high_risk}`).join(",");
  const theirs = server.map((c) => `${c.name}|${c.high_risk}`).join(",");
  return mine === theirs ? null : "The broker's GitHub capabilities differ from this page's. Reload; do not approve.";
}
