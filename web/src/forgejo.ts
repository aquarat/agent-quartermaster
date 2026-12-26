// Forgejo items, grant requests and issues (docs/FORGEJO.md): the browser half. No DOM here.
// The bot's token leaves this module only as HPKE ciphertext (Vault transport encryption,
// purpose "forgejo-token"); every action builds the complete metadata it expects from what the
// owner chose and what `state` showed (internal/server/forgejo_vault.go reviewForgejo is the
// source of each field), and refuses a canonical that differs by one byte. An issue's body is
// hashed here, from the text the card shows: the passkey signs that hash.
import { type Api } from "./api";
import { type Access, type Bounds, CAPABILITIES, HIGH_RISK_MAX_SECONDS, MIN_TTL_SECONDS, accessHighRisk, accessProblem, boundsProblem, boundsRecord, isHighRisk, issueFooter, issueProblem, levelRank, sortedSet, validOwner } from "./fjaccess";
import { type SealView } from "./sealPanel";
import type { FJCheck, FJIssue, FJItemView, FJOwnerIssue, FJOwnerRequest, FJRecheck, FJTokenStatus } from "./types";
import { review, targetFields, upload, type VaultSet } from "./vault";
import { type Authenticator } from "./webauthn";

const utf8 = new TextEncoder();
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
const isStrings = (x: unknown): x is string[] => Array.isArray(x) && x.every((s) => typeof s === "string");
const sameList = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x, i) => x === b[i]);

/** Hex SHA-256 of a text's UTF-8 bytes (an issue's body, as the broker hashes it). */
export async function sha256Hex(text: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(text))));
}

/** What the owner chose on a grant card. */
export interface FJChoice {
  repositories: string[];
  level: string;
  caps: string[];
  ttl_seconds: number;
  standing_seconds: number;
  /** Registry owners approved (a request that named some). */
  registry?: string[];
}
export type FJDecision = "forgejo-approve" | "forgejo-deny" | "forgejo-revoke" | "forgejo-standing-revoke";
export type FJIssueDecision = "forgejo-issue-approve" | "forgejo-issue-deny";


// ---- the item ----

/** The item's Forgejo part, or a refusal: every action on an item needs it. */
export function itemOf(set: VaultSet): FJItemView {
  if (set.kind !== "forgejo") throw Error("Not a Forgejo item");
  if (!set.forgejo) throw Error("This server did not describe the Forgejo item; reload");
  return set.forgejo;
}

/** The address the owner typed, as the broker keeps it (fjBaseURL): https, a host, no user,
 * query or fragment, not an API path; a path prefix without its trailing slash. Throws the
 * reason it is refused. */
export function normaliseBaseURL(raw: string): string {
  const t = raw.trim();
  const bad = "the Forgejo address is https://HOST (no user, query or fragment)";
  let u: URL;
  try {
    u = new URL(t);
  } catch {
    throw Error(bad);
  }
  if (u.protocol !== "https:" || !u.host || u.username || u.password || t.includes("?") || t.includes("#")) throw Error(bad);
  if (/[\s%\\]/.test(t) || /[\p{Cc}\p{Cf}]/u.test(t) || u.pathname.includes("/api/")) throw Error("the Forgejo address is the site's address, not an API path");
  return `https://${u.host.toLowerCase()}${u.pathname.replace(/\/+$/, "")}`;
}

/** The token the owner pasted: one line of printable ASCII (as the broker refuses otherwise). */
export function tokenProblem(raw: string): string | null {
  const t = raw.trim();
  if (!t) return "Paste the bot's token";
  if (/\s/.test(t)) return "A token is one word: no spaces or line breaks";
  if (t.length > 255 || !/^[!-~]+$/.test(t)) return "A token is one line of printable ASCII";
  return null;
}

/** The token this page sealed, and what Forgejo said about it. The attempt is spent by the
 * create or token tap that names it. */
export interface SealedToken {
  setId: string;
  attempt_id: string;
  recipient: string;
  check: FJCheck;
}

/** Seal the pasted token to a fresh broker key and ask Forgejo (through the broker) who it is.
 * The token string is not kept: the plaintext buffer is zeroed after sealing. */
export async function forgejoCheck(api: Api, v: SealView, setId: string, baseURL: string, token: string): Promise<SealedToken> {
  if (!/^[0-9a-f]{32}$/.test(setId)) throw Error("Invalid set ID");
  const base = normaliseBaseURL(baseURL);
  const p = tokenProblem(token);
  if (p) throw Error(p);
  const { sent, recipient } = await upload(api, v, "forgejo-token", setId, utf8.encode(JSON.stringify({ token: token.trim() })));
  const c = await api.forgejoPost!<FJCheck>("check", { set_id: setId, ...sent, base_url: base });
  if (!c || typeof c.base_url !== "string" || typeof c.version !== "string" || typeof c.login !== "string" || !validOwner(c.login) || typeof c.user_id !== "number" || !Number.isSafeInteger(c.user_id) || c.user_id <= 0) throw Error("Invalid answer from the server");
  if (typeof c.digest !== "string" || !/^[0-9a-f]{16}$/.test(c.digest)) throw Error("Invalid token digest from the server");
  if (!isStrings(c.clone_hosts) || !sameList(c.clone_hosts, sortedSet(c.clone_hosts)) || c.clone_hosts.some((h) => !/^[a-z0-9.:_-]{1,253}$/.test(h))) throw Error("Invalid clone hosts from the server");
  let serverBase = "";
  try {
    serverBase = normaliseBaseURL(c.base_url);
  } catch {
    /* refused below */
  }
  if (serverBase !== base || c.base_url !== serverBase) throw Error(`The server described another Forgejo address (${c.base_url})`);
  const check: FJCheck = { base_url: c.base_url, version: c.version, login: c.login, user_id: c.user_id, digest: c.digest, clone_hosts: [...c.clone_hosts], warnings: isStrings(c.warnings) ? [...c.warnings] : [] };
  return { setId, attempt_id: sent.attempt_id, recipient, check };
}

const STATUSES: readonly string[] = ["ok", "refused", "admin", "other_user", "forgejo_error", "unreachable"];
/** Only these say the token itself is bad; Forgejo being away or failing says nothing about it. */
export const TOKEN_BAD: readonly FJTokenStatus[] = ["refused", "admin", "other_user"];

/** "Check again": no tap, nothing signed changes; the item's bucket must be open (else 423). */
export async function forgejoRecheck(api: Api, set: VaultSet): Promise<FJRecheck> {
  itemOf(set);
  const r = await api.forgejoPost!<FJRecheck>("recheck", { set_id: set.set_id });
  if (!r || r.set_id !== set.set_id || typeof r.ok !== "boolean" || typeof r.checked_at !== "number" || !STATUSES.includes(r.status) || !isStrings(r.problems) || r.ok !== (r.status === "ok")) throw Error("Invalid answer from the server");
  return { set_id: r.set_id, checked_at: r.checked_at, ok: r.ok, status: r.status, problems: [...r.problems] };
}

export interface ItemParent {
  org_id: string;
  org_slug: string;
  org_title: string;
  service_id: string;
  service_slug: string;
  service_title: string;
}
export interface ForgejoCreated {
  set_id: string;
  path: string;
  login: string;
}

/** forgejo-create: one tap stores the checked token, the address, the bot and the bounds. */
export async function forgejoCreate(api: Api, v: SealView, parent: ItemParent, set: { id: string; slug: string; title: string }, sealed: SealedToken, bounds: Bounds, rp: string) {
  if (sealed.setId !== set.id) throw Error("This token was sealed for another item");
  const b = boundsRecord(bounds);
  const p = boundsProblem(b);
  if (p) throw Error("Bounds: " + p);
  const c = sealed.check;
  const r = await review(api, v, "forgejo-create", set.id, { service_id: parent.service_id, set_slug: set.slug, set_title: set.title, attempt_id: sealed.attempt_id, forgejo_bounds: b }, () => ({
    ...parent, set_id: set.id, set_slug: set.slug, set_title: set.title, kind: "forgejo", revision: 0,
    attempt_id: sealed.attempt_id, recipient: sealed.recipient, base_url: c.base_url, login: c.login, user_id: c.user_id,
    digest: c.digest, clone_hosts: [...c.clone_hosts], bounds: b, result_revision: 0,
  }), rp);
  return {
    canonical: r.canonical,
    detail: `Create Forgejo item ${parent.org_slug}/${parent.service_slug}/${set.slug}: calls act as the bot ${c.login} (user ${c.user_id}) on ${c.base_url}, token ${c.digest}`,
    async tap(auth: Authenticator): Promise<ForgejoCreated> {
      const out = await r.finish<ForgejoCreated>(auth);
      if (out?.set_id !== set.id) throw Error("The created item differs from the one you approved");
      return out;
    },
  };
}

/** forgejo-token: a new token of the same bot on the same Forgejo; the revision moves, the
 * item's grants, rules and waiting requests end. */
export async function forgejoToken(api: Api, v: SealView, set: VaultSet, sealed: SealedToken, rp: string) {
  const g = itemOf(set);
  if (sealed.setId !== set.set_id) throw Error("This token was sealed for another item");
  const c = sealed.check;
  if (c.user_id !== g.user_id || c.base_url !== g.base_url) throw Error(`This token is ${c.login} on ${c.base_url}, not ${g.login} on ${g.base_url}: add a new item for another account`);
  if (c.digest === g.digest) throw Error("This is the token the item holds already");
  const r = await review(api, v, "forgejo-token", set.set_id, { attempt_id: sealed.attempt_id }, () => ({
    ...targetFields(set), base_url: g.base_url, login: g.login,
    attempt_id: sealed.attempt_id, recipient: sealed.recipient, user_id: g.user_id,
    old_digest: g.digest, digest: c.digest, clone_hosts: [...c.clone_hosts], result_revision: set.revision + 1,
  }), rp);
  return {
    canonical: r.canonical,
    detail: `Replace the token of ${pathOf(set)} (the bot ${g.login}): ${g.digest} → ${c.digest}. Its grants, rules and waiting requests end.`,
    tap: (auth: Authenticator) => r.finish<unknown>(auth),
  };
}

/** forgejo-bounds: what hosts may ask for; the revision moves, grants, rules and requests end. */
export async function forgejoBounds(api: Api, v: SealView, set: VaultSet, bounds: Bounds, rp: string) {
  const g = itemOf(set);
  const b = boundsRecord(bounds);
  const p = boundsProblem(b);
  if (p) throw Error("Bounds: " + p);
  const old = boundsRecord(g.bounds);
  if (JSON.stringify(b) === JSON.stringify(old)) throw Error("The bounds already have these values");
  const r = await review(api, v, "forgejo-bounds", set.set_id, { forgejo_bounds: b }, () => ({ ...targetFields(set), base_url: g.base_url, login: g.login, old_bounds: old, bounds: b, result_revision: set.revision + 1 }), rp);
  return { canonical: r.canonical, detail: `New bounds for ${pathOf(set)}: ${describeBounds(b)}. Its grants, rules and waiting requests end.`, tap: (auth: Authenticator) => r.finish<unknown>(auth) };
}

export function describeBounds(b: Bounds): string {
  const caps = b.caps.length ? b.caps.map((c) => (isHighRisk(c) ? c.toUpperCase() : c)).join(", ") : "none";
  return `repositories ${b.repositories.join(", ")}; levels ${b.levels.join(", ")}; capabilities ${caps}; wildcards ${b.wildcards ? "allowed" : "off"}; at most ${b.max_repositories} repositories; ${b.default_ttl_seconds / 60} min by default, ${b.max_ttl_seconds / 60} min at most; don't ask again ${b.standing_cap_seconds ? b.standing_cap_seconds / 3600 + " h at most" : "off"}; issues ${b.issues ? "on" : "off"}${b.registry_url ? `; registry at ${b.registry_url}` : ""}`;
}

// ---- grant decisions ----

const isSubset = (a: readonly string[], b: readonly string[]) => a.every((x) => b.includes(x));

/** Why a choice cannot be signed for this request (null = fine): only ever narrower. */
export function choiceProblem(req: FJOwnerRequest, c: FJChoice): string | null {
  const a: Access = { repositories: c.repositories, level: c.level, caps: c.caps, registry: c.registry ?? [] };
  // Sorted, distinct, known; a wildcard here is one the request named, which the bounds allowed.
  const p = accessProblem(a, true);
  if (p) return p;
  if (!isSubset(c.repositories, req.repositories)) return "only repositories the host asked for";
  if (!isSubset(c.caps, req.caps)) return "only capabilities the host asked for";
  if (!isSubset(c.registry ?? [], req.registry ?? [])) return "only registry owners the host asked for";
  if (levelRank(c.level) > levelRank(req.level)) return "the level can only be lowered";
  const high = accessHighRisk(a);
  if (!Number.isSafeInteger(c.ttl_seconds) || c.ttl_seconds < MIN_TTL_SECONDS || c.ttl_seconds > req.ttl_seconds) return "a duration from one minute up to what was asked for";
  if (high && c.ttl_seconds > HIGH_RISK_MAX_SECONDS) return "at most one hour with a high-risk capability";
  if (!Number.isSafeInteger(c.standing_seconds) || c.standing_seconds < 0) return "invalid don't-ask-again duration";
  if (c.standing_seconds > 0 && (high || c.standing_seconds < 60 || c.standing_seconds % 60 !== 0 || c.standing_seconds > req.standing_cap_seconds)) return high ? "never “don't ask again” with a high-risk capability" : "“don't ask again” is off for this item, or longer than its limit";
  return null;
}

/** The fields naming who asked, as the request's binding and address recorded them. */
function askedBy(r: FJOwnerRequest | FJOwnerIssue) {
  return {
    request_id: r.id, host: r.host, enrollment: r.enrollment, address: r.address, class: r.class,
    admission_generation: r.admission_generation, policy_revision: r.policy_revision, service_revision: r.service_revision, login: r.login,
  };
}

/** The record this page signs for one grant decision. Its keys are encoded sorted, at every
 * level, like every Vault metadata. */
export function requestRecord(set: VaultSet, req: FJOwnerRequest, action: FJDecision, choice?: FJChoice): Record<string, unknown> {
  if (set.kind !== "forgejo" || set.set_id !== req.set_id) throw Error("This request is for another Forgejo item");
  let repositories: string[], level: string, caps: string[], ttl: number, standing: number;
  let registry: string[] = [];
  switch (action) {
    case "forgejo-approve":
      if (req.status !== "pending") throw Error("This request is no longer waiting");
      if (!choice) throw Error("Choose what to approve");
      ({ repositories, level, caps, ttl_seconds: ttl, standing_seconds: standing } = { ...choice, repositories: sortedSet(choice.repositories), caps: sortedSet(choice.caps) });
      registry = sortedSet(choice.registry ?? []);
      {
        const p = choiceProblem(req, { repositories, level, caps, ttl_seconds: ttl, standing_seconds: standing, registry });
        if (p) throw Error("Choose within what was asked for: " + p);
      }
      if (set.forgejo && req.login !== set.forgejo.login) throw Error(`This request names the bot ${req.login}, but the item acts as ${set.forgejo.login}; reload`);
      break;
    case "forgejo-deny":
      if (req.status !== "pending") throw Error("This request is no longer waiting");
      if (choice) throw Error("A denial has no choices");
      [repositories, level, caps, ttl, standing] = [[], "", [], 0, 0];
      break;
    case "forgejo-revoke":
    case "forgejo-standing-revoke":
      if (req.status !== "approved" || !req.grant_level) throw Error("This grant is no longer live");
      if (action === "forgejo-standing-revoke" && !(req.standing_until && req.standing_until > 0)) throw Error("This grant has no “don't ask again” rule");
      if (choice) throw Error("A revocation has no choices");
      // A revocation signs the granted values, with standing_seconds 0.
      [repositories, level, caps, ttl, standing] = [[...(req.grant_repositories ?? [])], req.grant_level, [...(req.grant_caps ?? [])], req.grant_ttl_seconds ?? 0, 0];
      registry = [...(req.grant_registry ?? [])];
      break;
    default:
      throw Error("Unknown Forgejo decision");
  }
  const rec: Record<string, unknown> = {
    ...targetFields(set),
    ...askedBy(req),
    requested_repositories: [...req.repositories], repositories, requested_level: req.level, level, requested_caps: [...req.caps], caps,
    high_risk: accessHighRisk({ caps }), requested_ttl_seconds: req.ttl_seconds, ttl_seconds: ttl,
    soft_cap_seconds: req.soft_cap_seconds, beyond_soft_cap: ttl > req.soft_cap_seconds, standing_seconds: standing,
  };
  if (action === "forgejo-standing-revoke") rec.standing_until = req.standing_until;
  // The registry owners are signed only when the request named some (as the broker does).
  if (req.registry?.length) Object.assign(rec, { requested_registry: [...req.registry], registry });
  return rec;
}

/** Plain words for what a decision allows (the confirmation before the passkey prompt). */
export function decisionWords(set: VaultSet, req: FJOwnerRequest, action: FJDecision, rec: Record<string, unknown>): string {
  const who = `${req.host} (${req.address})`;
  if (action === "forgejo-deny") return `Deny ${who} Forgejo access through ${pathOf(set)}.`;
  const reg = (rec.registry as string[] | undefined) ?? [];
  const repos = [(rec.repositories as string[]).join(", "), reg.length ? `the CONTAINER REGISTRY of ${reg.join(", ")} (${rec.level === "write" ? "push and pull" : "pull"})` : ""].filter(Boolean).join(" and ") || "no repository";
  const caps = (rec.caps as string[]).filter((c) => !(c === "registry" && reg.length)).map((c) => (isHighRisk(c) ? c.toUpperCase() : c)).join(", ");
  if (action === "forgejo-revoke") return `End ${who}'s ${rec.level} grant on ${repos}${caps ? ` with ${caps}` : ""} now${req.standing_until ? ", and its “don't ask again” rule" : req.rule ? ", and the “don't ask again” rule that approved it, with that rule's other grants" : ""}. The next call through aqmas is refused.`;
  if (action === "forgejo-standing-revoke") return `Stop “don't ask again” for ${who} on ${repos}. The current grant runs on until it ends.`;
  const ttl = rec.ttl_seconds as number, st = rec.standing_seconds as number;
  return `${who} may act AS THE BOT ${req.login} on Forgejo, ${rec.level === "write" ? "reading and WRITING" : "reading"} ${repos}${caps ? `, with ${caps}` : ""}, for ${Math.round(ttl / 60)} min${rec.beyond_soft_cap ? " — BEYOND SOFT CAP" : ""}${st ? `; the same request from this host is approved without asking you for ${Math.round(st / 3600)} h` : ""}.${rec.high_risk ? " HIGH RISK." : ""}`;
}

/** Approve, deny, revoke a Forgejo request (or end its rule). The page builds the record
 * itself; a canonical that differs by one byte is refused before the tap. */
export async function forgejoDecision(api: Api, v: SealView, set: VaultSet, req: FJOwnerRequest, action: FJDecision, choice: FJChoice | undefined, rp: string) {
  const rec = requestRecord(set, req, action, choice);
  const body = action === "forgejo-approve" ? { repositories: rec.repositories, level: rec.level, caps: rec.caps, ttl_seconds: rec.ttl_seconds, standing_seconds: rec.standing_seconds, ...((rec.registry as string[] | undefined)?.length ? { registry: rec.registry } : {}) } : {};
  const r = await review(api, v, action, req.id, body, () => rec, rp);
  return { opens: r.opens, canonical: r.canonical, record: rec, detail: decisionWords(set, req, action, rec), tap: (auth: Authenticator, note?: string) => r.finish<unknown>(auth, note) };
}

// ---- issues filed with their exact text ----

/** Why this issue cannot be approved as shown (null = fine): its form, and the server's own
 * hash of the body against this page's. */
export async function issueShownProblem(issue: FJOwnerIssue): Promise<string | null> {
  if (typeof issue.body !== "string" || typeof issue.title !== "string" || !isStrings(issue.labels)) return "the server sent an incomplete issue";
  const p = issueProblem({ repository: issue.repository, title: issue.title, body: issue.body, labels: issue.labels });
  if (p) return p;
  if ((await sha256Hex(issue.body)) !== issue.body_sha256) return "the server's hash of the body is not the hash of the body shown";
  return null;
}

/** Whether the body ends with the footer naming the host that asked (the broker adds it). */
export const footerNamesHost = (issue: FJOwnerIssue): boolean => issue.body.endsWith(issueFooter(issue.host, issue.ref));

/** The record this page signs for an issue decision. `body_sha256` is computed here from the
 * body the card shows, never taken from the server. */
export async function issueRecord(set: VaultSet, issue: FJOwnerIssue, action: FJIssueDecision): Promise<Record<string, unknown>> {
  const g = itemOf(set);
  if (set.set_id !== issue.set_id) throw Error("This issue is for another Forgejo item");
  if (issue.status !== "pending") throw Error("This issue is no longer waiting");
  if (action !== "forgejo-issue-approve" && action !== "forgejo-issue-deny") throw Error("Unknown Forgejo issue decision");
  if (action === "forgejo-issue-approve") {
    const p = await issueShownProblem(issue);
    if (p) throw Error("Not as shown: " + p);
    if (issue.login !== g.login) throw Error(`This issue names the bot ${issue.login}, but the item acts as ${g.login}; reload`);
  }
  return {
    ...targetFields(set),
    ...askedBy(issue),
    base_url: g.base_url, repository: issue.repository, title: issue.title, labels: sortedSet(issue.labels), body_sha256: await sha256Hex(issue.body),
  };
}

/** Plain words for an issue decision. */
export function issueWords(issue: FJOwnerIssue, action: FJIssueDecision, rec: Record<string, unknown>): string {
  const who = `${issue.host} (${issue.address})`;
  if (action === "forgejo-issue-deny") return `Deny ${who} filing “${issue.title}” in ${issue.repository}. Nothing is filed.`;
  const labels = (rec.labels as string[]).length ? `, labels ${(rec.labels as string[]).join(", ")}` : "";
  return `File the issue “${issue.title}” in ${issue.repository} as the bot ${issue.login}, with the body shown (${utf8.encode(issue.body).length} bytes, SHA-256 ${rec.body_sha256 as string})${labels}. Asked by ${who}.`;
}

/** Check a filed issue's answer: filed with a number and address, or failed with a reason. */
function checkFiled(out: unknown, issue: FJOwnerIssue): FJIssue {
  const r = out as FJIssue;
  if (!r || typeof r !== "object" || r.id !== issue.id || (r.status !== "filed" && r.status !== "failed")) throw Error("Invalid answer from the server");
  if (r.status === "filed" && (typeof r.number !== "number" || !Number.isSafeInteger(r.number) || r.number <= 0 || typeof r.url !== "string")) throw Error("Invalid answer from the server");
  if (r.status === "failed" && typeof r.error !== "string") throw Error("Invalid answer from the server");
  return r;
}

/** Approve (and file) or deny an issue as the card shows it. */
export async function forgejoIssueDecision(api: Api, v: SealView, set: VaultSet, issue: FJOwnerIssue, action: FJIssueDecision, rp: string) {
  const rec = await issueRecord(set, issue, action);
  const r = await review(api, v, action, issue.id, {}, () => rec, rp);
  return {
    opens: r.opens,
    canonical: r.canonical,
    record: rec,
    detail: issueWords(issue, action, rec),
    async tap(auth: Authenticator, note?: string): Promise<FJIssue | null> {
      const out = await r.finish<unknown>(auth, note);
      return action === "forgejo-issue-approve" ? checkFiled(out, issue) : null;
    },
  };
}

/** A filed issue's address, if it is on this item's Forgejo (else not offered as a link). */
export function issueLink(set: VaultSet, url: string | undefined): string | null {
  const g = set.forgejo;
  if (!g || typeof url !== "string" || !url.startsWith(g.base_url + "/")) return null;
  try {
    return new URL(url).protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

/** The broker's capability catalogue must be the page's own (names and risk): the page
 * describes every capability in its own words and refuses one it does not know. */
export function catalogueMismatch(server: { name: string; title: string; high_risk: boolean }[] | undefined): string | null {
  if (!server) return null;
  const mine = CAPABILITIES.map((c) => `${c.name}|${c.high_risk}`).join(",");
  const theirs = server.map((c) => `${c.name}|${c.high_risk}`).join(",");
  return mine === theirs ? null : "The broker's Forgejo capabilities differ from this page's. Reload; do not approve.";
}
