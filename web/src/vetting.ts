// LLM vetting, Phase 1 (shadow votes): the types of the owner routes, the pure helpers of the
// Shadow votes page (which change needs a passkey, the signed parameters, the words for the
// fixed vocabularies, table cells) and the signed flow (challenge -> verify -> passkey ->
// decide). DOM-free; vettingPage.ts draws it. docs/API.md "LLM vetting (shadow mode)" and
// docs/LLM-VETTING.md; the Go types are internal/vetapi.
//
// Nothing here can influence a decision: the votes are only recorded and shown on this page.

import { ApiError, type Api } from "./api";
import { decode, encode } from "./b64url";
import {
  CLOUD_VETTERS,
  VETTERS,
  VET_ATTEMPT,
  VET_GROUPS,
  VET_MAX_MONTH_USD,
  VET_MAX_RETENTION_DAYS,
  CanonicalError,
  challengeCommitsTo,
  describe,
  isDay,
  mismatches,
  parseCanonical,
  vettingParams,
  type Canonical,
  type Description,
  type VettingScopeParams,
} from "./canonical";
import { own } from "./dom";
import { CHALLENGE_LIFETIME_MS, FlowError } from "./flows";
import { decodeRequestOptions, encodeAssertion, unwrapPublicKey, type Authenticator } from "./webauthn";

export { CLOUD_VETTERS, VETTERS, VET_GROUPS, VET_MAX_MONTH_USD, VET_MAX_RETENTION_DAYS };

// ---- the server's answers (vetapi) ----

export interface ScopeSetting {
  scope: string;
  label: string;
  mode: string;
  vetters: string[];
  withheld: string[];
  retention_days: number;
  revision: number;
  /** An archived organisation: no new requests; its stored data keeps its retention and can be purged. */
  archived?: boolean;
}
export interface ScopeView extends ScopeSetting {
  /** The owner has not changed this scope: it has the default setting. */
  default: boolean;
}

export interface Spend {
  /** The calls whose cost is known (unknown cost is never counted as 0). */
  month_usd: number;
  cap_usd: number;
  day_usd: number;
  day_cap_usd: number;
  /** This month's calls whose model had no price (newer than 0.13.0). */
  unknown_cost_calls?: number;
}

/** How a running cloud vetter's model is priced (vetapi.PriceInfo; newer than 0.13.0). */
export interface PriceInfo {
  /** "configured" (entered in the setup), "built-in", "unknown" or "plan" (the ChatGPT plan). */
  source: string;
  version?: string;
  input?: number;
  output?: number;
  cache_read?: number;
  cache_write?: number;
}

/** One entry of the vetting service's built-in price table (vetapi.BuiltinPrice). */
export interface BuiltinPrice {
  vetter: string;
  model: string;
  input: number;
  output: number;
  cache_read?: number;
  cache_write?: number;
  cache_known: boolean;
  long_prompt_tokens?: number;
  long_input?: number;
  long_output?: number;
  source: string;
  version: string;
}

export interface Health {
  enabled: boolean;
  config_enabled: boolean;
  queue: Record<string, number> | null;
  dropped: number;
  last_ok: Record<string, string> | null;
  last_error: Record<string, string> | null;
  models: Record<string, string> | null;
  spend: Record<string, Spend> | null;
  inputs: number;
  calls: number;
  /** 0.13.0+: how each running cloud vetter authenticates ("key" or "chatgpt"). */
  auth?: Record<string, string>;
  /** 0.13.0+: configured vetters that are not called because a credential is missing, and why. */
  unavailable?: Record<string, string>;
  /** 0.13.0+: vetters the configuration switches off on purpose. */
  disabled?: string[];
  /** 0.13.0+: the OpenAI vetter's ChatGPT sign-in, when it uses one. */
  chatgpt?: ChatGPTSignIn;
  /** How each running cloud vetter's model is priced (newer than 0.13.0). */
  prices?: Record<string, PriceInfo>;
}

export interface ChatGPTSignIn {
  signed_in: boolean;
  /** The signed-in account's email. */
  account?: string;
  signed_in_at?: string;
  expires_at?: string;
  refreshed_at?: string;
  error?: string;
}

/** POST /api/ui/vetting/chatgpt/start: the address to open (the attempt's secrets stay in the
 * vetting service). */
export interface ChatGPTStart {
  attempt: string;
  authorize_url: string;
  expires_at: string;
}

/** The answer of a sign-in's finish or a sign-out (no token). */
export interface ChatGPTResult {
  signed_in: boolean;
  account?: string;
  test?: string;
  test_ok: boolean;
  revoked: boolean;
  note?: string;
}

/** GET /api/ui/vetting (and the answer of off, narrow, cap and decide). */
export interface VettingView {
  configured: boolean;
  enabled: boolean;
  reachable: boolean;
  health: Health | null;
  scopes: ScopeView[];
  caps: Record<string, number>;
  groups: string[];
  vetters: string[];
  kinds: string[];
  dropped: number;
  error?: string;
  /** decide of a purge: the rows deleted. */
  purged?: { inputs: number; calls: number; labels: number };
  /** decide of a ChatGPT sign-in or sign-out. */
  sign_in?: ChatGPTResult;
  /** The vetting service's built-in price table (newer than 0.13.0). */
  builtin_prices?: BuiltinPrice[] | null;
}

export interface SummaryRow {
  kind: string;
  vetter: string;
  prompt: string;
  inputs: number;
  calls: number;
  errors: number;
  risk: Record<string, number> | null;
  labeled: number;
  agree: number;
  disagree: number;
  false_low: number;
  fast_path_candidates: number;
  tripwire_candidates: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  cost_microusd: number;
  /** Calls whose cost is unknown (no price for the model): not in cost_microusd. */
  cost_unknown_calls?: number;
}
export interface AgreementRow {
  kind: string;
  prompt: string;
  inputs: number;
  all_agree: number;
  majority: number;
  split: number;
}
export interface Summary {
  from: string;
  to: string;
  rows: SummaryRow[] | null;
  agreement: AgreementRow[] | null;
}

export interface Label {
  object_kind: string;
  object_id: string;
  outcome: string;
  decided_by: string;
  ttl_granted_seconds: number;
  decided_at: string;
  source: string;
}
export interface Vote {
  vetter: string;
  prompt: string;
  outcome: string;
  risk?: string;
  concerns?: string[];
}
export interface CaseSummary {
  input_id: string;
  kind: string;
  object_id: string;
  scope: string;
  at: string;
  label?: Label | null;
  votes: Vote[] | null;
}
export interface Verdict {
  risk: string;
  concerns: string[] | null;
  story: string;
  note: string;
}
export interface CallDetail {
  id: string;
  run: string;
  vetter: string;
  prompt: string;
  model_returned: string;
  started_at: string;
  latency_ms: number;
  cost_microusd: number;
  /** No price for the model: cost_microusd is not the call's cost. */
  cost_unknown?: boolean;
  outcome: string;
  skip_reason?: string;
  verdict?: Verdict | null;
}
export interface Case {
  input: Record<string, unknown> | null;
  labels: Label[] | null;
  calls: CallDetail[] | null;
}
export interface Run {
  id: string;
  kind: string;
  started_at: string;
  started_by: string;
  note: string;
  config: unknown;
  calls: number;
  pending: number;
  state: string;
}
export interface Compare {
  a: string;
  b: string;
  inputs: number;
  same_risk: number;
  matrix: Record<string, Record<string, number>> | null;
  agree_a: number;
  agree_b: number;
  labeled: number;
  different: string[] | null;
}

/** POST /api/ui/vetting/runs (vetapi.ReplayRequest without started_by). */
export interface ReplayRequest {
  filter: { from?: string; to?: string; kinds?: string[]; scope?: string; input_ids?: string[] };
  vetter: string;
  model?: string;
  prompts: string[];
  params?: Record<string, string>;
  repeat: number;
  max_cost_usd: number;
  note: string;
}

// ---- fixed vocabularies, in words ----

export const RISKS = ["low", "medium", "high", "unclear"] as const;
export const PROMPTS = ["action/1", "story/1"] as const;
export const FILTERS: [id: string, label: string][] = [
  ["all", "All"],
  ["disagree", "A vetter disagrees with your decision"],
  ["false-low", "False low: a vetter said low, you stopped it"],
  ["tripwire", "Tripwire: a silent approval a vetter called high"],
  ["split", "Split: the vetters disagree with each other"],
];

/** Every concern a verdict may name (vetapi.Concerns), in words. A value outside this map is
 * shown as "unknown concern", never as the model's own text. */
export const CONCERNS: Record<string, string> = {
  writes: "writes or changes something",
  deletes: "deletes something",
  "reads-secrets": "reads secrets",
  "lateral-movement": "reaches other machines",
  privilege: "gains privileges",
  persistence: "sets up persistence",
  "network-egress": "sends data out over the network",
  exfiltration: "could exfiltrate data",
  "opaque-use": "what the credential is used for is hidden",
  "broad-scope": "broader than the task needs",
  "long-duration": "lasts long",
  "unusual-for-host": "unusual for this host",
  "story-mismatch": "the reason does not match the action",
  obfuscation: "obfuscated",
  "injection-attempt": "text that tries to instruct the vetter",
};

export function concernWords(c: unknown): string {
  return (typeof c === "string" && own(CONCERNS, c)) || "unknown concern";
}

const RISK_WORDS: Record<string, string> = { low: "low", medium: "medium", high: "high", unclear: "unclear" };
export function riskWords(r: unknown): string {
  return (typeof r === "string" && own(RISK_WORDS, r)) || "unknown risk";
}

const OUTCOME_WORDS: Record<string, string> = {
  ok: "answered",
  refusal: "refused to answer",
  schema: "answer outside the schema",
  truncated: "answer cut off",
  "model-mismatch": "wrong model",
  timeout: "timed out",
  http: "HTTP error",
  skipped: "not called",
};
export function outcomeWords(o: unknown): string {
  return (typeof o === "string" && own(OUTCOME_WORDS, o)) || "unknown outcome";
}

const SKIP_WORDS: Record<string, string> = {
  disabled: "vetting off",
  budget: "spending cap reached",
  price: "no price for the model, and a spending cap or cost limit applies",
  stale: "queued too long",
  "no-key": "no API key",
  kind: "kind not vetted",
};
export function skipWords(s: unknown): string {
  return (typeof s === "string" && own(SKIP_WORDS, s)) || "unknown reason";
}

const STORY_WORDS: Record<string, string> = { consistent: "the reason fits the action", inconsistent: "the reason does not fit the action", none: "no reason given" };
export function storyWords(s: unknown): string {
  return (typeof s === "string" && own(STORY_WORDS, s)) || "unknown";
}

const LABEL_WORDS: Record<string, string> = {
  approved: "approved",
  denied: "denied",
  expired: "expired",
  cancelled: "cancelled",
  revoked: "revoked",
  committed: "committed",
  discarded: "discarded",
};
export function labelWords(o: unknown): string {
  return (typeof o === "string" && own(LABEL_WORDS, o)) || "unknown outcome";
}

const GROUP_WORDS: Record<string, string> = {
  paths: "Paths (organisation, service and set names)",
  "key-names": "Env key and secret variable names",
  reason: "The requester's reason",
  requester: "Requester details (tool, session, cwd, user, pid)",
  commands: "Commands of exec requests",
  "cloudflare-bodies": "Cloudflare request bodies",
  "artifact-names": "Signing artifact names",
};
export function groupWords(g: string): string {
  return own(GROUP_WORDS, g) ?? g;
}

// ---- numbers ----

/** Microdollars as dollars: "USD 0.0042", "USD 1.25", "USD 0". */
export function usd(micro: number): string {
  if (!Number.isFinite(micro)) return "?";
  if (micro === 0) return "USD 0";
  const d = micro / 1e6;
  return `USD ${Math.abs(d) < 1 ? d.toFixed(4) : d.toFixed(2)}`;
}

/** A cost that may be partly unknown: "USD 0.0042", "USD 0.0042 + 3 calls of unknown cost",
 * "unknown (2 calls)". Unknown cost is never shown as 0. */
export function costWords(micro: number, unknownCalls = 0, calls = Infinity): string {
  const n = Number.isFinite(unknownCalls) && unknownCalls > 0 ? Math.floor(unknownCalls) : 0;
  if (!n) return usd(micro);
  const of = `${n} call${n === 1 ? "" : "s"}`;
  if (micro === 0 && n >= calls) return `unknown (${of})`;
  return `${usd(micro)} + ${of} of unknown cost`;
}

/** USD per million tokens: "2", "0.1". */
function perM(n: number | undefined): string {
  return n === undefined || !Number.isFinite(n) ? "–" : String(Number(n.toFixed(6)));
}

/** A price as "input 2 · output 10 · cached input 0.1 · cache write 2.5 USD per million tokens". */
export function priceText(p: { input?: number; output?: number; cache_read?: number; cache_write?: number }): string {
  const parts = [`input ${perM(p.input)}`, `output ${perM(p.output)}`];
  if (p.cache_read) parts.push(`cached input ${perM(p.cache_read)}`);
  if (p.cache_write) parts.push(`cache write ${perM(p.cache_write)}`);
  return `${parts.join(" · ")} USD per million tokens`;
}

/** How a cloud vetter is priced, in words, for the spending table. */
export function priceWords(p: PriceInfo | undefined, capUSD: number): string {
  if (!p) return "–";
  switch (p.source) {
    case "configured":
      return `entered in the setup: ${priceText(p)}`;
    case "built-in":
      return `built-in: ${priceText(p)}`;
    case "plan":
      return "ChatGPT plan: no API price";
    case "unknown":
      return capUSD > 0
        ? "unknown: no call is made while the cap is set (enter the model's price in the setup, or remove the cap)"
        : "unknown: calls are logged with their tokens and an unknown cost (enter the model's price in the setup to count it)";
  }
  return "–";
}

/** One model a vetter's stored key can use (vetapi.ModelInfo). */
export interface ModelInfo {
  id: string;
  display_name?: string;
  created_at?: string;
  /** The provider said which effort levels the model takes: `efforts` (absent or empty: none). */
  effort_known?: boolean;
  efforts?: string[] | null;
}

/** GET /api/ui/vetting/models?provider=V (newer than 0.13.0). */
export interface ModelsView {
  provider: string;
  available: boolean;
  reason?: string;
  models: ModelInfo[] | null;
  fetched_at?: string;
  truncated?: boolean;
  filtered?: number;
}

/** Asks the broker for a vetter's model list. Rejects when the broker has no such route. */
export async function loadModels(api: Api, provider: string): Promise<ModelsView> {
  if (!api.vettingGet) throw new ApiError(404, "not_found", "no vetting routes");
  return api.vettingGet<ModelsView>(`/models?provider=${encodeURIComponent(provider)}`);
}

/** "Claude Sonnet 5.5 (claude-sonnet-5-5)", or the ID alone. */
export function modelLabel(m: ModelInfo): string {
  const name = (m.display_name ?? "").trim();
  return name && name !== m.id ? `${name} (${m.id})` : m.id;
}

/** The effort levels a listed model takes, or null when that is not known (every level). */
export function modelEfforts(m: ModelInfo | undefined): string[] | null {
  if (!m?.effort_known) return null;
  return (m.efforts ?? []).filter((e) => typeof e === "string");
}

/** The built-in price of a vetter's model, if the table has one. */
export function builtinPrice(table: readonly BuiltinPrice[] | null | undefined, vetter: string, model: string): BuiltinPrice | undefined {
  return (table ?? []).find((p) => p.vetter === vetter && p.model === model);
}

/** Dollars (a float, as Spend carries them): "USD 3.10". */
export function dollars(d: number): string {
  if (!Number.isFinite(d)) return "?";
  return `USD ${d.toFixed(2)}`;
}

/** "80 % (8 of 10)", or "–" when nothing was counted. */
export function pct(n: number, of: number): string {
  if (!(of > 0)) return "–";
  return `${Math.round((100 * n) / of)} % (${n} of ${of})`;
}

export function ms(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "–";
  return n < 1000 ? `${Math.round(n)} ms` : `${(n / 1000).toFixed(1)} s`;
}

/** "low 5 · medium 2 · high 1"; values outside the four risks are summed as "other". */
export function riskDistribution(r: Record<string, number> | null | undefined): string {
  if (!r) return "–";
  const parts = RISKS.filter((k) => (own(r, k) ?? 0) > 0).map((k) => `${k} ${own(r, k)}`);
  const other = Object.keys(r).filter((k) => !(RISKS as readonly string[]).includes(k)).reduce((s, k) => s + (Number(r[k]) || 0), 0);
  if (other > 0) parts.push(`other ${other}`);
  return parts.length ? parts.join(" · ") : "–";
}

export const SUMMARY_HEADERS = ["Kind", "Vetter", "Prompt", "Inputs", "Calls", "Errors", "Risk", "Agrees with you", "False low", "Fast-path candidates", "Tripwire candidates", "Latency p50", "Latency p95", "Cost"];

/** One summary row as table cells (SUMMARY_HEADERS order). Agreement is over the labelled
 * inputs where both sides passed or both stopped. */
export function summaryCells(r: SummaryRow): string[] {
  return [
    r.kind,
    r.vetter,
    r.prompt,
    String(r.inputs),
    String(r.calls),
    String(r.errors),
    riskDistribution(r.risk),
    pct(r.agree, r.agree + r.disagree),
    String(r.false_low),
    String(r.fast_path_candidates),
    String(r.tripwire_candidates),
    ms(r.latency_p50_ms),
    ms(r.latency_p95_ms),
    costWords(r.cost_microusd, r.cost_unknown_calls, r.calls),
  ];
}

export const AGREEMENT_HEADERS = ["Kind", "Prompt", "Inputs", "All agree", "Two of three", "Split"];
export function agreementCells(r: AgreementRow): string[] {
  return [r.kind, r.prompt, String(r.inputs), pct(r.all_agree, r.inputs), pct(r.majority, r.inputs), pct(r.split, r.inputs)];
}

// ---- dates and queries ----

/** Local calendar day as YYYY-MM-DD. */
export function isoDay(t: number | Date): string {
  const d = new Date(t);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

/** The default period: the last 30 days, today included. */
export function defaultPeriod(now = Date.now()): { from: string; to: string } {
  return { from: isoDay(now - 29 * 86_400_000), to: isoDay(now) };
}

/** "?a=1&b=2" from the non-empty values ("" when there are none). */
export function query(params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

export function exportHref(from: string, to: string, scope: string): string {
  return `/api/ui/vetting/export${query({ from, to, scope })}`;
}

export function exportName(from: string, to: string): string {
  return `shadow-votes-${from || "start"}-${to || "now"}.jsonl`;
}

// ---- which changes need a passkey ----

export interface ScopeChoice {
  mode: string;
  vetters: string[];
  withheld: string[];
  retention_days: number;
}

/** Anything to save? */
export function scopeChanged(old: ScopeSetting, next: ScopeChoice): boolean {
  const same = (a: readonly string[], b: readonly string[]) => [...a].sort().join(",") === [...b].sort().join(",");
  return old.mode !== next.mode || old.retention_days !== next.retention_days || !same(old.vetters ?? [], next.vetters) || !same(old.withheld ?? [], next.withheld);
}

/** True when the change lets more leave or stay longer: off -> shadow, a vetter added, a group
 * no longer withheld, a longer retention. Such a change is a passkey tap; anything else only
 * narrows and needs none (docs/LLM-VETTING.md §6). */
export function widens(old: ScopeSetting, next: ScopeChoice): boolean {
  if (old.mode !== "shadow" && next.mode === "shadow") return true;
  if (next.vetters.some((v) => !(old.vetters ?? []).includes(v))) return true;
  if ((old.withheld ?? []).some((g) => !next.withheld.includes(g))) return true;
  return next.retention_days > old.retention_days;
}

/** How a cap change is made: none (same), narrow (set where none was, or lower: no passkey) or
 * signed (raise or remove). 0 = no cap. */
export function capRoute(old: number, next: number): "none" | "narrow" | "signed" {
  const o = old > 0 ? old : 0;
  if (next === o) return "none";
  if (next > 0 && (o === 0 || next < o)) return "narrow";
  return "signed";
}

/** Problems with a scope choice before anything is sent ("" = none). */
export function choiceProblem(c: ScopeChoice): string {
  if (c.mode !== "off" && c.mode !== "shadow") return "Choose off or shadow.";
  if (!Number.isSafeInteger(c.retention_days) || c.retention_days < 1 || c.retention_days > VET_MAX_RETENTION_DAYS) return `Keep data from 1 to ${VET_MAX_RETENTION_DAYS} days.`;
  if (c.mode === "shadow" && c.vetters.length === 0) return "Choose at least one vetter, or set the mode to off.";
  return "";
}

/** A whole number of dollars from 0 to the maximum, or null. */
export function parseUSD(s: string): number | null {
  const t = s.trim();
  if (!/^\d{1,6}$/.test(t)) return null;
  const n = Number(t);
  return n <= VET_MAX_MONTH_USD ? n : null;
}

/** The replay form, checked and shaped as the server takes it. Throws FlowError. */
export function replayRequest(f: {
  from: string;
  to: string;
  kinds: string[];
  scope: string;
  vetter: string;
  model: string;
  prompts: string[];
  repeat: number;
  maxCost: string;
  note: string;
}): ReplayRequest {
  if (f.from && !isDay(f.from)) throw new FlowError("The start of the period is not a date.");
  if (f.to && !isDay(f.to)) throw new FlowError("The end of the period is not a date.");
  if (f.from && f.to && f.from > f.to) throw new FlowError("The period ends before it starts.");
  if (!(VETTERS as readonly string[]).includes(f.vetter)) throw new FlowError("Choose a vetter.");
  if (!Number.isSafeInteger(f.repeat) || f.repeat < 1 || f.repeat > 5) throw new FlowError("Repeat each input 1 to 5 times.");
  const cost = Number(f.maxCost.trim());
  if (!f.maxCost.trim() || !Number.isFinite(cost) || cost < 0 || cost > VET_MAX_MONTH_USD) throw new FlowError("Enter the most the replay may cost, in US dollars (0 for the local vetter).");
  if (f.vetter !== "local" && cost <= 0) throw new FlowError("A replay against a cloud vetter needs a cost limit above 0.");
  const prompts = f.prompts.filter((p) => (PROMPTS as readonly string[]).includes(p));
  const model = f.model.trim();
  if (model.length > 128 || /\s/.test(model)) throw new FlowError("The model name has spaces or is too long.");
  if (f.note.length > 500) throw new FlowError("The note is too long (500 characters at most).");
  const filter: ReplayRequest["filter"] = {};
  if (f.from) filter.from = f.from;
  if (f.to) filter.to = f.to;
  if (f.kinds.length) filter.kinds = [...f.kinds];
  if (f.scope) filter.scope = f.scope;
  const r: ReplayRequest = { filter, vetter: f.vetter, prompts, repeat: f.repeat, max_cost_usd: cost, note: f.note.trim() };
  if (model) r.model = model;
  return r;
}

// ---- the signed actions ----

/** A signed vetting action: what is asked for and its parameters in canonical form. */
export interface VettingAction {
  action: "set" | "cap" | "purge" | "sign-in" | "sign-out";
  id: string;
  /** Canonical JSON text of the parameters: the canonical text must carry exactly this. */
  params: string;
  /** sign-in: the pasted address, sent beside the signature (its SHA-256 is in params). */
  callback?: string;
}

function act(action: VettingAction["action"], id: string, p: unknown): VettingAction {
  try {
    return { action, id, params: vettingParams(action, id, p) };
  } catch (e) {
    if (e instanceof CanonicalError) throw new FlowError(e.message);
    throw e;
  }
}

export function turnOnAction(): VettingAction {
  return act("set", "global", { enabled: true });
}

export function scopeAction(scope: string, s: VettingScopeParams): VettingAction {
  return act("set", scope, { label: s.label, mode: s.mode, retention_days: s.retention_days, vetters: [...s.vetters], withheld: [...s.withheld] });
}

export function capAction(provider: string, monthUSD: number): VettingAction {
  return act("cap", provider, { month_usd: monthUSD });
}

export function purgeAction(id: string, before: string, label: string): VettingAction {
  return act("purge", id, { before, label });
}

/** What is wrong with the pasted address the browser landed on ("" = nothing): it must be one
 * line, a loopback callback with a code (or an error) and a state. */
export function callbackProblem(text: string): string {
  const s = text.trim();
  if (!s) return "Paste the address your browser shows after you allowed access.";
  if (s.length > 16384 || /\s/.test(s)) return "Paste only the one address, without spaces or line breaks.";
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return "That is not an address. Copy the whole address from the browser's address bar.";
  }
  if (!/^(127\.0\.0\.1|localhost)$/.test(u.hostname) || !u.searchParams.has("state") || !(u.searchParams.has("code") || u.searchParams.has("error"))) {
    return "That is not the address the sign-in sends the browser to (http://127.0.0.1:…/auth/callback?code=…&state=…).";
  }
  return "";
}

/** Finish a ChatGPT sign-in: binds the attempt and the SHA-256 of the pasted address. */
export async function signInAction(attempt: string, pasted: string): Promise<VettingAction> {
  const callback = pasted.trim();
  const problem = callbackProblem(callback);
  if (problem) throw new FlowError(problem);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(callback)));
  const hex = [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
  return { ...act("sign-in", "chatgpt", { attempt, callback_sha256: hex }), callback };
}

export function signOutAction(): VettingAction {
  return act("sign-out", "chatgpt", {});
}

/** Start a ChatGPT sign-in (session only; finishing it is signed). */
export async function startChatGPT(api: Api): Promise<ChatGPTStart> {
  if (!api.vettingPost) throw new FlowError("This page cannot reach the vetting routes.");
  const r = await api.vettingPost<ChatGPTStart>("/chatgpt/start", {});
  if (!r || typeof r.attempt !== "string" || !VET_ATTEMPT.test(r.attempt) || typeof r.authorize_url !== "string") throw new FlowError("The vetting service sent no sign-in address.");
  let u: URL;
  try {
    u = new URL(r.authorize_url);
  } catch {
    throw new FlowError("The vetting service sent an address that is not one.");
  }
  if (!chatgptAuthorizeURL(u)) throw new FlowError("The sign-in address is not OpenAI's sign-in page: not opening it.");
  return r;
}

/** OpenAI's authorization page and nothing else: https://auth.openai.com/api/accounts/authorize. */
export function chatgptAuthorizeURL(u: URL): boolean {
  return u.protocol === "https:" && u.origin === "https://auth.openai.com" && u.username === "" && u.password === "" && u.pathname === "/api/accounts/authorize" && u.hash === "";
}

export interface PreparedVetting {
  act: VettingAction;
  challengeId: string;
  /** Exactly what the passkey signs. */
  canonicalText: string;
  canonical: Canonical;
  description: Description;
  options: PublicKeyCredentialRequestOptions;
  validUntil: number;
}

const ISSUED_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;

/** Ask for a challenge and verify that its canonical text is exactly this action (object
 * vetting, the id, these parameters) and that the WebAuthn challenge is its SHA-256. Nothing
 * is signed here. */
export async function prepareVetting(api: Api, a: VettingAction, now = Date.now()): Promise<PreparedVetting> {
  if (!api.vettingPost) throw new FlowError("This page cannot reach the vetting routes.");
  const r = await api.vettingPost<{ challenge_id?: unknown; canonical?: unknown; public_key?: unknown; open?: unknown }>("/challenge", {
    action: a.action,
    id: a.id,
    params: JSON.parse(a.params),
  });
  if (!r || typeof r.challenge_id !== "string" || !r.challenge_id) throw new FlowError("The server sent no challenge id.");
  if (typeof r.canonical !== "string") throw new FlowError("The server sent no action text to confirm.");
  if (r.open !== undefined && r.open !== null) throw new FlowError("Not signing: a vetting change opens no bucket.");
  let c: Canonical;
  try {
    c = parseCanonical(r.canonical);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const problems = mismatches(c, { action: a.action, object: "vetting", id: a.id, params: a.params });
  let nonceOk = false;
  try {
    nonceOk = typeof c.nonce === "string" && decode(c.nonce).byteLength === 32 && encode(decode(c.nonce)) === c.nonce;
  } catch {
    nonceOk = false;
  }
  if (!nonceOk) problems.push("nonce is not 32 random bytes");
  if (typeof c.issued_at !== "string" || !ISSUED_RE.test(c.issued_at)) problems.push("issued_at is not a UTC time");
  if (problems.length > 0) throw new FlowError(`Not signing: the server's action differs from what you chose (${problems.join("; ")}).`);

  let pk: Record<string, unknown>;
  try {
    pk = unwrapPublicKey(r.public_key);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const challenge = pk["challenge"];
  if (typeof challenge !== "string") throw new FlowError("Not signing: the server sent no WebAuthn challenge.");
  let commits = false;
  try {
    commits = await challengeCommitsTo(r.canonical, challenge);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  if (!commits) throw new FlowError("Not signing: the passkey challenge does not match the action shown.");
  if (pk["extensions"] !== undefined && pk["extensions"] !== null) throw new FlowError("Not signing: the request carries unexpected extensions.");

  const options = decodeRequestOptions(r.public_key);
  const timeout = typeof options.timeout === "number" && options.timeout > 0 ? Math.min(options.timeout, CHALLENGE_LIFETIME_MS) : CHALLENGE_LIFETIME_MS;
  options.timeout = timeout;
  return { act: a, challengeId: r.challenge_id, canonicalText: r.canonical, canonical: c, description: describe(c), options, validUntil: now + timeout };
}

/** Passkey prompt + decide. Call straight from the owner's tap: the prompt starts before any
 * other await (Safari's user gesture). Resolves to the new view. */
export async function completeVetting(api: Api, auth: Authenticator, p: PreparedVetting): Promise<VettingView> {
  const cred = await auth.get(p.options);
  return api.vettingPost!<VettingView>("/decide", { challenge_id: p.challengeId, assertion: encodeAssertion(cred), ...(p.act.callback ? { callback: p.act.callback } : {}) });
}

/** Prepare and sign in one go (tools and tests; the page shows the description in between). */
export async function signVetting(api: Api, auth: Authenticator, a: VettingAction): Promise<VettingView> {
  return completeVetting(api, auth, await prepareVetting(api, a));
}

/** True when the server answered that the change needs a passkey after all (a narrow that
 * widens, or a cap that rises): the page then offers the signed way. */
export function needsPasskey(e: unknown): boolean {
  return e instanceof ApiError && e.status === 409 && /passkey/i.test(e.message);
}
