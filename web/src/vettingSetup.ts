// Settings → Shadow votes: setting LLM vetting up from this page (docs/LLM-VETTING.md §1). The
// "Set up LLM vetting" and "Remove LLM vetting" Setup tasks run on the bastion's root runner
// (each one passkey approval; API keys are sealed to the runner in this browser, so the broker
// never sees them), and the OpenAI vetter's ChatGPT sign-in runs in the vetting service
// (finishing and signing out are passkey-signed). Nothing here needs a terminal; the terminal
// way stays documented as a fallback.

import { ApiError, type Api } from "./api";
import { h, replace, type Child } from "./dom";
import { explainError } from "./flows";
import { countdown, visibleText as vt } from "./format";
import type { SetupTask, SetupView, VetPrice, VettingInfo, VettingParams } from "./setup";
import { Invalid, SetupPage, type Collected } from "./setupPage";
import {
  builtinPrice,
  callbackProblem,
  loadModels,
  modelEfforts,
  modelLabel,
  priceText,
  signInAction,
  signOutAction,
  startChatGPT,
  type BuiltinPrice,
  type ChatGPTStart,
  type Health,
  type ModelInfo,
  type ModelsView,
  type VettingAction,
  type VettingView,
} from "./vetting";
import type { Authenticator } from "./webauthn";

// ---- the status words ----

/** What the Vetters table says about a vetter's credential. */
export function credentialWords(hl: Health | null, n: string): string {
  if (hl?.disabled?.includes(n)) return "switched off in the setup";
  const auth = hl?.auth?.[n];
  if (auth === "chatgpt" || (n === "openai" && hl?.chatgpt)) {
    const si = hl?.chatgpt;
    if (!si) return "ChatGPT plan";
    if (si.signed_in) return `ChatGPT plan, signed in${si.account ? ` as ${si.account}` : ""}${si.error ? ` (renewal problem: ${si.error})` : ""}`;
    return `ChatGPT plan: ${si.error || "not signed in"}`;
  }
  const why = hl?.unavailable?.[n];
  if (why) return `not called: ${why}`;
  if (auth === "key") return "API key";
  if (n === "local") return hl?.models?.[n] ? "local server key" : "not configured";
  return hl?.models?.[n] ? "–" : "not configured";
}

/** Whether a configured vetter lacks its key (the setup then opens). A vetter switched off on
 * purpose is not missing anything, and a ChatGPT sign-in has its own panel. */
export function needsSetup(hl: Health | null): boolean {
  if (!hl) return true;
  return Object.keys(hl.unavailable ?? {}).some((n) => !(n === "openai" && hl.chatgpt));
}

/** The OpenAI vetter runs on the ChatGPT plan and is not signed in (or the sign-in was refused). */
export function needsSignIn(hl: Health | null): boolean {
  return !!hl?.chatgpt && !hl.chatgpt.signed_in;
}

/** The spending cell for a cloud vetter on a plan rather than API billing. */
export function onPlan(hl: Health | null, n: string): boolean {
  return hl?.auth?.[n] === "chatgpt" || (n === "openai" && !!hl?.chatgpt);
}

/** Where the same steps are described for a terminal. */
export function byHandNote(): HTMLElement {
  return h(
    "p",
    { class: "muted small", "data-vet": "by-hand" },
    "Without this page: docs/LLM-VETTING.md §1 has the same steps by hand on the bastion, and ",
    h("code", null, "sudo -u aqmas-vet /usr/local/bin/aqmasd vet chatgpt-login"),
    " signs the OpenAI vetter in from a terminal.",
  );
}

// ---- the setup form (the "vetting" Setup tasks) ----

export const DEFAULT_VETTING: VettingParams = {
  anthropic: { enabled: true, model: "", effort: "", price: { input: "", output: "", cache_read: "", cache_write: "" } },
  openai: { enabled: true, auth: "chatgpt", model: "", effort: "", price: { input: "", output: "", cache_read: "", cache_write: "" } },
  local: { enabled: false, base_url: "", model: "", tls_pin_sha256: "", model_sha256: "" },
  egress_proxy: "",
  retention_days: 365,
  anthropic_key: false,
  openai_key: false,
  local_key: false,
};

// The runner's patterns (internal/maint/spec_vetting.go), for a message before the tap.
const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/;
const EFFORT_RE = /^[a-z]{0,16}$/;
const PRICE_RE = /^(0|[1-9][0-9]{0,4})(\.[0-9]{0,5}[1-9])?$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HOST = String.raw`([A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*|\[[0-9A-Fa-f:.]{2,45}\])(:[0-9]{1,5})?`;
const LOCAL_RE = new RegExp(`^https://${HOST}(/[A-Za-z0-9._~-]+)*$`);
const PROXY_RE = new RegExp(`^https?://${HOST}$`);
const KEY_RE = /^[A-Za-z0-9_.~+/=:-]{8,512}$/;

/** A price as the runner takes it: "2.50" → "2.5", "2.0" → "2", "" stays "". Throws Invalid. */
export function normalPrice(s: string, what: string, blankZero = false): string {
  const t = s.trim();
  if (t === "") return "";
  if (!/^\d{1,5}(\.\d{1,6})?$/.test(t)) throw new Invalid(`${what}: a price is a number of US dollars per million tokens, like 3 or 0.25.`);
  let [whole, frac = ""] = t.split(".");
  whole = String(Number(whole));
  frac = frac.replace(/0+$/, "");
  const out = frac ? `${whole}.${frac}` : whole;
  if (blankZero && out === "0") return "";
  if (!PRICE_RE.test(out)) throw new Invalid(`${what}: a price is a number of US dollars per million tokens, like 3 or 0.25.`);
  return out;
}

/** The secrets of a setup, from the key fields (empty = keep the stored one). */
export function keySecrets(keys: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [n, v] of Object.entries(keys)) {
    const t = v.trim();
    if (!t) continue;
    if (!KEY_RE.test(t)) throw new Invalid(`The ${n} key has characters a key does not have (or is too short or long): paste exactly the key.`);
    out[`${n}_key`] = t;
  }
  return out;
}

/** What the Shadow votes page knows that the setup form checks against: the spending caps and
 * the built-in price table. */
export interface SetupContext {
  caps: Record<string, number>;
  builtin: readonly BuiltinPrice[] | null;
}
const NO_CONTEXT: SetupContext = { caps: {}, builtin: null };

const emptyPrice = (pr: VetPrice) => !pr.input && !pr.output && !pr.cache_read && !pr.cache_write;

/** A vetter on an API key with a monthly cap but no price to count with (none entered, none
 * built in): the runner refuses it (decision 261201-100000-03). "" when there is none. */
export function capProblem(p: VettingParams, ctx: SetupContext): string {
  const one = (vetter: string, who: string, on: boolean, model: string, pr: VetPrice): string => {
    const cap = ctx.caps[vetter] ?? 0;
    if (!on || !(cap > 0) || !emptyPrice(pr) || builtinPrice(ctx.builtin, vetter, model)) return "";
    return `${who}: a monthly spending cap of USD ${cap} is set, and no price is known for the model ${model} (it is not in the built-in table): enter its price under “Override prices”, or remove the cap under Settings below first.`;
  };
  return one("anthropic", "Anthropic", p.anthropic.enabled, p.anthropic.model, p.anthropic.price) || one("openai", "OpenAI", p.openai.enabled && p.openai.auth === "key", p.openai.model, p.openai.price);
}

/** Checks of the complete parameters, in the runner's words where it would refuse. */
export function vettingProblem(p: VettingParams, stored: Record<string, boolean>, newKeys: Record<string, boolean>, ctx: SetupContext = NO_CONTEXT): string {
  const a = p.anthropic, o = p.openai, l = p.local;
  if (!a.enabled && !o.enabled && !l.enabled) return "Turn on at least one vetter (or remove LLM vetting below).";
  for (const [n, m, on] of [["Anthropic", a.model, a.enabled], ["OpenAI", o.model, o.enabled], ["Local", l.model, l.enabled]] as const) {
    if ((on || m) && !MODEL_RE.test(m)) return `${n}: choose the model, or enter its ID (letters, digits and . _ : / @ + -).`;
  }
  if (!EFFORT_RE.test(a.effort) || !EFFORT_RE.test(o.effort)) return "The effort is one lowercase word.";
  // Prices are optional (the built-in one, or the cost is logged as unknown); one entered needs
  // at least the input and output price.
  const price = (n: string, pr: VetPrice) => (!emptyPrice(pr) && (!pr.input || !pr.output) ? `${n}: an entered price needs at least the input and output price; leave every price empty to use the built-in one.` : "");
  const pp = price("Anthropic", a.price) || (o.auth === "key" ? price("OpenAI", o.price) : "") || capProblem(p, ctx);
  if (pp) return pp;
  if (l.enabled || l.base_url) {
    if (!LOCAL_RE.test(l.base_url)) return "Local: the address is https://host:port of the llama-server.";
  }
  if (l.tls_pin_sha256 && !HEX64_RE.test(l.tls_pin_sha256)) return "Local: the certificate pin is 64 hex digits (SHA-256 of the server's certificate).";
  if (l.model_sha256 && !HEX64_RE.test(l.model_sha256)) return "Local: the model digest is 64 hex digits.";
  if (p.egress_proxy && !PROXY_RE.test(p.egress_proxy)) return "The egress proxy is http://host:port, without a path or credentials.";
  if (!Number.isSafeInteger(p.retention_days) || p.retention_days < 1 || p.retention_days > 3650) return "Keep the votes 1 to 3650 days.";
  const need: [string, boolean][] = [["anthropic", a.enabled], ["openai", o.enabled && o.auth === "key"], ["local", l.enabled]];
  for (const [n, on] of need) if (on && !stored[n] && !newKeys[n]) return `Paste the ${n === "openai" ? "OpenAI" : n === "anthropic" ? "Anthropic" : "local server's"} key: none is stored on the bastion yet.`;
  return "";
}

let seq = 0;
function input(type: "text" | "password" | "checkbox" | "radio", value = "", placeholder = ""): HTMLInputElement {
  const el = h("input", { type, id: `vet-s${++seq}`, autocomplete: type === "password" ? "new-password" : "off", spellcheck: "false" });
  if (type === "text" || type === "password") {
    el.className = "text";
    el.value = value;
    if (placeholder) el.placeholder = placeholder;
  }
  return el;
}
function field(label: Child, el: HTMLElement, hint?: Child): HTMLElement {
  return h("div", { class: "field" }, h("label", { for: el.id }, label), el, hint ? h("p", { class: "hint muted" }, hint) : null);
}
function tick(label: Child, checked: boolean): { el: HTMLInputElement; row: HTMLElement } {
  const el = input("checkbox");
  el.checked = checked;
  return { el, row: h("label", { class: "setup-check", for: el.id }, el, h("span", null, label)) };
}
function choose(id: string, options: [string, string][], value: string): HTMLSelectElement {
  // A value the list does not offer (an effort signed earlier) stays selected, said as such:
  // reading the form back must never change a setting the owner did not touch.
  const all = options.some(([v]) => v === value) ? options : [...options, [value, `${value} (as set up)`] as [string, string]];
  const s = h("select", { class: "text", id: `vet-s${++seq}-${id}` }, all.map(([v, l]) => h("option", { value: v }, l)));
  s.value = value;
  return s;
}
function link(href: string, text: string): HTMLAnchorElement {
  const a = h("a", null, text);
  a.href = href;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}

/** "" is not sent: the provider applies the model's own default effort (the default here). */
export const DEFAULT_EFFORT_LABEL = "The model's default";
export const ANTHROPIC_EFFORTS = ["low", "medium", "high", "xhigh", "max"] as const;
const ANTHROPIC_EFFORT: [string, string][] = [["", DEFAULT_EFFORT_LABEL], ...ANTHROPIC_EFFORTS.map((e): [string, string] => [e, e])];
const OPENAI_EFFORT: [string, string][] = [["", DEFAULT_EFFORT_LABEL], ["minimal", "minimal"], ["low", "low"], ["medium", "medium"], ["high", "high"]];

/** The key field of one vetter: says whether a key is stored and where to make one. */
function keyField(label: string, stored: boolean, where: Child): { el: HTMLInputElement; row: HTMLElement } {
  const el = input("password", "", stored ? "stored on the bastion: leave empty to keep it" : "paste the key");
  el.dataset["vetKey"] = label;
  return {
    el,
    row: field(
      stored ? `${label} (stored)` : label,
      el,
      [stored ? "A key is stored on the bastion. Leave this empty to keep it, or paste a new one to replace it. " : "", where, " It is sealed to the bastion's maintenance runner in this browser: the broker never sees it."],
    ),
  };
}

/** What the form says about a model's built-in price (and a cap that needs one). */
export function builtinWords(ctx: SetupContext, vetter: string, model: string): string {
  if (!model) return "Enter the model to see its built-in price.";
  const b = builtinPrice(ctx.builtin, vetter, model);
  if (b) {
    const long = b.long_prompt_tokens ? ` (prompts above ${b.long_prompt_tokens.toLocaleString("en")} tokens: input ${b.long_input} · output ${b.long_output})` : "";
    return `Built-in price for ${model}: ${priceText(b)}${long}; ${b.source}. Leave these fields empty to use it.`;
  }
  const cap = ctx.caps[vetter] ?? 0;
  return cap > 0
    ? `No built-in price for ${model}, and a monthly cap of USD ${cap} is set: enter the price here, or the setup is refused (a cap cannot count calls of unknown cost).`
    : `No built-in price for ${model}: without one entered here, each call is logged with its tokens and an unknown cost (not 0).`;
}

/** One vetter's price fields, folded under "Override prices" with the built-in price shown. */
function priceFields(p: VetPrice, cacheWrite: boolean, vetter: string, env: FormEnv, model: () => string) {
  const input_ = input("text", p.input, "e.g. 3");
  const output = input("text", p.output, "e.g. 15");
  const read = input("text", p.cache_read, "none");
  const write = input("text", p.cache_write, "none");
  for (const el of [input_, output, read, write]) el.inputMode = "decimal";
  const builtin = h("p", { class: "hint muted", "data-vet-builtin": vetter });
  const refresh = () => (builtin.textContent = vt(builtinWords(env.context(), vetter, model())));
  refresh();
  env.listen(refresh);
  const row = h(
    "details",
    { class: "setup-more vet-price-override", "data-vet-prices": vetter },
    h("summary", null, "Override prices"),
    builtin,
    h(
      "div",
      { class: "vet-prices" },
      field("Input price", input_),
      field("Output price", output),
      field("Cached input price", read),
      cacheWrite ? field("Cache write price", write) : null,
      h("p", { class: "hint muted" }, "US dollars per million tokens, from the provider's pricing page. Optional: an entered price replaces the built-in one. Each call's cost is logged with it; spending caps count it."),
    ),
  );
  // Open when a price was entered before, so that what will be signed is in view.
  (row as HTMLDetailsElement).open = !emptyPrice(p);
  const read_ = (who: string): VetPrice => ({
    input: normalPrice(input_.value, `${who} input price`),
    output: normalPrice(output.value, `${who} output price`),
    cache_read: normalPrice(read.value, `${who} cached input price`, true),
    cache_write: cacheWrite ? normalPrice(write.value, `${who} cache write price`, true) : "",
  });
  return { row, read: read_, refresh };
}

/** What the form needs from the page around it. */
export interface FormEnv {
  /** The caps and the built-in prices as the page last loaded them. */
  context(): SetupContext;
  /** Called again whenever the page's context changes. */
  listen(fn: () => void): void;
  /** The models a vetter's stored key can use (absent: no list, the model is typed). */
  models?(provider: string): Promise<ModelsView>;
}
const NO_ENV: FormEnv = { context: () => NO_CONTEXT, listen: () => {} };

/** The value of the "Other…" choice: it cannot be a model ID (MODEL_RE). */
export const OTHER_MODEL = "_other";

/** The Model field: a typed ID, or — once the vetter's key is stored and the vetting service
 * lists the models it can use — a choice among them, newest first, with "Other…" for a typed ID
 * (decision 261201-100000-04). Whatever is chosen is still checked against MODEL_RE. */
interface ModelChooser {
  row: HTMLElement;
  /** The model ID as chosen or typed. */
  value(): string;
  /** The listed model chosen (undefined for a typed one). */
  chosen(): ModelInfo | undefined;
  onChange(fn: () => void): void;
  /** What the field says while there is no list (the list's own words win once it is there). */
  idleNote(text: string): void;
  /** Set the list aside (true: a plain text field, keeping the chosen ID), or bring it back. */
  suspend(on: boolean): void;
}

function modelChooser(label: string, text: HTMLInputElement, idle: string, load?: () => Promise<ModelsView>): ModelChooser {
  const select = h("select", { class: "text", id: `vet-s${++seq}-model`, "data-vet-models": "" });
  select.hidden = true;
  const lab = h("label", { for: text.id }, label);
  const note = h("p", { class: "hint muted", "data-vet-models-note": "" });
  const listeners: (() => void)[] = [];
  let models: ModelInfo[] = [];
  let listed = false;
  let suspended = false;
  let listNote = "";
  let idleText = idle;
  const fire = () => listeners.forEach((fn) => fn());
  const otherShown = () => !listed || suspended || select.value === OTHER_MODEL;
  const say = (t: string) => (note.textContent = vt(t));
  const sync = () => {
    text.hidden = !otherShown();
    select.hidden = !listed || suspended;
    lab.htmlFor = select.hidden ? text.id : select.id;
    if (listed && !suspended) text.setAttribute("aria-label", "Model ID (other)");
    else text.removeAttribute("aria-label");
  };
  say(load ? "Loading the models your key can use…" : idleText);
  select.addEventListener("change", () => {
    sync();
    if (select.value === OTHER_MODEL) text.focus();
    fire();
  });
  text.addEventListener("input", fire);
  const apply = (v: ModelsView) => {
    const ms = (v.models ?? []).filter((m) => typeof m?.id === "string" && MODEL_RE.test(m.id));
    if (!v.available || !ms.length) {
      say(`No list of models${v.reason ? `: ${v.reason}` : " (the provider listed none)"}. Type the model ID.`);
      return;
    }
    models = ms;
    const current = text.value.trim();
    // No model chosen yet: nothing is preselected (the owner picks one; the check asks for it).
    const none = current ? [] : [h("option", { value: "" }, "Choose a model")];
    replace(select, [...none, ...ms.map((m) => h("option", { value: m.id }, vt(modelLabel(m)))), h("option", { value: OTHER_MODEL }, "Other…")]);
    select.value = ms.some((m) => m.id === current) ? current : current ? OTHER_MODEL : "";
    listed = true;
    sync();
    const extra = [v.truncated ? "the list was cut" : "", v.filtered ? `${v.filtered} that are not text models left out` : ""].filter(Boolean).join("; ");
    listNote = `The ${ms.length} model${ms.length === 1 ? "" : "s"} your key can use, newest first${extra ? ` (${extra})` : ""}. “Other…” takes another model ID.`;
    if (!suspended) say(listNote);
    fire();
  };
  if (load)
    load().then(apply, () => {
      say("The list of models is not available from this broker: type the model ID.");
    });
  return {
    row: h("div", { class: "field vet-model" }, lab, select, text, note),
    value: () => (otherShown() ? text.value.trim() : select.value),
    chosen: () => (otherShown() ? undefined : models.find((m) => m.id === select.value)),
    onChange: (fn) => listeners.push(fn),
    idleNote: (t) => {
      idleText = t;
      if ((!listed && !load) || suspended) say(t);
    },
    suspend: (on) => {
      if (on === suspended) return;
      if (on && listed && select.value !== OTHER_MODEL) text.value = select.value;
      suspended = on;
      if (!on && listed) {
        const current = text.value.trim();
        select.value = models.some((m) => m.id === current) ? current : current ? OTHER_MODEL : "";
        say(listNote);
      } else if (on) say(idleText);
      sync();
      fire();
    },
  };
}

/** Sets an effort select's choices to the model's default and `levels`. The current choice
 * stays when it is offered; otherwise `keep` (the effort the installed model was set up with)
 * stays as "(as set up)", and anything else falls back to the model's default. `restore`
 * (the installed model was chosen again) brings `keep` back instead of the current choice. */
export function fitEfforts(sel: HTMLSelectElement, levels: readonly string[], keep: string | null, restore = false): void {
  const value = restore && keep !== null ? keep : sel.value;
  const opts: [string, string][] = [["", DEFAULT_EFFORT_LABEL], ...levels.map((e): [string, string] => [e, e])];
  let next = opts.some(([v]) => v === value) ? value : "";
  if (!next && value && keep === value) {
    opts.push([value, `${value} (as set up)`]);
    next = value;
  }
  replace(sel, opts.map(([v, l]) => h("option", { value: v }, l)));
  sel.value = next;
}

/** The setup form: the complete configuration, prefilled from what is installed. */
export function setupForm(v: SetupView, label: string, run: (label: string, collect: () => Collected) => HTMLElement, env: FormEnv = NO_ENV): Child[] {
  const info: VettingInfo | null | undefined = v.vetting;
  const cur: VettingParams = info?.params ?? DEFAULT_VETTING;
  const stored = info?.keys ?? {};

  // The model list needs the key on the bastion: before it is stored, the ID is typed.
  const listFor = (vetter: string, on: boolean) => (on && stored[vetter] && env.models ? () => env.models!(vetter) : undefined);
  const laterNote = "Once the vetting service runs with the key (after this setup has run), the models it can use are listed here: run the setup again to choose one.";

  const aOn = tick("Ask Anthropic", cur.anthropic.enabled);
  const aModel = input("text", cur.anthropic.model, "e.g. claude-sonnet-5-5");
  const aChooser = modelChooser("Model", aModel, laterNote, listFor("anthropic", true));
  const aEffort = choose("a-effort", ANTHROPIC_EFFORT, cur.anthropic.effort);
  const aEffortNote = h("p", { class: "hint muted", "data-vet-effort-note": "anthropic" });
  const aPrice = priceFields(cur.anthropic.price, true, "anthropic", env, () => aChooser.value());
  let lastModel = cur.anthropic.model;
  aChooser.onChange(() => {
    // A model from the list says which effort levels it takes; a typed one may take any. The
    // installed model chosen again brings back the effort it was set up with.
    const levels = modelEfforts(aChooser.chosen());
    const model = aChooser.value();
    const installed = model === cur.anthropic.model;
    fitEfforts(aEffort, levels ?? ANTHROPIC_EFFORTS, installed ? cur.anthropic.effort : null, installed && lastModel !== model);
    lastModel = model;
    aEffortNote.textContent = levels && !levels.length ? "This model takes no effort setting: its own default applies." : "";
    aPrice.refresh();
  });
  const aKey = keyField("Anthropic API key", !!stored["anthropic"], ["Create one in the Anthropic Console: ", link("https://console.anthropic.com/settings/keys", "console.anthropic.com → Settings → API keys"), ". A workspace of its own with a spending limit is a good idea."]);

  const oOn = tick("Ask OpenAI", cur.openai.enabled);
  const oPlan = input("radio");
  const oKeyAuth = input("radio");
  oPlan.name = oKeyAuth.name = `vet-auth-${seq}`;
  oPlan.value = "chatgpt";
  oKeyAuth.value = "key";
  (cur.openai.auth === "key" ? oKeyAuth : oPlan).checked = true;
  const oModel = input("text", cur.openai.model, "e.g. gpt-6.2-astra");
  const planNote = "On the ChatGPT plan there is no list of models: type the model ID.";
  const oChooser = modelChooser("Model", oModel, cur.openai.auth === "key" ? laterNote : planNote, listFor("openai", cur.openai.auth === "key"));
  const oEffort = choose("o-effort", OPENAI_EFFORT, cur.openai.effort);
  const oPrice = priceFields(cur.openai.price, false, "openai", env, () => oChooser.value());
  oChooser.onChange(oPrice.refresh);
  const oKey = keyField("OpenAI API key", !!stored["openai"], ["Create one on the OpenAI platform: ", link("https://platform.openai.com/api-keys", "platform.openai.com → API keys"), "."]);
  const keyPart = h("div", { class: "vet-openai-key" }, oPrice.row, oKey.row);
  const planPart = h(
    "p",
    { class: "hint muted vet-openai-plan" },
    "Votes count against your ChatGPT plan's usage limits instead of API credit, and cost nothing in money. After this task has run, sign in with ChatGPT on this page (a passkey approval). Requests sent this way may fall under your ChatGPT account's data controls: check “Improve the model for everyone” under ChatGPT → Settings → Data controls.",
  );
  const authChanged = () => {
    keyPart.hidden = !oKeyAuth.checked;
    planPart.hidden = !oPlan.checked;
    oChooser.idleNote(oKeyAuth.checked ? laterNote : planNote);
    // The key's list means nothing on the plan: a plain text field there.
    oChooser.suspend(!oKeyAuth.checked);
  };
  oPlan.addEventListener("change", authChanged);
  oKeyAuth.addEventListener("change", authChanged);
  authChanged();

  const lOn = tick("Ask the local model (llama-server on your network)", cur.local.enabled);
  const lURL = input("text", cur.local.base_url, "https://192.0.2.30:8443");
  const lModel = input("text", cur.local.model, "the id GET /v1/models reports");
  const lChooser = modelChooser("Model ID", lModel, "Once the server's key is stored on the bastion, the models the server lists appear here.", listFor("local", cur.local.enabled));
  const lPin = input("text", cur.local.tls_pin_sha256, "64 hex digits, or empty");
  const lDigest = input("text", cur.local.model_sha256, "64 hex digits, or empty");
  const lKey = keyField("Local server key", !!stored["local"], ["The key llama-server was started with (", h("code", null, "--api-key"), "); docs/LLM-VETTING.md §9 shows how to serve the model."]);

  const proxy = input("text", cur.egress_proxy, "http://proxy.example:3128, or empty for direct");
  const days = input("text", String(cur.retention_days), "365");
  days.inputMode = "numeric";

  const section = (title: string, on: { row: HTMLElement; el: HTMLInputElement }, ...body: Child[]) => {
    const inner = h("div", { class: "vet-setup-body" }, body);
    const sync = () => (inner.hidden = !on.el.checked);
    on.el.addEventListener("change", sync);
    sync();
    return h("fieldset", { class: "vet-setup-vetter" }, h("legend", null, title), on.row, inner);
  };

  const keys = [aKey.el, oKey.el, lKey.el];
  const collect = (): Collected => {
    const p: VettingParams = {
      anthropic: { enabled: aOn.el.checked, model: aChooser.value(), effort: aEffort.value, price: aOn.el.checked || aChooser.value() ? aPrice.read("Anthropic") : { input: "", output: "", cache_read: "", cache_write: "" } },
      openai: {
        enabled: oOn.el.checked,
        auth: oKeyAuth.checked ? "key" : "chatgpt",
        model: oChooser.value(),
        effort: oEffort.value,
        price: oKeyAuth.checked && (oOn.el.checked || oChooser.value()) ? oPrice.read("OpenAI") : { input: "", output: "", cache_read: "", cache_write: "" },
      },
      local: {
        enabled: lOn.el.checked,
        base_url: lURL.value.trim(),
        model: lChooser.value(),
        tls_pin_sha256: lPin.value.trim().toLowerCase().replace(/^sha256:/, "").replace(/:/g, ""),
        model_sha256: lDigest.value.trim().toLowerCase(),
      },
      egress_proxy: proxy.value.trim(),
      retention_days: Number(days.value.trim()),
      anthropic_key: false,
      openai_key: false,
      local_key: false,
    };
    if (String(p.retention_days) !== days.value.trim()) throw new Invalid("Keep the votes a whole number of days, 1 to 3650.");
    // Keys only for vetters that are on and use one; a key typed for another is not sent.
    const typed: Record<string, string> = {};
    if (p.anthropic.enabled) typed["anthropic"] = aKey.el.value;
    if (p.openai.enabled && p.openai.auth === "key") typed["openai"] = oKey.el.value;
    if (p.local.enabled) typed["local"] = lKey.el.value;
    const secrets = keySecrets(typed);
    p.anthropic_key = "anthropic_key" in secrets;
    p.openai_key = "openai_key" in secrets;
    p.local_key = "local_key" in secrets;
    const problem = vettingProblem(p, stored, { anthropic: p.anthropic_key, openai: p.openai_key, local: p.local_key }, env.context());
    if (problem) throw new Invalid(problem);
    return {
      params: p as unknown as Record<string, unknown>,
      secrets: Object.keys(secrets).length ? secrets : undefined,
      summary: setupSummary(p, info),
      onPrepared: () => keys.forEach((k) => (k.value = "")),
    };
  };

  const form: Child[] = [
    section("Anthropic", aOn, aChooser.row, h("div", { class: "field" }, h("label", { for: aEffort.id }, "Effort"), aEffort, aEffortNote), aPrice.row, aKey.row),
    section(
      "OpenAI",
      oOn,
      h(
        "div",
        { class: "field", role: "radiogroup", "aria-label": "How OpenAI is paid" },
        h("label", { class: "setup-check", for: oPlan.id }, oPlan, h("span", null, "My ChatGPT plan (Sign in with ChatGPT)")),
        h("label", { class: "setup-check", for: oKeyAuth.id }, oKeyAuth, h("span", null, "An API key (billed per call)")),
      ),
      oChooser.row,
      field("Reasoning effort", oEffort),
      planPart,
      keyPart,
    ),
    section("Local model", lOn, field("Address", lURL), lChooser.row, field("Certificate pin (SHA-256)", lPin, "Then only that certificate is accepted (llama-server's is usually self-signed)."), field("Model file digest (SHA-256)", lDigest, "Logged with every call, so that the data says which model answered."), lKey.row),
    h(
      "details",
      { class: "setup-more", "data-keep": "vet-more" },
      h("summary", null, "More: egress proxy, how long votes are kept"),
      field("Egress proxy for the cloud providers", proxy, "Set it if the bastion reaches the internet only through a proxy."),
      field("Keep votes (days)", days, "For requests whose organisation setting is not known yet; each organisation's own setting applies otherwise."),
    ),
    info?.problem ? h("p", { class: "warn" }, vt(info.problem)) : null,
    run(label, collect),
  ];
  return form;
}

function setupSummary(p: VettingParams, info: VettingInfo | null | undefined): Child[] {
  const lines: Child[] = [];
  const keyNote = (now: boolean) => (now ? "a new key, sealed to the bastion's runner" : "the key stored on the bastion");
  if (p.anthropic.enabled) lines.push(h("p", null, "Anthropic: model ", h("bdi", { class: "val" }, vt(p.anthropic.model)), `, effort ${p.anthropic.effort || "the model's default"}, ${keyNote(p.anthropic_key)}.`));
  if (p.openai.enabled)
    lines.push(
      h(
        "p",
        null,
        "OpenAI: model ",
        h("bdi", { class: "val" }, vt(p.openai.model)),
        `, effort ${p.openai.effort || "the model's default"}, `,
        p.openai.auth === "chatgpt" ? "on your ChatGPT plan (sign in afterwards on this page)." : `${keyNote(p.openai_key)}.`,
      ),
    );
  if (p.local.enabled) lines.push(h("p", null, "Local: ", h("bdi", { class: "val" }, vt(p.local.model)), " at ", h("bdi", { class: "val" }, vt(p.local.base_url)), p.local.tls_pin_sha256 ? ", certificate pinned" : "", `, ${keyNote(p.local_key)}.`));
  const off = [p.anthropic.enabled ? null : "Anthropic", p.openai.enabled ? null : "OpenAI", p.local.enabled ? null : "local"].filter(Boolean);
  if (off.length) lines.push(h("p", { class: "muted" }, `Not asked: ${off.join(", ")}.`));
  return [
    h("p", { class: "headline pos" }, info?.installed ? "Change the LLM vetting setup on the bastion." : "Install LLM vetting on the bastion."),
    lines,
    h("p", { class: "warn" }, "Request metadata of every organisation in shadow mode is then sent to the vetters it allows. The votes are only recorded; they never decide a request and are not shown on approval cards."),
  ];
}

function removeForm(v: SetupView, label: string, run: (label: string, collect: () => Collected) => HTMLElement): Child[] {
  // Only leftovers (votes kept earlier, an interrupted removal): finishing means deleting them.
  const leftovers = !!v.vetting?.leftovers && !v.vetting.installed;
  const keep = tick("Keep the recorded votes (and the aqmas-vet account)", !leftovers);
  return [
    leftovers ? h("p", { class: "muted" }, "LLM vetting is not installed, but files of an earlier installation are still on the bastion (recorded votes, or a removal that was interrupted). Running this removes them.") : null,
    keep.row,
    run(label, () => ({
      params: { keep_data: keep.el.checked },
      summary: [
        h("p", { class: "headline neg" }, "Remove LLM vetting from the bastion."),
        h("p", null, "The broker stops sending anything; the service, its configuration and the API keys are deleted, and a ChatGPT sign-in is revoked."),
        h("p", { class: keep.el.checked ? "" : "warn" }, keep.el.checked ? "The votes recorded so far stay in /var/lib/aqmas-vet." : "The votes recorded so far are deleted for good."),
      ],
    })),
  ];
}

/** The two vetting tasks as cards (the Setup page's machinery: Run… → check → passkey). */
export class VettingSetupPanel {
  readonly el = h("div", { class: "setup vet-setup-tasks", "data-vet": "setup-tasks" });
  private page: SetupPage;
  /** The current setup form's refreshers (a new form replaces them). */
  private listeners: (() => void)[] = [];

  constructor(
    api: Api,
    auth: Authenticator,
    hooks: { signedOut(): void; changed?(): void; pollMs?: number; idleMs?: number; context?(): SetupContext },
  ) {
    const env: FormEnv = {
      context: () => hooks.context?.() ?? NO_CONTEXT,
      listen: (fn) => this.listeners.push(fn),
      models: (provider) => loadModels(api, provider),
    };
    this.page = new SetupPage(this.el, api, auth, {
      openMigration: () => {},
      openUpdate: () => {},
      signedOut: () => hooks.signedOut(),
      changed: () => hooks.changed?.(),
      pollMs: hooks.pollMs,
      idleMs: hooks.idleMs ?? 15_000,
      groups: ["vetting"],
      formKey: (t, v) => (t.id === "vetting-setup" || t.id === "vetting-remove" ? [v.vetting, v.secrets_key] : null),
      form: (t: SetupTask, v: SetupView, can: boolean, label: string, run) => {
        if (!can) return [];
        if (t.id === "vetting-setup") {
          this.listeners = [];
          const f = setupForm(v, label, run, env);
          return t.state === "done" ? [h("details", { class: "setup-more", "data-keep": "again" }, h("summary", null, "Change the setup"), f)] : f;
        }
        if (t.id === "vetting-remove") return [h("details", { class: "setup-more", "data-keep": "again" }, h("summary", null, "Remove…"), removeForm(v, "Remove…", run))];
        return undefined;
      },
    });
  }

  /** The page's caps or price table changed: the form's notes follow. */
  contextChanged(): void {
    for (const fn of this.listeners) fn();
  }

  start(): void {
    this.page.start();
  }
  stop(): void {
    this.page.stop();
  }
  refresh(): void {
    void this.page.refresh();
  }
}

// ---- the ChatGPT sign-in ----

export interface SignHooks {
  /** The page's Prepare → check → Confirm with passkey panel. `back` returns from a cancel or
   * a failure, `after` follows a success, `done` words the result. */
  sign(box: HTMLElement, a: VettingAction, back: () => void, done: (v: VettingView) => string, after: () => void): void;
  /** true when the error was handled (signed out). */
  failed(e: unknown): boolean;
}

/** The result of a sign-in or sign-out, in words. */
export function signInWords(v: VettingView, signingIn: boolean): string {
  const r = v.sign_in;
  if (!r) return signingIn ? "Signed in." : "Signed out.";
  if (!signingIn) return r.revoked ? "Signed out: the sign-in was revoked at OpenAI." : r.note ? `Signed out. ${r.note}` : "Signed out.";
  const parts = [`Signed in to ChatGPT${r.account ? ` as ${r.account}` : ""}.`];
  parts.push(r.test_ok ? r.test || "The test call worked." : `But the test call failed: ${r.test || "no answer"}. The plan may not accept the vetter's request; the OpenAI votes will show the errors.`);
  if (r.note) parts.push(r.note);
  return parts.join(" ");
}

/** Settings → Shadow votes: the OpenAI vetter's ChatGPT sign-in. Built once; a status refresh
 * only changes the state line, never a sign-in the owner is in the middle of. */
export class ChatGPTPanel {
  readonly el = h("section", { class: "card vet-section vet-chatgpt", "data-vet": "chatgpt", "aria-labelledby": "vet-chatgpt-h" });
  private state = h("p", { class: "vet-chatgpt-state", "data-vet": "chatgpt-state" });
  private box = h("div", { class: "vet-chatgpt-flow" });
  private busy = false;
  private hl: Health | null = null;

  constructor(
    private api: Api,
    private hooks: SignHooks,
  ) {
    this.el.hidden = true;
    replace(this.el, h("h3", { id: "vet-chatgpt-h" }, "OpenAI on your ChatGPT plan"), this.state, this.box);
    this.idle();
  }

  /** The vetting health changed. */
  update(hl: Health | null): void {
    this.hl = hl;
    this.el.hidden = !hl?.chatgpt;
    const si = hl?.chatgpt;
    this.state.className = `vet-chatgpt-state ${si?.signed_in ? "pos" : "warn"}`;
    this.state.textContent = !si ? "" : si.signed_in ? `Signed in${si.account ? ` as ${si.account}` : ""}.${si.error ? ` Renewal problem: ${si.error}` : ""}` : `Not signed in${si.error && si.error !== "not signed in" ? `: ${si.error}` : ""}. The OpenAI vetter is not called until you sign in.`;
    if (!this.busy) this.idle();
  }

  private idle(): void {
    this.busy = false;
    const signedIn = !!this.hl?.chatgpt?.signed_in;
    const start = h("button", { type: "button", class: `btn ${signedIn ? "" : "approve"}`, "data-vet-action": "chatgpt-start" }, signedIn ? "Sign in again…" : "Sign in with ChatGPT…");
    start.addEventListener("click", () => void this.begin());
    const out = h("button", { type: "button", class: "btn deny", "data-vet-action": "chatgpt-signout" }, "Sign out…");
    out.addEventListener("click", () => {
      this.busy = true;
      this.hooks.sign(this.box, signOutAction(), () => this.idle(), (v) => signInWords(v, false), () => this.idle());
    });
    replace(this.box, h("div", { class: "actions" }, start, signedIn ? out : null));
  }

  private async begin(): Promise<void> {
    this.busy = true;
    replace(this.box, h("p", { class: "spinner", role: "status" }, "Starting the sign-in…"));
    let st: ChatGPTStart;
    try {
      st = await startChatGPT(this.api);
    } catch (e) {
      if (this.hooks.failed(e)) return;
      const back = h("button", { type: "button", class: "btn" }, "Back");
      back.addEventListener("click", () => this.idle());
      replace(this.box, h("p", { class: "error", role: "alert" }, vt(e instanceof ApiError ? e.message : explainError(e))), h("div", { class: "actions" }, back));
      return;
    }
    this.paste(st, "");
  }

  /** Step 1 opens the address; step 2 takes the address the browser landed on. */
  private paste(st: ChatGPTStart, message: string, value = ""): void {
    const until = Date.parse(st.expires_at);
    const open = link(st.authorize_url, "Open the ChatGPT sign-in");
    open.className = "btn approve";
    open.dataset["vet"] = "chatgpt-open";
    const pasted = h("input", { type: "text", class: "text", id: `vet-s${++seq}`, autocomplete: "off", spellcheck: "false", placeholder: "http://127.0.0.1:…/auth/callback?code=…&state=…", "data-vet": "chatgpt-callback" });
    pasted.value = value;
    const err = h("p", { class: "error", role: "alert" }, message);
    const cancel = h("button", { type: "button", class: "btn" }, "Cancel");
    cancel.addEventListener("click", () => this.idle());
    const finish = h("button", { type: "button", class: "btn approve", "data-vet-action": "chatgpt-finish" }, "Finish sign-in…");
    finish.addEventListener("click", async () => {
      const problem = callbackProblem(pasted.value);
      if (problem) {
        err.textContent = problem;
        return;
      }
      if (Number.isFinite(until) && Date.now() > until) {
        err.textContent = "This sign-in has expired (15 minutes). Start again.";
        return;
      }
      let a: VettingAction;
      try {
        a = await signInAction(st.attempt, pasted.value);
      } catch (e) {
        err.textContent = vt(explainError(e));
        return;
      }
      // Back from a refusal returns to the paste step: an address that was not this sign-in's
      // leaves the attempt open.
      this.hooks.sign(this.box, a, () => this.paste(st, "", pasted.value), (v) => signInWords(v, true), () => this.idle());
    });
    replace(
      this.box,
      h(
        "ol",
        { class: "vet-steps" },
        h("li", null, "Open the sign-in in a browser that is signed in to the ChatGPT account whose plan should pay for the votes, and allow access, including token sharing. ", open),
        h(
          "li",
          null,
          "The browser is then sent to an http://127.0.0.1:… address that does not load. Copy that whole address from the address bar and paste it here:",
          h("div", { class: "field" }, h("label", { for: pasted.id }, "Address the browser landed on"), pasted),
        ),
        h("li", null, "Finish: your passkey approves adding OpenAI as a destination; the vetting service checks the sign-in, stores it on the bastion and makes one test call."),
      ),
      Number.isFinite(until) ? h("p", { class: "muted" }, "This sign-in expires in ", h("time", { "data-vet-until": String(until) }, countdown(until)), ".") : null,
      err,
      h("div", { class: "actions" }, cancel, finish),
    );
  }
}
