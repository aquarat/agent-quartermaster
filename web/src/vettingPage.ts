// Settings → Shadow votes (docs/LLM-VETTING.md §8): what the three LLM vetters said about the
// requests, for study only. No vote is ever shown on an approval card, and nothing here
// decides anything. Every server value goes in as text (h() and textContent); the models'
// free-text notes only inside a folded, labelled <details>.

import { ApiError, type Api } from "./api";
import type { Part } from "./canonical";
import { h, replace, type Child } from "./dom";
import { explainError, nothingChanged } from "./flows";
import { ago, countdown, visibleText as vt } from "./format";
import {
  AGREEMENT_HEADERS,
  CLOUD_VETTERS,
  FILTERS,
  PROMPTS,
  RISKS,
  SUMMARY_HEADERS,
  VETTERS,
  VET_GROUPS,
  VET_MAX_RETENTION_DAYS,
  agreementCells,
  capAction,
  capRoute,
  choiceProblem,
  completeVetting,
  concernWords,
  defaultPeriod,
  dollars,
  exportHref,
  exportName,
  groupWords,
  labelWords,
  ms,
  needsPasskey,
  outcomeWords,
  parseUSD,
  prepareVetting,
  priceWords,
  purgeAction,
  query,
  replayRequest,
  riskWords,
  scopeAction,
  scopeChanged,
  skipWords,
  storyWords,
  summaryCells,
  turnOnAction,
  usd,
  widens,
  type CallDetail,
  type Case,
  type CaseSummary,
  type Compare,
  type ReplayRequest,
  type Run,
  type ScopeChoice,
  type ScopeView,
  type Summary,
  type VettingAction,
  type VettingView,
} from "./vetting";
import { ChatGPTPanel, VettingSetupPanel, byHandNote, credentialWords, needsSetup, onPlan } from "./vettingSetup";
import type { Authenticator } from "./webauthn";

export interface VettingHooks {
  signedOut(): void;
  /** Status poll interval (tests shorten it). */
  pollMs?: number;
  /** How often the setup tasks are re-read while nothing runs (default 15 s). */
  setupIdleMs?: number;
}

/** Shown where the votes of an undecided request would be: they could sway the decision. */
export const VOTES_WITHHELD = "Votes are shown once you have decided this request (or after 48 hours), so that they cannot influence your decision.";
export const NOTE_LABEL ="Model note (written by a model that read the requester's text; it can be manipulated)";
const POLL_MS = 30_000;

function explain(e: unknown): string {
  if (e instanceof ApiError && e.status === 409 && /not installed|socket/i.test(e.message)) return "Vetting is not installed on this broker.";
  return explainError(e);
}

function parts(ps: Part[]): Child[] {
  return ps.map((p) => (typeof p === "string" ? p : h("bdi", { class: "val" }, vt(p.value))));
}

function table(caption: string, headers: string[], rows: Child[][], cls = ""): HTMLElement {
  return h(
    "div",
    { class: "vet-table-wrap", tabindex: "0", role: "region", "aria-label": caption },
    h(
      "table",
      { class: `vet-table${cls ? ` ${cls}` : ""}` },
      h("caption", null, caption),
      h("thead", null, h("tr", null, headers.map((x) => h("th", null, x)))),
      h("tbody", null, rows.map((r) => h("tr", null, r.map((c) => h("td", null, c))))),
    ),
  );
}

function dateInput(id: string, value: string): HTMLInputElement {
  const i = h("input", { type: "date", id, class: "text", value });
  return i;
}

function select(id: string, options: [value: string, label: string][], value = ""): HTMLSelectElement {
  const s = h("select", { class: "text", id }, options.map(([v, l]) => h("option", { value: v }, vt(l))));
  s.value = value;
  return s;
}

function field(id: string, label: Child, control: HTMLElement, hint?: string): HTMLElement {
  return h("div", { class: "field" }, h("label", { for: id }, label), control, hint ? h("span", { class: "hint muted" }, hint) : null);
}

function check(id: string, value: string, label: Child, checked: boolean): [HTMLElement, HTMLInputElement] {
  const box = h("input", { type: "checkbox", id, value, checked });
  return [h("label", { class: "vet-check", for: id }, box, h("span", null, label)), box];
}

function checked(boxes: HTMLInputElement[]): string[] {
  return boxes.filter((b) => b.checked).map((b) => b.value);
}

function when(iso: string | undefined): Child {
  if (!iso) return "never";
  const t = Date.parse(iso);
  return Number.isFinite(t) ? h("time", { datetime: iso, title: vt(iso) }, ago(t)) : vt(iso);
}

function lastError(m: Record<string, string> | null, n: string): Child {
  const e = m?.[n];
  return e ? h("bdi", null, vt(e)) : "–";
}

function scopeName(v: VettingView | null, id: string): string {
  if (!id) return "every scope";
  const s = (v?.scopes ?? []).find((x) => x.scope === id);
  return s ? s.label || s.scope : id;
}

/** Pretty-printed JSON as text (never parsed as markup). */
function jsonBlock(value: unknown): HTMLElement {
  const pre = h("pre", { class: "cmd vet-json" });
  pre.textContent = vt(JSON.stringify(value ?? null, null, 2));
  return pre;
}

export class VettingPage {
  private view: VettingView | null = null;
  private stopped = true;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private ticker: ReturnType<typeof setInterval> | undefined;
  private period = defaultPeriod();
  private banner = h("p", { class: "vet-banner", role: "status", "aria-live": "polite" }, "Loading…");
  /** The result of the last change (the form it came from is redrawn). */
  private notice = h("p", { class: "vet-notice", role: "status", "aria-live": "polite", "data-vet": "notice" });
  private statusBox = h("div", { class: "vet-block", "data-vet": "status" });
  private summaryBox = h("div", { class: "vet-block", "data-vet": "summary" });
  private casesBox = h("div", { class: "vet-block", "data-vet": "cases" });
  private runsBox = h("div", { class: "vet-block", "data-vet": "runs" });
  private settingsBox = h("div", { class: "vet-block", "data-vet": "settings" });
  /** The setup tasks (install, change, remove) and the ChatGPT sign-in: built once, so that a
   * status refresh never clears a form or a sign-in the owner is in the middle of. */
  private setupPanel: VettingSetupPanel;
  private chatgpt: ChatGPTPanel;
  private setupBox: HTMLDetailsElement;
  private byHand = byHandNote();
  private setupNeeded = false;
  private body: HTMLElement;
  private built = false;

  constructor(
    private root: HTMLElement,
    private api: Api,
    private auth: Authenticator,
    private hooks: VettingHooks,
  ) {
    this.setupPanel = new VettingSetupPanel(api, auth, {
      signedOut: () => this.signedOut(),
      changed: () => void this.load(true),
      pollMs: hooks.pollMs,
      idleMs: hooks.setupIdleMs,
      context: () => ({ caps: this.view?.caps ?? {}, builtin: this.view?.builtin_prices ?? null }),
    });
    this.chatgpt = new ChatGPTPanel(api, {
      sign: (box, a, back, done, after) => this.signPanel(box, a, back, done, after),
      failed: (e) => this.failed(e),
    });
    const toSetup = h("a", null, "Settings → Setup");
    toSetup.href = "#/setup";
    this.setupBox = h(
      "details",
      { class: "vet-setup", "data-vet": "setup" },
      h("summary", null, "Set up or change LLM vetting"),
      h("p", { class: "muted" }, "Which vetters are asked, with which models and keys. Each change is one passkey approval, carried out by the bastion's maintenance runner (like the tasks under ", toSetup, ")."),
    );
    this.body = h(
      "div",
      { class: "vet-body" },
      h("section", { class: "card vet-section", "aria-labelledby": "vet-status-h" }, h("h3", { id: "vet-status-h" }, "Status"), this.statusBox, this.setupBox),
      this.chatgpt.el,
      h("section", { class: "card vet-section", "aria-labelledby": "vet-summary-h" }, h("h3", { id: "vet-summary-h" }, "Summary"), this.summaryBox),
      h("section", { class: "card vet-section", "aria-labelledby": "vet-cases-h" }, h("h3", { id: "vet-cases-h" }, "Cases"), this.casesBox),
      h("section", { class: "card vet-section", "aria-labelledby": "vet-runs-h" }, h("h3", { id: "vet-runs-h" }, "Replays"), this.runsBox),
      h("section", { class: "card vet-section", "aria-labelledby": "vet-settings-h" }, h("h3", { id: "vet-settings-h" }, "Settings"), this.settingsBox),
    );
    replace(root, this.banner);
  }

  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    this.ticker = setInterval(() => this.tick(), 1000);
    this.setupPanel.start();
    void this.load(true);
  }

  stop(): void {
    this.stopped = true;
    clearTimeout(this.timer);
    clearInterval(this.ticker);
    this.setupPanel.stop();
  }

  private signedOut(): void {
    this.stop();
    this.hooks.signedOut();
  }

  private tick(): void {
    const now = Date.now();
    for (const t of this.root.querySelectorAll<HTMLElement>("[data-vet-until]")) t.textContent = countdown(Number(t.dataset["vetUntil"]), now);
  }

  private failed(e: unknown): boolean {
    if (e instanceof ApiError && e.code === "unauthenticated") {
      this.stop();
      this.hooks.signedOut();
      return true;
    }
    return false;
  }

  /** The view; `full` also draws every section (first load), otherwise only the status. */
  private async load(full = false): Promise<void> {
    clearTimeout(this.timer);
    try {
      if (!this.api.vettingGet) throw new ApiError(404, "not_found", "no vetting routes");
      const v = await this.api.vettingGet<VettingView>("");
      if (this.stopped) return;
      // A poll never redraws under a confirmation or a passkey step in the status box.
      if (!full && this.built && this.statusBox.querySelector(".confirm, .spinner")) return;
      this.setView(v, full || !this.built);
    } catch (e) {
      if (this.stopped || this.failed(e)) return;
      this.banner.hidden = false;
      this.banner.textContent =
        e instanceof ApiError && e.status === 404 ? "This broker has no LLM vetting (it is older than this page)." : `Can't load the vetting status (${vt(explain(e))}). This page keeps trying.`;
    } finally {
      if (!this.stopped) this.timer = setTimeout(() => void this.load(), this.hooks.pollMs ?? POLL_MS);
    }
  }

  /** Show a new view: the status always, the settings when `all` (after a change). */
  private setView(v: VettingView, all = true): void {
    this.view = { ...v, scopes: v.scopes ?? [], caps: v.caps ?? {}, groups: v.groups ?? [], vetters: v.vetters ?? [], kinds: v.kinds ?? [] };
    this.setupPanel.contextChanged();
    if (!v.configured) {
      this.built = false;
      this.banner.hidden = false;
      this.banner.textContent = "";
      replace(
        this.root,
        h("p", { class: "muted", "data-vet": "not-configured" }, "LLM vetting is not installed on this broker yet. Set it up here: choose the vetters and paste their keys, then approve with your passkey. The bastion's maintenance runner installs the vetting service and connects the broker to it."),
        h("p", { class: "muted" }, "Three LLM vetters (anthropic, openai, local) then judge a description of every request. Their votes are only recorded here for study: they never decide anything and are never shown on approval cards."),
        this.setupPanel.el,
        this.byHand,
      );
      return;
    }
    this.banner.hidden = true;
    if (!this.built) {
      this.built = true;
      this.setupBox.append(this.setupPanel.el, this.byHand); // moved, never copied
      replace(
        this.root,
        h("p", { class: "muted" }, "Three LLM vetters (anthropic, openai, local) judge a description of every request. Their votes are only recorded here for study: they never decide anything and are never shown on approval cards."),
        this.banner,
        this.notice,
        this.body,
      );
      this.renderSummaryControls();
      this.renderCasesControls();
      void this.loadRuns();
      all = true;
    }
    this.renderStatus();
    if (all) this.renderSettings();
  }

  private say(text: string): void {
    this.notice.textContent = text;
  }

  // ---- status ----

  private renderStatus(): void {
    const v = this.view!;
    const hl = v.health;
    const out: Child[] = [];
    out.push(
      h("p", { class: `headline ${v.enabled ? "pos" : "neg"}`, "data-vet-enabled": String(v.enabled) }, v.enabled ? "Vetting is on (shadow votes)." : "Vetting is off: nothing is sent to any vetter."),
    );
    if (!v.reachable) out.push(h("p", { class: "warn" }, "The vetting service does not answer", v.error ? [": ", h("bdi", null, vt(v.error))] : null, ". Requests are not held up by it."));
    else if (v.error) out.push(h("p", { class: "warn" }, h("bdi", null, vt(v.error))));
    if (hl && !hl.config_enabled) out.push(h("p", { class: "warn" }, "The service's own switch is off (enabled = false in its configuration, set by root): nothing is sent, whatever this page says."));
    out.push(
      h(
        "dl",
        { class: "facts" },
        h("dt", null, "Stored"),
        h("dd", null, hl ? `${hl.inputs} inputs, ${hl.calls} calls` : "unknown"),
        h("dt", null, "Dropped"),
        h("dd", null, `${v.dropped} by the broker`, hl ? `, ${hl.dropped} by the vetting service` : ""),
      ),
    );
    if (hl) {
      const names = [...new Set([...VETTERS, ...Object.keys(hl.models ?? {})])];
      out.push(
        table(
          "Vetters",
          ["Vetter", "Credential", "Model", "Queue", "Last answer", "Last error"],
          names.map((n) => [
            vt(n),
            h("bdi", { "data-vet-credential": n }, vt(credentialWords(hl, n))),
            h("span", { class: "mono" }, vt(hl.models?.[n] ?? "–")),
            String(hl.queue?.[n] ?? 0),
            when(hl.last_ok?.[n]),
            lastError(hl.last_error, n),
          ]),
        ),
      );
      out.push(
        table(
          "Spending (cloud vetters)",
          ["Provider", "This month", "Monthly cap", "Today", "Daily cap", "Price"],
          CLOUD_VETTERS.map((p) => {
            if (onPlan(hl, p)) return [p, "ChatGPT plan (its usage limits, no API spend)", "–", "–", "–", "–"];
            const s = hl.spend?.[p];
            const cap = v.caps[p] ?? s?.cap_usd ?? 0;
            const unknown = s?.unknown_cost_calls ?? 0;
            const month = s ? (unknown > 0 ? `${dollars(s.month_usd)} + ${unknown} call${unknown === 1 ? "" : "s"} of unknown cost` : dollars(s.month_usd)) : "–";
            return [
              p,
              h("span", { "data-vet-month": p }, month),
              cap > 0 ? dollars(cap) : "no cap",
              s ? dollars(s.day_usd) : "–",
              cap > 0 ? dollars(s?.day_cap_usd || cap / 10) : "no cap",
              h("span", { "data-vet-price": p, class: hl.prices?.[p]?.source === "unknown" && cap > 0 ? "warn" : "" }, vt(priceWords(hl.prices?.[p], cap))),
            ];
          }),
        ),
      );
    }
    const box = h("div", { class: "vet-run" });
    out.push(box);
    replace(this.statusBox, out);
    // Open the setup when a key goes missing; otherwise leave it as the owner set it.
    const need = needsSetup(hl);
    if (need && !this.setupNeeded) this.setupBox.open = true;
    this.setupNeeded = need;
    this.chatgpt.update(hl);
    if (v.enabled) this.stopControl(box);
    else this.turnOnControl(box);
  }

  /** Stop all vetting: no passkey (it only stops data leaving), after a confirmation. */
  private stopControl(box: HTMLElement): void {
    const ask = () => {
      const b = h("button", { type: "button", class: "btn deny", "data-vet-action": "stop" }, "Stop all vetting…");
      b.addEventListener("click", sure);
      replace(box, h("div", { class: "actions" }, b));
    };
    const sure = () => {
      const yes = h("button", { type: "button", class: "btn deny confirm", "data-vet-action": "stop-yes" }, "Yes, stop all vetting");
      const no = h("button", { type: "button", class: "btn" }, "Keep it on");
      const err = h("p", { class: "error", role: "alert" });
      no.addEventListener("click", ask);
      yes.addEventListener("click", async () => {
        yes.disabled = no.disabled = true;
        try {
          this.setView(await this.api.vettingPost!<VettingView>("/off", {}));
          this.say("All vetting stopped.");
        } catch (e) {
          if (this.failed(e)) return;
          err.textContent = vt(explain(e));
          yes.disabled = no.disabled = false;
        }
      });
      replace(
        box,
        h("p", { role: "alertdialog", "aria-label": "Stop all vetting" }, "Stop all vetting now? Nothing more is sent to any vetter, for every scope. Turning it back on takes a passkey."),
        err,
        h("div", { class: "actions" }, no, yes),
      );
      yes.focus();
    };
    ask();
  }

  private turnOnControl(box: HTMLElement): void {
    const b = h("button", { type: "button", class: "btn approve", "data-vet-action": "on" }, "Turn back on…");
    b.addEventListener("click", () => this.signPanel(box, turnOnAction(), () => this.turnOnControl(box)));
    replace(box, h("div", { class: "actions" }, b));
  }

  // ---- the signed step ----

  /** Prepare → check → Confirm with passkey. The passkey prompt starts inside the tap on
   * Confirm (Safari only allows it in a user gesture). `back` restores the box. */
  private signPanel(box: HTMLElement, a: VettingAction, back: () => void, done?: (v: VettingView) => string, after: () => void = back): void {
    const fail = (e: unknown, after: boolean) => {
      if (this.failed(e)) return;
      const again = h("button", { type: "button", class: "btn" }, "Back");
      again.addEventListener("click", back);
      replace(
        box,
        h("p", { class: "error", role: "alert" }, vt(explain(e))),
        h("p", { class: "muted" }, !after || nothingChanged(e) ? "Nothing was changed." : "It may or may not have gone through. The status above updates by itself."),
        h("div", { class: "actions" }, again),
      );
      if (after) void this.load(true);
    };
    replace(box, h("p", { class: "spinner", role: "status" }, "Preparing…"));
    prepareVetting(this.api, a).then(
      (p) => {
        const cancel = h("button", { type: "button", class: "btn" }, "Cancel");
        const neg = a.action === "purge" || a.action === "sign-out";
        const sign = h("button", { type: "button", class: `btn ${neg ? "deny" : "approve"} confirm`, "data-vet-action": "sign" }, "Confirm with passkey");
        cancel.addEventListener("click", back);
        sign.addEventListener("click", () => {
          if (Date.now() > p.validUntil) {
            fail(new Error("That took too long and the request expired. Start again."), false);
            return;
          }
          // completeVetting calls the passkey prompt synchronously from here.
          const pending = completeVetting(this.api, this.auth, p);
          replace(box, h("p", { class: "spinner", role: "status" }, "Confirm on your device…"));
          pending.then(
            (v) => {
              this.setView(v);
              this.say(done?.(v) ?? "Done.");
              if (box.isConnected) after();
            },
            (e) => fail(e, true),
          );
        });
        const d = p.description;
        replace(
          box,
          h("h4", null, "Check, then confirm"),
          h("p", { class: `headline ${neg ? "neg" : "pos"}`, "data-vet-headline": "" }, parts(d.headlineParts)),
          d.warnings.map((w) => h("p", { class: "warn" }, vt(w))),
          h("details", { class: "signed" }, h("summary", null, "Exactly what your passkey signs"), h("pre", { class: "cmd" }, vt(p.canonicalText))),
          h("p", { class: "muted" }, "Valid for ", h("time", { "data-vet-until": String(p.validUntil) }, countdown(p.validUntil))),
          h("div", { class: "actions" }, cancel, sign),
        );
        sign.focus();
      },
      (e) => fail(e, false),
    );
  }

  // ---- summary and export ----

  private summaryOut = h("div", { class: "vet-out" });
  private from = dateInput("vet-from", this.period.from);
  private to = dateInput("vet-to", this.period.to);
  private scope = select("vet-scope", [["", "All scopes"]]);
  private exportLink = h("a", { class: "btn small", "data-vet": "export" }, "Export (NDJSON)");

  private renderSummaryControls(): void {
    const v = this.view!;
    replace(this.scope, h("option", { value: "" }, "All scopes"), v.scopes.map((s) => h("option", { value: s.scope }, vt(s.label || s.scope))));
    const show = h("button", { type: "button", class: "btn approve small", "data-vet-action": "summary" }, "Show");
    const syncExport = () => {
      this.exportLink.href = exportHref(this.from.value, this.to.value, this.scope.value);
      this.exportLink.download = exportName(this.from.value, this.to.value);
    };
    for (const el of [this.from, this.to, this.scope]) el.addEventListener("change", syncExport);
    syncExport();
    show.addEventListener("click", () => void this.loadSummary());
    replace(
      this.summaryBox,
      h("div", { class: "vet-controls" }, field("vet-from", "From", this.from), field("vet-to", "To", this.to), field("vet-scope", "Scope", this.scope)),
      h("div", { class: "vet-buttons" }, show, this.exportLink),
      h("p", { class: "muted small" }, "Agreement counts the requests you decided: a vote of low agrees with an approval, any other risk with a denial or revocation. The export holds every input, label and the exact request and response bodies of the period."),
      this.summaryOut,
    );
    void this.loadSummary();
  }

  private async loadSummary(): Promise<void> {
    replace(this.summaryOut, h("p", { class: "spinner", role: "status" }, "Loading…"));
    try {
      const s = await this.api.vettingGet!<Summary>(`/summary${query({ from: this.from.value, to: this.to.value, scope: this.scope.value })}`);
      const rows = s.rows ?? [];
      const agreement = s.agreement ?? [];
      replace(
        this.summaryOut,
        rows.length
          ? table("Votes per kind, vetter and prompt", SUMMARY_HEADERS, rows.map((r) => summaryCells(r).map((c) => vt(c))), "vet-summary")
          : h("p", { class: "empty" }, "No votes in this period."),
        agreement.length ? table("Agreement between the vetters", AGREEMENT_HEADERS, agreement.map((r) => agreementCells(r).map((c) => vt(c))), "vet-agreement") : null,
      );
    } catch (e) {
      if (this.failed(e)) return;
      replace(this.summaryOut, h("p", { class: "error", role: "alert" }, vt(explain(e))));
    }
  }

  // ---- cases ----

  private casesOut = h("div", { class: "vet-out" });
  private caseOut = h("div", { class: "vet-case", tabindex: "-1" });
  private filter = select("vet-filter", FILTERS, "disagree");
  private kind = select("vet-kind", [["", "All kinds"]]);
  private vetter = select("vet-vetter", [["", "All vetters"], ...VETTERS.map((x): [string, string] => [x, x])]);

  private renderCasesControls(): void {
    const v = this.view!;
    replace(this.kind, h("option", { value: "" }, "All kinds"), v.kinds.map((k) => h("option", { value: k }, vt(k))));
    const show = h("button", { type: "button", class: "btn approve small", "data-vet-action": "cases" }, "Show");
    show.addEventListener("click", () => void this.loadCases());
    replace(
      this.casesBox,
      h("p", { class: "muted small" }, "For the period and scope chosen in Summary."),
      h("div", { class: "vet-controls" }, field("vet-filter", "Show", this.filter), field("vet-kind", "Kind", this.kind), field("vet-vetter", "Vetter", this.vetter)),
      h("div", { class: "vet-buttons" }, show),
      this.casesOut,
      this.caseOut,
    );
  }

  private async loadCases(): Promise<void> {
    replace(this.casesOut, h("p", { class: "spinner", role: "status" }, "Loading…"));
    replace(this.caseOut);
    try {
      const list =
        (await this.api.vettingGet!<CaseSummary[] | null>(
          `/cases${query({ filter: this.filter.value, kind: this.kind.value, vetter: this.vetter.value, from: this.from.value, to: this.to.value, scope: this.scope.value, limit: 100 })}`,
        )) ?? [];
      if (!list.length) {
        replace(this.casesOut, h("p", { class: "empty" }, "No cases."));
        return;
      }
      replace(
        this.casesOut,
        h(
          "ul",
          { class: "vet-cases" },
          list.map((c) => {
            const b = h(
              "button",
              { type: "button", class: "vet-case-row", "data-vet-case": c.input_id },
              h("span", { class: "vet-case-head" }, when(c.at), " · ", vt(c.kind), " · ", h("bdi", null, vt(scopeName(this.view, c.scope))), " · ", c.label ? `you: ${labelWords(c.label.outcome)}` : "no decision yet"),
              h(
                "span",
                { class: "vet-votes" },
                (c.votes ?? []).map((x, i) => [i ? " · " : "", vt(x.vetter), " ", vt(x.prompt), ": ", x.outcome === "ok" ? riskWords(x.risk) : outcomeWords(x.outcome)]),
              ),
            );
            b.addEventListener("click", () => void this.openCase(c.input_id));
            return h("li", null, b);
          }),
        ),
      );
    } catch (e) {
      if (this.failed(e)) return;
      replace(this.casesOut, h("p", { class: "error", role: "alert" }, vt(explain(e))));
    }
  }

  private async openCase(id: string): Promise<void> {
    replace(this.caseOut, h("p", { class: "spinner", role: "status" }, "Loading…"));
    try {
      const c = await this.api.vettingGet!<Case>(`/cases/${encodeURIComponent(id)}`);
      replace(this.caseOut, renderCase(id, c, this.view));
      this.caseOut.focus();
    } catch (e) {
      if (this.failed(e)) return;
      replace(this.caseOut, h("p", { class: "error", role: "alert" }, vt(explain(e))));
    }
  }

  // ---- replays ----

  private async loadRuns(): Promise<void> {
    const v = this.view!;
    const list = h("div", { class: "vet-out" }, h("p", { class: "spinner", role: "status" }, "Loading…"));
    const form = h("div", { class: "vet-out" });
    const compare = h("div", { class: "vet-out" });
    replace(this.runsBox, list, h("h4", null, "Start a replay"), form, h("h4", null, "Compare two runs"), compare);
    let runs: Run[] = [];
    try {
      runs = (await this.api.vettingGet!<Run[] | null>("/runs")) ?? [];
      replace(
        list,
        runs.length
          ? table(
              "Runs",
              ["Run", "Kind", "State", "Started", "Calls", "Waiting", "Note"],
              runs.map((r) => [h("span", { class: "mono" }, vt(r.id)), vt(r.kind), vt(r.state), when(r.started_at), String(r.calls), String(r.pending), h("bdi", null, vt(r.note))]),
            )
          : h("p", { class: "empty" }, "No runs yet."),
      );
    } catch (e) {
      if (this.failed(e)) return;
      replace(list, h("p", { class: "error", role: "alert" }, vt(explain(e))));
    }
    this.replayForm(form, v);
    this.compareForm(compare, runs);
  }

  private replayForm(box: HTMLElement, v: VettingView): void {
    const from = dateInput("vet-r-from", this.from.value);
    const to = dateInput("vet-r-to", this.to.value);
    const scope = select("vet-r-scope", [["", "All scopes"], ...v.scopes.map((s): [string, string] => [s.scope, s.label || s.scope])]);
    const vetter = select("vet-r-vetter", VETTERS.map((x): [string, string] => [x, x]), "local");
    const model = h("input", { type: "text", class: "text", id: "vet-r-model", autocomplete: "off", spellcheck: "false", placeholder: "the configured model" });
    const repeat = select("vet-r-repeat", ["1", "2", "3", "4", "5"].map((n): [string, string] => [n, n]), "1");
    const cost = h("input", { type: "text", class: "text", id: "vet-r-cost", inputmode: "decimal", value: "0" });
    const note = h("input", { type: "text", class: "text", id: "vet-r-note", maxlength: "500" });
    const kinds = v.kinds.map((k, i) => check(`vet-r-k${i}`, k, vt(k), false));
    const prompts = PROMPTS.map((p, i) => check(`vet-r-p${i}`, p, p, true));
    const out = h("p", { class: "error", role: "alert" });
    const go = h("button", { type: "button", class: "btn approve", "data-vet-action": "replay" }, "Start replay");
    go.addEventListener("click", async () => {
      out.textContent = "";
      out.className = "error";
      let body: ReplayRequest;
      try {
        body = replayRequest({
          from: from.value,
          to: to.value,
          kinds: checked(kinds.map((k) => k[1])),
          scope: scope.value,
          vetter: vetter.value,
          model: model.value,
          prompts: checked(prompts.map((p) => p[1])),
          repeat: Number(repeat.value),
          maxCost: cost.value,
          note: note.value,
        });
      } catch (e) {
        out.textContent = vt((e as Error).message);
        return;
      }
      go.disabled = true;
      try {
        const r = await this.api.vettingPost!<{ run_id?: string }>("/runs", body);
        void this.loadRuns().then(() => {
          const msg = this.runsBox.querySelector<HTMLElement>("[data-vet='replay-started']");
          if (msg) msg.textContent = `Started run ${vt(r?.run_id ?? "")}.`;
        });
      } catch (e) {
        if (this.failed(e)) return;
        out.textContent = vt(explain(e));
        go.disabled = false;
      }
    });
    replace(
      box,
      h("p", { class: "muted small" }, "Sends the stored inputs of the period again, unchanged, to one vetter, and records the answers as a new run. It obeys the current settings and stops at the cost limit."),
      h("div", { class: "vet-controls" }, field("vet-r-from", "From", from), field("vet-r-to", "To", to), field("vet-r-scope", "Scope", scope), field("vet-r-vetter", "Vetter", vetter)),
      h("div", { class: "vet-controls" }, field("vet-r-model", "Model (optional)", model), field("vet-r-repeat", "Repeat each input", repeat), field("vet-r-cost", "Cost limit (USD)", cost)),
      h("fieldset", { class: "vet-fieldset" }, h("legend", null, "Kinds (none ticked: all)"), h("div", { class: "vet-checks" }, kinds.map((k) => k[0]))),
      h("fieldset", { class: "vet-fieldset" }, h("legend", null, "Prompts"), h("div", { class: "vet-checks" }, prompts.map((p) => p[0]))),
      field("vet-r-note", "Note", note),
      out,
      h("p", { class: "muted", role: "status", "data-vet": "replay-started" }),
      h("div", { class: "actions" }, go),
    );
  }

  private compareForm(box: HTMLElement, runs: Run[]): void {
    const opts: [string, string][] = [["shadow", "shadow (the live votes)"], ...runs.filter((r) => r.id !== "shadow").map((r): [string, string] => [r.id, `${r.id}${r.note ? ` (${r.note})` : ""}`])];
    const a = select("vet-cmp-a", opts, "shadow");
    const b = select("vet-cmp-b", opts, opts[1]?.[0] ?? "shadow");
    const out = h("div", { class: "vet-out" });
    const go = h("button", { type: "button", class: "btn small", "data-vet-action": "compare" }, "Compare");
    go.addEventListener("click", async () => {
      replace(out, h("p", { class: "spinner", role: "status" }, "Loading…"));
      try {
        const c = await this.api.vettingGet!<Compare>(`/runs/${encodeURIComponent(a.value)}/compare${query({ with: b.value })}`);
        replace(out, renderCompare(c));
      } catch (e) {
        if (this.failed(e)) return;
        replace(out, h("p", { class: "error", role: "alert" }, vt(explain(e))));
      }
    });
    replace(box, h("div", { class: "vet-controls" }, field("vet-cmp-a", "Run A", a), field("vet-cmp-b", "Run B", b)), h("div", { class: "vet-buttons" }, go), out);
  }

  // ---- settings ----

  private renderSettings(): void {
    const v = this.view!;
    const groups = VET_GROUPS.filter((g) => !v.groups.length || v.groups.includes(g));
    const vetters = VETTERS.filter((x) => !v.vetters.length || v.vetters.includes(x));
    replace(
      this.settingsBox,
      h("p", { class: "muted small" }, "Narrowing (off, fewer vetters, more withheld, shorter retention) needs no passkey. Widening anything is a passkey tap."),
      v.scopes.map((s, i) => this.scopeForm(s, i, vetters, groups)),
      h("h4", null, "Spending caps"),
      h("p", { class: "muted small" }, "USD per calendar month per cloud provider; the daily limit is a tenth of it. 0 means no cap. Setting or lowering a cap needs no passkey; raising or removing one does."),
      CLOUD_VETTERS.map((p) => this.capForm(p, v.caps[p] ?? 0)),
      h("h4", null, "Delete shadow data"),
      this.purgeForm(v),
    );
  }

  private scopeForm(s: ScopeView, i: number, vetters: readonly string[], groups: readonly string[]): HTMLElement {
    const id = `vet-s${i}`;
    const modes = (["off", "shadow"] as const).map((m) => {
      const r = h("input", { type: "radio", name: `${id}-mode`, id: `${id}-mode-${m}`, value: m, checked: s.mode === m });
      return [h("label", { class: "vet-check", for: `${id}-mode-${m}` }, r, h("span", null, m === "off" ? "Off" : "Shadow votes")), r] as const;
    });
    const vs = vetters.map((x, j) => check(`${id}-v${j}`, x, x, (s.vetters ?? []).includes(x)));
    const gs = groups.map((g, j) => check(`${id}-g${j}`, g, groupWords(g), (s.withheld ?? []).includes(g)));
    const days = h("input", { type: "number", class: "text", id: `${id}-days`, inputmode: "numeric", value: String(s.retention_days) });
    days.min = "1";
    days.max = String(VET_MAX_RETENTION_DAYS);
    const out = h("p", { class: "error", role: "alert" });
    const box = h("div", { class: "vet-run" });
    const save = h("button", { type: "button", class: "btn approve", "data-vet-action": "save-scope" }, "Save");
    const idle = () => replace(box, h("div", { class: "actions" }, save));
    save.addEventListener("click", async () => {
      out.textContent = "";
      out.className = "error";
      const next: ScopeChoice = {
        mode: modes.find((m) => m[1].checked)?.[1].value ?? s.mode,
        vetters: checked(vs.map((x) => x[1])),
        withheld: checked(gs.map((x) => x[1])),
        retention_days: Number(days.value),
      };
      const problem = choiceProblem(next);
      if (problem) {
        out.textContent = problem;
        return;
      }
      if (!scopeChanged(s, next)) {
        out.className = "muted";
        out.textContent = "Nothing changed.";
        return;
      }
      const signed = () => this.signPanel(box, scopeAction(s.scope, { label: s.label, ...next }), idle, () => "Saved.");
      if (widens(s, next)) {
        signed();
        return;
      }
      save.disabled = true;
      try {
        this.setView(await this.api.vettingPost!<VettingView>("/narrow", { scope: s.scope, ...next, expected_revision: s.revision }));
        this.say(`Saved ${s.label || s.scope} without a passkey: the change only narrows.`);
      } catch (e) {
        if (this.failed(e)) return;
        save.disabled = false;
        if (needsPasskey(e)) signed();
        else out.textContent = vt(explain(e));
      }
    });
    idle();
    return h(
      "fieldset",
      { class: "vet-scope", "data-vet-scope": s.scope },
      h("legend", null, h("bdi", null, vt(s.label || s.scope)), " ", h("span", { class: "muted small mono" }, vt(s.scope)), s.default ? h("span", { class: "muted small" }, " · default") : null, s.archived ? h("span", { class: "muted small" }, " · archived") : null),
      h("div", { class: "vet-checks", role: "radiogroup", "aria-label": "Mode" }, modes.map((m) => m[0])),
      h("fieldset", { class: "vet-fieldset" }, h("legend", null, "Vetters allowed"), h("div", { class: "vet-checks" }, vs.map((x) => x[0]))),
      h("fieldset", { class: "vet-fieldset" }, h("legend", null, "Withhold from the vetters"), h("div", { class: "vet-checks vet-groups" }, gs.map((x) => x[0]))),
      field(`${id}-days`, "Keep shadow data (days)", days, `1 to ${VET_MAX_RETENTION_DAYS}`),
      out,
      box,
    );
  }

  private capForm(provider: string, current: number): HTMLElement {
    const id = `vet-cap-${provider}`;
    const input = h("input", { type: "text", class: "text", id, inputmode: "numeric", value: String(current > 0 ? current : 0) });
    const out = h("p", { class: "error", role: "alert" });
    const box = h("div", { class: "vet-run" });
    const save = h("button", { type: "button", class: "btn small", "data-vet-action": `cap-${provider}` }, "Save cap");
    const idle = () => replace(box, h("div", { class: "vet-buttons" }, save));
    save.addEventListener("click", async () => {
      out.textContent = "";
      out.className = "error";
      const n = parseUSD(input.value);
      if (n === null) {
        out.textContent = "Enter whole US dollars, 0 for no cap.";
        return;
      }
      const route = capRoute(current, n);
      if (route === "none") {
        out.className = "muted";
        out.textContent = "Nothing changed.";
        return;
      }
      // A cap counts each call's cost: without a price for the model it cannot (the broker
      // refuses it too).
      if (n > 0 && this.view?.health?.prices?.[provider]?.source === "unknown") {
        out.textContent = `No price is known for the ${provider} vetter's model, so a cap cannot count its calls. Enter the model's price in the setup (Override prices) first.`;
        return;
      }
      const signed = () => this.signPanel(box, capAction(provider, n), idle, () => "Saved.");
      if (route === "signed") {
        signed();
        return;
      }
      save.disabled = true;
      try {
        this.setView(await this.api.vettingPost!<VettingView>("/cap", { provider, month_usd: n }));
        this.say(`The ${provider} cap is now USD ${n} a month.`);
      } catch (e) {
        if (this.failed(e)) return;
        save.disabled = false;
        if (needsPasskey(e)) signed();
        else out.textContent = vt(explain(e));
      }
    });
    idle();
    return h("div", { class: "vet-cap", "data-vet-cap": provider }, field(id, `${provider}: monthly cap (USD)`, input, current > 0 ? `now USD ${current}` : "now no cap"), out, box);
  }

  private purgeForm(v: VettingView): HTMLElement {
    const which = select("vet-purge-scope", [["all", "Every scope"], ...v.scopes.map((s): [string, string] => [s.scope, s.label || s.scope])], "all");
    const before = dateInput("vet-purge-before", "");
    const out = h("p", { class: "error", role: "alert" });
    const box = h("div", { class: "vet-run" });
    const idle = () => {
      const go = h("button", { type: "button", class: "btn deny", "data-vet-action": "purge" }, "Delete shadow data…");
      go.addEventListener("click", () => {
        out.textContent = "";
        const id = which.value;
        const label = id === "all" ? "" : (v.scopes.find((s) => s.scope === id)?.label ?? "");
        let a: VettingAction;
        try {
          a = purgeAction(id, before.value, label);
        } catch (e) {
          out.textContent = vt((e as Error).message);
          return;
        }
        const yes = h("button", { type: "button", class: "btn deny confirm", "data-vet-action": "purge-yes" }, "Continue");
        const no = h("button", { type: "button", class: "btn" }, "Keep it");
        no.addEventListener("click", idle);
        yes.addEventListener("click", () => this.signPanel(box, a, idle, (r) => (r.purged ? `Deleted ${r.purged.inputs} inputs, ${r.purged.calls} calls and ${r.purged.labels} labels.` : "Deleted.")));
        replace(
          box,
          h("p", { role: "alertdialog", "aria-label": "Delete shadow data" }, `Delete the shadow data of ${id === "all" ? "every scope" : vt(scopeName(v, id))}${before.value ? ` from before ${before.value}` : ""}? This cannot be undone.`),
          h("div", { class: "actions" }, no, yes),
        );
        yes.focus();
      });
      replace(box, h("div", { class: "actions" }, go));
    };
    idle();
    return h(
      "div",
      { class: "vet-purge" },
      h("div", { class: "vet-controls" }, field("vet-purge-scope", "Whose data", which), field("vet-purge-before", "Only data from before (optional)", before)),
      out,
      box,
    );
  }
}

/** One case: the stored input as text, the labels, and every call with its verdict in fixed
 * words; the model's note folded away. */
export function renderCase(id: string, c: Case, v: VettingView | null): HTMLElement {
  const input = (c.input ?? {}) as Record<string, unknown>;
  const str = (x: unknown) => (typeof x === "string" ? x : "");
  const scope = (input["scope"] ?? {}) as Record<string, unknown>;
  const list = (x: unknown) => (Array.isArray(x) ? x.filter((y) => typeof y === "string").join(", ") : "");
  const block = (title: string, key: string, hint?: string) =>
    input[key] === undefined ? null : h("div", { class: "vet-input" }, h("h5", null, title, hint ? h("span", { class: "muted small" }, ` ${hint}`) : null), jsonBlock(input[key]));
  return h(
    "article",
    { class: "vet-case-detail", "data-vet-open": id },
    h("h4", null, "Case ", h("span", { class: "mono" }, vt(id))),
    h(
      "dl",
      { class: "facts" },
      h("dt", null, "Kind"),
      h("dd", null, vt(str(input["kind"])), " ", vt(str(input["event"]))),
      h("dt", null, "At"),
      h("dd", null, when(str(input["at"]))),
      h("dt", null, "Scope"),
      h("dd", null, h("bdi", null, vt(str(scope["label"]) || scopeName(v, str(scope["id"]))))),
      h("dt", null, "Withheld"),
      h("dd", null, vt(list(input["withheld"])) || "nothing"),
      h("dt", null, "Cut short"),
      h("dd", null, vt(list(input["truncated"])) || "nothing"),
    ),
    block("Facts", "facts", "(from the broker)"),
    block("Action", "action", "(enforced exactly)"),
    block("Claims", "claims", "(the requester's own words, unverified)"),
    block("Context", "context"),
    h("h5", null, "Your decision"),
    (c.labels ?? []).length
      ? h(
          "ul",
          { class: "vet-labels" },
          (c.labels ?? []).map((l) => h("li", null, labelWords(l.outcome), " by ", vt(l.decided_by), " ", when(l.decided_at))),
        )
      : h("p", { class: "muted" }, "No decision recorded."),
    h("h5", null, "Votes"),
    (c.calls ?? []).length
      ? h("div", { class: "vet-calls" }, (c.calls ?? []).map(renderCall))
      : h("p", { class: "muted" }, (c.labels ?? []).length ? "No calls." : VOTES_WITHHELD),
  );
}

function renderCall(x: CallDetail): HTMLElement {
  const v = x.verdict;
  const note = h("p", { class: "vet-note-text" });
  note.textContent = vt(v?.note ?? "");
  return h(
    "div",
    { class: "vet-call", "data-vet-call": x.id },
    h("p", { class: "vet-call-head" }, h("strong", null, vt(x.vetter)), " · ", vt(x.prompt), " · ", h("span", { class: "mono" }, vt(x.model_returned || "–")), x.run && x.run !== "shadow" ? [" · run ", h("span", { class: "mono" }, vt(x.run))] : null),
    h(
      "dl",
      { class: "facts" },
      h("dt", null, "Outcome"),
      h("dd", null, outcomeWords(x.outcome), x.outcome === "skipped" && x.skip_reason ? ` (${skipWords(x.skip_reason)})` : ""),
      v ? [h("dt", null, "Risk"), h("dd", { class: `vet-risk vet-risk-${RISKS.includes(v.risk as (typeof RISKS)[number]) ? v.risk : "unknown"}` }, riskWords(v.risk))] : null,
      v ? [h("dt", null, "Concerns"), h("dd", null, (v.concerns ?? []).length ? h("ul", { class: "vet-concerns" }, (v.concerns ?? []).map((k) => h("li", null, concernWords(k)))) : "none")] : null,
      v ? [h("dt", null, "Story"), h("dd", null, storyWords(v.story))] : null,
      h("dt", null, "Latency"),
      h("dd", null, ms(x.latency_ms)),
      h("dt", null, "Cost"),
      h("dd", { "data-vet-cost": x.id }, x.cost_unknown ? "unknown (no price for the model)" : usd(x.cost_microusd)),
    ),
    v && v.note ? h("details", { class: "vet-note" }, h("summary", null, NOTE_LABEL), note) : null,
  );
}

/** Two runs over the same inputs: counts and the risk matrix (A down, B across). */
export function renderCompare(c: Compare): HTMLElement {
  const m = c.matrix ?? {};
  const keys = [...new Set([...RISKS, ...Object.keys(m), ...Object.values(m).flatMap((r) => Object.keys(r ?? {}))])];
  const known = (k: string) => (RISKS as readonly string[]).includes(k);
  const name = (k: string) => (known(k) ? k : "other");
  const rows = keys.filter((a) => Object.hasOwn(m, a) || known(a));
  const different = c.different ?? [];
  return h(
    "div",
    { class: "vet-compare" },
    h(
      "dl",
      { class: "facts" },
      h("dt", null, "Runs"),
      h("dd", null, h("span", { class: "mono" }, vt(c.a)), " and ", h("span", { class: "mono" }, vt(c.b))),
      h("dt", null, "Inputs judged by both"),
      h("dd", null, String(c.inputs)),
      h("dt", null, "Same risk"),
      h("dd", null, c.inputs > 0 ? `${c.same_risk} (${Math.round((100 * c.same_risk) / c.inputs)} %)` : String(c.same_risk)),
      h("dt", null, "Agree with you"),
      h("dd", null, `A ${c.agree_a}, B ${c.agree_b} of ${c.labeled} decided`),
    ),
    table(
      "Risk in run A (rows) against run B (columns)",
      ["A \\ B", ...keys.map(name)],
      rows.map((a) => [name(a), ...keys.map((b) => String(m[a]?.[b] ?? 0))]),
      "vet-matrix",
    ),
    different.length
      ? h(
          "details",
          { class: "setup-more" },
          h("summary", null, `Inputs judged differently (${different.length})`),
          h("ul", { class: "vet-different" }, different.slice(0, 200).map((d) => h("li", { class: "mono" }, vt(d)))),
        )
      : null,
  );
}
