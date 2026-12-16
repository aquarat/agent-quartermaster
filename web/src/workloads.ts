// Hosts → Workloads (docs/WORKLOADS.md, decision 261213-235700-01): launchers and resource
// services the hosts proposed, grants for single workloads, and what is live. Approving or
// refusing is a signed action (object "workload"); revoking only takes access away and needs
// the session only. Since decision 261215-160000-01 the owner may also sign a subset of a
// launcher's ceiling as automatic (action "automatic-on", from a form prefilled from the
// ceiling) and turn it off again with the session alone.

import { ApiError, type Api } from "./api";
import { decode, encode } from "./b64url";
import { challengeCommitsTo, describe, mismatches, parseCanonical, type Canonical, type Description } from "./canonical";
import { h, replace, type Child } from "./dom";
import { CHALLENGE_LIFETIME_MS, FlowError, explainError } from "./flows";
import { ago, countdown, duration, visibleText as vt } from "./format";
import { decodeRequestOptions, encodeAssertion, unwrapPublicKey, type Authenticator } from "./webauthn";
import { automaticParams, grantParams, normalAutomatic, principalParams, type WorkloadAction, type WorkloadAutomatic, type WorkloadCeiling, type WorkloadGrant, type WorkloadPrincipal, type WorkloadView } from "./workloadplan";

/** The longest automatic approval and the highest hourly cap the broker accepts. */
export const AUTO_MAX_SECONDS = 24 * 3600;
export const AUTO_MAX_PER_HOUR = 600;

export interface PreparedWorkload {
  action: WorkloadAction;
  id: string;
  challengeId: string;
  canonical: Canonical;
  description: Description;
  options: PublicKeyCredentialRequestOptions;
  validUntil: number;
}

const ISSUED_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;

/** The params the card's item signs (for automatic-on: the launcher and the chosen subset). */
export function cardParams(item: WorkloadPrincipal | WorkloadGrant, action: WorkloadAction, automatic?: WorkloadAutomatic): string {
  if (action === "automatic-on") {
    if (!automatic) throw new FlowError("Choose what to make automatic first.");
    return automaticParams(item as WorkloadPrincipal, automatic);
  }
  return action.startsWith("principal-") ? principalParams(item as WorkloadPrincipal) : grantParams(item as WorkloadGrant);
}

/** Ask for a challenge and check that its canonical text signs exactly what the card shows
 * and that the WebAuthn challenge is its SHA-256. Nothing is signed here. */
export async function prepareWorkload(api: Api, action: WorkloadAction, item: WorkloadPrincipal | WorkloadGrant, now = Date.now(), automatic?: WorkloadAutomatic): Promise<PreparedWorkload> {
  if (!api.workloadsPost) throw new FlowError("This page cannot reach the workload routes.");
  const expected = cardParams(item, action, automatic);
  const body: Record<string, unknown> = { action, id: item.id };
  if (action === "automatic-on") body["automatic"] = normalAutomatic(automatic!);
  const r = await api.workloadsPost<{ challenge_id?: unknown; canonical?: unknown; public_key?: unknown; open?: unknown }>("challenge", body);
  if (!r || typeof r.challenge_id !== "string" || !r.challenge_id) throw new FlowError("The server sent no challenge id.");
  if (typeof r.canonical !== "string") throw new FlowError("The server sent no action text to confirm.");
  if (r.open !== undefined && r.open !== null) throw new FlowError("Not signing: a workload decision opens no bucket.");
  let c: Canonical;
  try {
    c = parseCanonical(r.canonical);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const problems = mismatches(c, { action, object: "workload", id: item.id, params: expected });
  let nonceOk = false;
  try {
    nonceOk = typeof c.nonce === "string" && decode(c.nonce).byteLength === 32 && encode(decode(c.nonce)) === c.nonce;
  } catch {
    nonceOk = false;
  }
  if (!nonceOk) problems.push("nonce is not 32 random bytes");
  if (typeof c.issued_at !== "string" || !ISSUED_RE.test(c.issued_at)) problems.push("issued_at is not a UTC time");
  if (problems.length > 0) throw new FlowError(`Not signing: the server's action differs from the card (${problems.join("; ")}).`);
  let pk: Record<string, unknown>;
  try {
    pk = unwrapPublicKey(r.public_key);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const challenge = pk["challenge"];
  if (typeof challenge !== "string") throw new FlowError("Not signing: the server sent no WebAuthn challenge.");
  if (!(await challengeCommitsTo(r.canonical, challenge))) throw new FlowError("Not signing: the passkey challenge does not match the action shown.");
  if (pk["extensions"] !== undefined && pk["extensions"] !== null) throw new FlowError("Not signing: the request carries unexpected extensions.");
  const options = decodeRequestOptions(r.public_key);
  const timeout = typeof options.timeout === "number" && options.timeout > 0 ? Math.min(options.timeout, CHALLENGE_LIFETIME_MS) : CHALLENGE_LIFETIME_MS;
  options.timeout = timeout;
  return { action, id: item.id, challengeId: r.challenge_id, canonical: c, description: describe(c), options, validUntil: now + timeout };
}

/** Passkey prompt + decide; call straight from the owner's tap (Safari's user gesture). */
export async function completeWorkload(api: Api, auth: Authenticator, p: PreparedWorkload, note = ""): Promise<unknown> {
  const cred = await auth.get(p.options);
  const body: Record<string, unknown> = { challenge_id: p.challengeId, assertion: encodeAssertion(cred) };
  if (note && p.action.endsWith("-deny")) body["note"] = note;
  return api.workloadsPost!("decide", body);
}

export interface WorkloadHooks {
  signedOut?: () => void;
}

/** Hosts → Workloads. Loads by itself and redraws after each action. */
export class WorkloadsPanel {
  readonly el = h("div", { class: "workloads-panel" });
  private view: WorkloadView | null = null;
  private loadError = "";
  private prepared: PreparedWorkload | null = null;
  private busy = false;
  private status = h("p", { class: "workloads-status", role: "status" });
  private note = h("input", { type: "text", class: "workloads-note", maxlength: "500", placeholder: "Reason for the refusal (optional, shown to the launcher)" }) as HTMLInputElement;
  private timer: number | undefined;
  /** The open "Make automatic…" form: its launcher, its element and what it currently says. */
  private autoForm: { p: WorkloadPrincipal; el: HTMLElement; read: () => WorkloadAutomatic } | null = null;

  constructor(
    private api: Api,
    private auth: Authenticator,
    private hooks: WorkloadHooks = {},
  ) {}

  start(): void {
    void this.load();
    if (this.timer === undefined && typeof window !== "undefined") this.timer = window.setInterval(() => void this.load(), 15_000);
  }

  stop(): void {
    if (this.timer !== undefined) window.clearInterval(this.timer);
    this.timer = undefined;
  }

  async load(): Promise<void> {
    if (this.busy || this.prepared || this.autoForm) return;
    try {
      this.view = await this.api.workloads!();
      this.loadError = "";
    } catch (e) {
      if (e instanceof ApiError && e.code === "unauthenticated") return this.hooks.signedOut?.();
      this.loadError = explainError(e);
    }
    this.render();
  }

  private say(text: string, bad = false): void {
    this.status.textContent = vt(text);
    this.status.classList.toggle("error", bad);
  }

  private async act(what: () => Promise<unknown>, done: string, reload = true): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    for (const b of this.el.querySelectorAll<HTMLButtonElement>("button")) b.disabled = true;
    let msg = done, bad = false;
    try {
      const v = await what();
      if (v && typeof v === "object" && Array.isArray((v as WorkloadView).grants)) this.view = v as WorkloadView;
    } catch (e) {
      if (e instanceof ApiError && e.code === "unauthenticated") {
        this.busy = false;
        return this.hooks.signedOut?.();
      }
      msg = explainError(e);
      bad = true;
    }
    this.busy = false;
    if (reload && !bad && !this.prepared) await this.load();
    else this.render();
    if (msg) this.say(msg, bad);
  }

  private review(action: WorkloadAction, item: WorkloadPrincipal | WorkloadGrant): void {
    void this.act(async () => {
      this.prepared = await prepareWorkload(this.api, action, item);
      this.note.value = "";
    }, "", false);
  }

  private confirm(): void {
    const p = this.prepared;
    if (!p) return;
    if (Date.now() > p.validUntil) {
      this.prepared = null;
      this.render();
      this.say("That review has expired. Start again.", true);
      return;
    }
    this.prepared = null;
    const note = this.note.value.trim();
    // The passkey prompt starts inside the tap, before any other await.
    const done = p.action === "automatic-on" ? "Automatic approval is on." : p.action.endsWith("-approve") ? "Approved." : "Refused.";
    void this.act(() => completeWorkload(this.api, this.auth, p, note), done);
  }

  private revoke(what: "grant" | "workload" | "principal" | "automatic", id: string, done: string): void {
    void this.act(() => this.api.workloadsPost!<WorkloadView>("revoke", { what, id }), done, false);
  }

  /** Opens the "Make automatic…" form for a launcher, prefilled from its ceiling. */
  private openAuto(p: WorkloadPrincipal): void {
    const c = p.ceiling;
    if (!c) return;
    const lists: Array<[keyof WorkloadCeiling & keyof WorkloadAutomatic, string]> = [
      ["organisations", "Organisations"], ["projects", "Projects"], ["audiences", "Audiences"], ["resources", "Resources"], ["operations", "Operations"],
    ];
    const boxes: Record<string, HTMLInputElement[]> = {};
    // The limits are checked on Review (and again by the broker); the inputs only carry numbers.
    const num = (name: string, value: number) => h("input", { type: "number", name, inputmode: "numeric", value: String(value) }) as HTMLInputElement;
    const ttl = num("max_ttl_minutes", Math.max(1, Math.min(Math.floor(c.max_ttl_seconds / 60), 60)));
    const uses = num("max_uses", Math.min(c.max_uses, 100));
    const perHour = num("max_grants_per_hour", 60);
    const hours = num("duration_hours", 8);
    const el = h(
      "article",
      { class: "card workload-automatic-form", "data-id": p.id, "aria-label": "Make grants automatic" },
      h("h3", null, "Make some grants of ", h("bdi", null, vt(p.name)), " on ", h("bdi", null, vt(p.host)), " automatic"),
      h("p", { class: "muted" }, "A request inside what you tick here is approved without asking you, until it ends or you turn it off. Everything else still needs your passkey."),
      lists.map(([k, label]) => {
        boxes[k] = (c[k] as string[]).map((x) => h("input", { type: "checkbox", "data-list": k, value: x, checked: true }) as HTMLInputElement);
        return h("fieldset", null, h("legend", null, label), boxes[k]!.map((b) => h("label", null, b, " ", h("bdi", null, vt(b.value)))));
      }),
      h("label", null, "Longest automatic grant (minutes) ", ttl),
      h("label", null, "Most uses an automatic grant ", uses),
      h("label", null, "Automatic grants an hour, at most ", perHour),
      h("label", null, "Stays on for (hours, at most 24) ", hours),
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: "btn approve", "data-act": "review-automatic", on: { click: () => this.reviewAuto() } }, "Review…"),
        h("button", { type: "button", class: "btn", "data-act": "cancel-automatic", on: { click: () => ((this.autoForm = null), this.render()) } }, "Cancel"),
      ),
    );
    const read = (): WorkloadAutomatic => {
      const pick = (k: string) => boxes[k]!.filter((b) => b.checked).map((b) => b.value);
      const a: WorkloadAutomatic = {
        audiences: pick("audiences"), operations: pick("operations"), organisations: pick("organisations"), projects: pick("projects"), resources: pick("resources"),
        max_ttl_seconds: Math.round(Number(ttl.value) * 60), max_uses: Math.round(Number(uses.value)), max_grants_per_hour: Math.round(Number(perHour.value)), duration_seconds: Math.round(Number(hours.value) * 3600),
      };
      for (const [k, label] of lists) if ((a[k] as string[]).length === 0) throw new FlowError(`Tick at least one of the ${label.toLowerCase()}.`);
      if (!(a.max_ttl_seconds >= 60 && a.max_ttl_seconds <= c.max_ttl_seconds)) throw new FlowError(`The longest automatic grant is 1 minute to ${duration(c.max_ttl_seconds)} (the ceiling's).`);
      if (!(a.max_uses >= 1 && a.max_uses <= c.max_uses)) throw new FlowError(`An automatic grant has 1 to ${c.max_uses} uses (the ceiling's most).`);
      if (!(a.max_grants_per_hour >= 1 && a.max_grants_per_hour <= AUTO_MAX_PER_HOUR)) throw new FlowError(`The hourly cap is 1 to ${AUTO_MAX_PER_HOUR}.`);
      if (!(a.duration_seconds >= 60 && a.duration_seconds <= AUTO_MAX_SECONDS)) throw new FlowError("Automatic approval stays on for at most 24 hours.");
      return a;
    };
    this.autoForm = { p, el, read };
    this.render();
  }

  private reviewAuto(): void {
    const f = this.autoForm;
    if (!f) return;
    let a: WorkloadAutomatic;
    try {
      a = f.read();
    } catch (e) {
      this.say(explainError(e), true);
      return;
    }
    void this.act(async () => {
      this.prepared = await prepareWorkload(this.api, "automatic-on", f.p, Date.now(), a);
      this.autoForm = null;
    }, "", false);
  }

  /** Whether a project is a tag on a Vault item of one of the organisations (null: unknown). */
  private tagged(project: string, orgs: string[]): boolean | null {
    const tags = this.view?.projects;
    if (!tags) return null;
    return orgs.some((o) => (tags[o] ?? []).includes(project));
  }

  render(): void {
    const v = this.view;
    if (!v) {
      replace(this.el, this.loadError ? h("p", { class: "warn" }, vt(this.loadError)) : h("p", { class: "muted" }, "Loading…"), this.status);
      return;
    }
    const pendingP = v.principals.filter((p) => p.status === "pending");
    const activeP = v.principals.filter((p) => p.status === "active");
    const pendingG = v.grants.filter((g) => g.status === "pending");
    const liveG = v.grants.filter((g) => g.status === "approved");
    const empty = !pendingP.length && !activeP.length && !pendingG.length && !liveG.length && !v.workloads.length;
    // An organisation's approver (not the owner) gets the grants and workloads of its
    // organisations only; launchers and resource services stay the owner's.
    const approverOnly = v.owner === false;
    replace(
      this.el,
      approverOnly ? h("p", { class: "muted workloads-approver" }, "You approve for some organisations: this shows only their workload grants and workloads. Launchers and resource services are the owner's.") : null,
      this.prepared ? this.reviewCard(this.prepared) : null,
      !this.prepared && this.autoForm ? this.autoForm.el : null,
      empty
        ? h("p", { class: "empty" }, "No workload launchers or resource services. A launcher on an enrolled host proposes itself; each grant for one of its workloads then waits here for your passkey.")
        : [pendingG.map((g) => this.grantCard(g)), approverOnly ? null : pendingP.map((p) => this.principalCard(p)), this.liveGrants(liveG), approverOnly ? null : this.principals(activeP), this.workloads(v)],
      this.status,
    );
  }

  private reviewCard(p: PreparedWorkload): HTMLElement {
    const d = p.description;
    const deny = p.action.endsWith("-deny");
    return h(
      "article",
      { class: "card workload-review", "aria-label": "Confirm the workload decision" },
      h("h3", null, d.headlineParts.map((x) => (typeof x === "string" ? x : h("bdi", null, vt(x.value))))),
      d.warnings.map((w) => h("p", { class: "warn" }, w)),
      h("dl", { class: "facts" }, d.fields.map(([k, val]) => [h("dt", null, k), h("dd", null, h("bdi", null, vt(val)))])),
      deny ? h("label", null, "Reason ", this.note) : null,
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: `btn ${deny ? "deny" : "approve"}`, "data-act": "confirm", on: { click: () => this.confirm() } }, deny ? "Refuse with passkey" : "Approve with passkey"),
        h("button", { type: "button", class: "btn", "data-act": "cancel", on: { click: () => ((this.prepared = null), this.render()) } }, "Cancel"),
      ),
    );
  }

  private grantCard(g: WorkloadGrant): HTMLElement {
    const now = Date.now();
    return h(
      "article",
      { class: "card workload-grant pending", "data-id": g.id, id: `r-${g.id}` },
      h(
        "h3",
        null,
        h("bdi", { class: "host-name" }, vt(g.host)),
        " (launcher ",
        h("bdi", null, vt(g.launcher)),
        ") wants ",
        h("bdi", null, vt(g.operation)),
        " on ",
        h("bdi", null, vt(g.resource)),
        " at ",
        h("bdi", null, vt(g.audience)),
        ` for one workload · Ref ${vt(g.ref)}`,
      ),
      h(
        "dl",
        { class: "facts" },
        [
          ["Workload", `${g.workload} (label “${g.label}”, not verified)`],
          ["Organisation and project", `${g.organisation} / ${g.project}`],
          ["Uses", String(g.max_uses)],
          ["Expires", `${duration(g.ttl_seconds)} after approval`],
          ["Proof key", g.proof_key_fingerprint],
          ["Launcher key", g.launcher_key],
          ["Asked", `${ago(g.created, now)}; lapses in ${countdown(g.deadline, now)}`],
        ].map(([k, val]) => [h("dt", null, k!), h("dd", null, h("bdi", null, vt(val!)))]),
      ),
      h("p", { class: "reason" }, "Reason (from the launcher, not verified): ", h("bdi", null, vt(g.reason))),
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: "btn approve", "data-act": "approve", on: { click: () => this.review("grant-approve", g) } }, "Approve…"),
        h("button", { type: "button", class: "btn deny", "data-act": "deny", on: { click: () => this.review("grant-deny", g) } }, "Refuse…"),
      ),
    );
  }

  private principalCard(p: WorkloadPrincipal): HTMLElement {
    const facts: Array<[string, string]> = [
      ["Host", `${p.host} (from ${p.address})`],
      ["Key", p.key_fingerprint],
    ];
    const c = p.ceiling;
    let untagged: string[] = [];
    if (c) {
      // Projects are tags on Vault items; the broker refuses the approval until each is one.
      const marked = c.projects.map((x) => {
        const t = this.tagged(x, c.organisations);
        if (t === false) untagged.push(x);
        return t === null ? x : `${x} (${t ? "tagged" : "not a tag yet"})`;
      });
      facts.push(["Organisations", c.organisations.join(", ")], ["Projects", marked.join(", ")], ["Audiences", c.audiences.join(", ")], ["Resources", c.resources.join(", ")],
        ["Operations", c.operations.join(", ")], ["Longest grant", duration(c.max_ttl_seconds)], ["Most uses a grant", String(c.max_uses)]);
    } else facts.push(["Audience", p.audience ?? ""]);
    return h(
      "article",
      { class: "card workload-principal pending", "data-id": p.id },
      h("h3", null, h("bdi", { class: "host-name" }, vt(p.host)), ` proposes a workload ${p.role === "launcher" ? "launcher" : "resource service"} `, h("bdi", null, vt(p.name)), ` · Ref ${vt(p.ref)}`),
      h("dl", { class: "facts" }, facts.map(([k, val]) => [h("dt", null, k), h("dd", null, h("bdi", null, vt(val)))])),
      untagged.length
        ? h("p", { class: "warn workload-untagged" }, `Approval is refused until every project is a tag on a Vault item of ${c!.organisations.join(", ")}. Not tagged yet: `, h("bdi", null, vt(untagged.join(", "))), ". Tag an item in the Vault (Projects), or refuse.")
        : null,
      h("p", { class: "reason" }, "Reason (from the host, not verified): ", h("bdi", null, vt(p.reason))),
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: "btn approve", "data-act": "approve", on: { click: () => this.review("principal-approve", p) } }, "Approve…"),
        h("button", { type: "button", class: "btn deny", "data-act": "deny", on: { click: () => this.review("principal-deny", p) } }, "Refuse…"),
      ),
    );
  }

  private liveGrants(gs: WorkloadGrant[]): Child {
    if (!gs.length) return null;
    const now = Date.now();
    return h(
      "section",
      { class: "workload-live" },
      h("h3", null, "Live workload grants"),
      h(
        "ul",
        null,
        gs.map((g) =>
          h(
            "li",
            { "data-id": g.id },
            g.automatic ? h("span", { class: "badge automatic", title: "Approved without a tap by the launcher's automatic approval" }, "automatic") : null,
            g.automatic ? " " : null,
            h("bdi", null, vt(`${g.operation} ${g.resource} at ${g.audience}`)),
            " for workload ",
            h("bdi", null, vt(g.workload.slice(-6))),
            ` of ${vt(g.launcher)} on ${vt(g.host)}: ${g.uses}/${g.max_uses} used, ends in ${g.not_after ? countdown(g.not_after, now) : "?"} `,
            h("button", { type: "button", class: "btn small", "data-act": "revoke-grant", on: { click: () => this.revoke("grant", g.id, "Grant revoked: its next use is refused.") } }, "Revoke"),
          ),
        ),
      ),
    );
  }

  private principals(ps: WorkloadPrincipal[]): Child {
    if (!ps.length) return null;
    return h(
      "section",
      { class: "workload-principals" },
      h("h3", null, "Launchers and resource services"),
      h(
        "ul",
        null,
        ps.map((p) =>
          h(
            "li",
            { "data-id": p.id },
            h("bdi", null, vt(p.name)),
            ` (${p.role === "launcher" ? "launcher" : `resource for ${vt(p.audience ?? "")}`}) on `,
            h("bdi", null, vt(p.host)),
            " ",
            h("button", { type: "button", class: "btn small", "data-act": "revoke-principal", on: { click: () => this.revoke("principal", p.id, "Revoked: everything it held has ended.") } }, "Revoke"),
            p.role === "launcher" && p.ceiling ? this.automatic(p) : null,
          ),
        ),
      ),
    );
  }

  /** A launcher's automatic approval: what it covers and Turn off, or Make automatic…. */
  private automatic(p: WorkloadPrincipal): HTMLElement {
    const a = p.automatic;
    if (!a) {
      return h(
        "div",
        { class: "workload-automatic off" },
        "Every grant needs your passkey. ",
        h("button", { type: "button", class: "btn small", "data-act": "make-automatic", on: { click: () => this.openAuto(p) } }, "Make automatic…"),
      );
    }
    const s = a.subset;
    return h(
      "div",
      { class: "workload-automatic on" },
      h("strong", null, "Automatic"),
      ` for ${countdown(a.until, Date.now())} more: `,
      h("bdi", null, vt(`${s.operations.join(", ")} on ${s.resources.join(", ")} at ${s.audiences.join(", ")} in ${s.organisations.join(", ")} / ${s.projects.join(", ")}`)),
      `, grants of at most ${duration(s.max_ttl_seconds)} and ${s.max_uses} use${s.max_uses === 1 ? "" : "s"}; ${a.grants_last_hour}/${s.max_grants_per_hour} in the last hour. `,
      h("button", { type: "button", class: "btn small deny", "data-act": "automatic-off", on: { click: () => this.revoke("automatic", p.id, "Automatic approval is off: each grant request needs your passkey again.") } }, "Turn off"),
    );
  }

  private workloads(v: WorkloadView): Child {
    if (!v.workloads.length) return null;
    const now = Date.now();
    return h(
      "section",
      { class: "workload-list" },
      h("h3", null, "Running workloads"),
      h(
        "ul",
        null,
        v.workloads.map((w) =>
          h(
            "li",
            { "data-id": w.id },
            h("bdi", null, vt(w.id.slice(-6))),
            " “",
            h("bdi", null, vt(w.label)),
            `” of ${vt(w.launcher)} on ${vt(w.host)} (${vt(w.organisation)} / ${vt(w.project)}), started ${ago(w.created, now)} `,
            h("button", { type: "button", class: "btn small", "data-act": "end-workload", on: { click: () => this.revoke("workload", w.id, "Workload ended: its grants are revoked.") } }, "End"),
          ),
        ),
      ),
    );
  }
}
