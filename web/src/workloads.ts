// Hosts → Workloads (docs/WORKLOADS.md, decision 261213-235700-01): launchers and resource
// services the hosts proposed, grants for single workloads, and what is live. Approving or
// refusing is a signed action (object "workload"); revoking only takes access away and needs
// the session only.

import { ApiError, type Api } from "./api";
import { decode, encode } from "./b64url";
import { challengeCommitsTo, describe, mismatches, parseCanonical, type Canonical, type Description } from "./canonical";
import { h, replace, type Child } from "./dom";
import { CHALLENGE_LIFETIME_MS, FlowError, explainError } from "./flows";
import { ago, countdown, duration, visibleText as vt } from "./format";
import { decodeRequestOptions, encodeAssertion, unwrapPublicKey, type Authenticator } from "./webauthn";
import { grantParams, principalParams, type WorkloadAction, type WorkloadGrant, type WorkloadPrincipal, type WorkloadView } from "./workloadplan";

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

/** The params the card's item signs. */
export function cardParams(item: WorkloadPrincipal | WorkloadGrant, action: WorkloadAction): string {
  return action.startsWith("principal-") ? principalParams(item as WorkloadPrincipal) : grantParams(item as WorkloadGrant);
}

/** Ask for a challenge and check that its canonical text signs exactly what the card shows
 * and that the WebAuthn challenge is its SHA-256. Nothing is signed here. */
export async function prepareWorkload(api: Api, action: WorkloadAction, item: WorkloadPrincipal | WorkloadGrant, now = Date.now()): Promise<PreparedWorkload> {
  if (!api.workloadsPost) throw new FlowError("This page cannot reach the workload routes.");
  const r = await api.workloadsPost<{ challenge_id?: unknown; canonical?: unknown; public_key?: unknown; open?: unknown }>("challenge", { action, id: item.id });
  if (!r || typeof r.challenge_id !== "string" || !r.challenge_id) throw new FlowError("The server sent no challenge id.");
  if (typeof r.canonical !== "string") throw new FlowError("The server sent no action text to confirm.");
  if (r.open !== undefined && r.open !== null) throw new FlowError("Not signing: a workload decision opens no bucket.");
  let c: Canonical;
  try {
    c = parseCanonical(r.canonical);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const problems = mismatches(c, { action, object: "workload", id: item.id, params: cardParams(item, action) });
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
    if (this.busy || this.prepared) return;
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
    void this.act(() => completeWorkload(this.api, this.auth, p, note), p.action.endsWith("-approve") ? "Approved." : "Refused.");
  }

  private revoke(what: "grant" | "workload" | "principal", id: string, done: string): void {
    void this.act(() => this.api.workloadsPost!<WorkloadView>("revoke", { what, id }), done, false);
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
    replace(
      this.el,
      this.prepared ? this.reviewCard(this.prepared) : null,
      empty
        ? h("p", { class: "empty" }, "No workload launchers or resource services. A launcher on an enrolled host proposes itself; each grant for one of its workloads then waits here for your passkey.")
        : [pendingG.map((g) => this.grantCard(g)), pendingP.map((p) => this.principalCard(p)), this.liveGrants(liveG), this.principals(activeP), this.workloads(v)],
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
    if (c) {
      facts.push(["Organisations", c.organisations.join(", ")], ["Projects", c.projects.join(", ")], ["Audiences", c.audiences.join(", ")], ["Resources", c.resources.join(", ")],
        ["Operations", c.operations.join(", ")], ["Longest grant", duration(c.max_ttl_seconds)], ["Most uses a grant", String(c.max_uses)]);
    } else facts.push(["Audience", p.audience ?? ""]);
    return h(
      "article",
      { class: "card workload-principal pending", "data-id": p.id },
      h("h3", null, h("bdi", { class: "host-name" }, vt(p.host)), ` proposes a workload ${p.role === "launcher" ? "launcher" : "resource service"} `, h("bdi", null, vt(p.name)), ` · Ref ${vt(p.ref)}`),
      h("dl", { class: "facts" }, facts.map(([k, val]) => [h("dt", null, k), h("dd", null, h("bdi", null, vt(val)))])),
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
          ),
        ),
      ),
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
