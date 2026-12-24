// Hosts → agents reading and changing aqmas (docs/TREE.md, decision 261215-150000-02): read
// requests for a branch of aqmas's own data, batches of setting changes, and the live read
// grants. Approving or refusing is a signed action (object "tree"); revoking a read grant only
// takes access away and needs the session only.

import { ApiError, type Api } from "./api";
import { decode, encode } from "./b64url";
import { challengeCommitsTo, describe, mismatches, parseCanonical, type Canonical, type Description } from "./canonical";
import { h, replace, type Child } from "./dom";
import { CHALLENGE_LIFETIME_MS, FlowError, explainError } from "./flows";
import { ago, countdown, duration, visibleText as vt } from "./format";
import { TREE_WRITE_ACTIONS, oldText, readParams, valueText, writeParams, type TreeAction, type TreeRequest, type TreeView } from "./treeplan";
import { ruleSteps } from "./vault";
import { decodeRequestOptions, encodeAssertion, unwrapPublicKey, type Authenticator } from "./webauthn";

export interface PreparedTree {
  action: TreeAction;
  id: string;
  challengeId: string;
  canonical: Canonical;
  description: Description;
  options: PublicKeyCredentialRequestOptions;
  validUntil: number;
}

const ISSUED_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;

/** The params the card signs for this action and the owner's choice of lengths. */
export function cardParams(r: TreeRequest, action: TreeAction, ttl: number, standing: number): string {
  if (r.kind === "read") return action === "read-approve" ? readParams(r, ttl, standing) : readParams(r, r.ttl_seconds ?? 0, 0);
  return writeParams(r);
}

/** Ask for a challenge and check that its canonical text signs exactly what the card shows
 * and that the WebAuthn challenge is its SHA-256. Nothing is signed here. */
export async function prepareTree(api: Api, action: TreeAction, r: TreeRequest, ttl = 0, standing = 0, now = Date.now()): Promise<PreparedTree> {
  if (!api.treePost) throw new FlowError("This page cannot reach the tree routes.");
  const body: Record<string, unknown> = { action, id: r.id };
  if (action === "read-approve") {
    body["ttl_seconds"] = ttl;
    if (standing > 0) body["standing_seconds"] = standing;
  }
  const res = await api.treePost<{ challenge_id?: unknown; canonical?: unknown; public_key?: unknown; open?: unknown }>("challenge", body);
  if (!res || typeof res.challenge_id !== "string" || !res.challenge_id) throw new FlowError("The server sent no challenge id.");
  if (typeof res.canonical !== "string") throw new FlowError("The server sent no action text to confirm.");
  if (res.open !== undefined && res.open !== null) throw new FlowError("Not signing: a tree decision opens no bucket.");
  let c: Canonical;
  try {
    c = parseCanonical(res.canonical);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const problems = mismatches(c, { action, object: "tree", id: r.id, params: cardParams(r, action, ttl, standing) });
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
    pk = unwrapPublicKey(res.public_key);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const challenge = pk["challenge"];
  if (typeof challenge !== "string") throw new FlowError("Not signing: the server sent no WebAuthn challenge.");
  if (!(await challengeCommitsTo(res.canonical, challenge))) throw new FlowError("Not signing: the passkey challenge does not match the action shown.");
  if (pk["extensions"] !== undefined && pk["extensions"] !== null) throw new FlowError("Not signing: the request carries unexpected extensions.");
  const options = decodeRequestOptions(res.public_key);
  const timeout = typeof options.timeout === "number" && options.timeout > 0 ? Math.min(options.timeout, CHALLENGE_LIFETIME_MS) : CHALLENGE_LIFETIME_MS;
  options.timeout = timeout;
  return { action, id: r.id, challengeId: res.challenge_id, canonical: c, description: describe(c), options, validUntil: now + timeout };
}

/** Passkey prompt + decide; call straight from the owner's tap (Safari's user gesture). */
export async function completeTree(api: Api, auth: Authenticator, p: PreparedTree, note = ""): Promise<unknown> {
  const cred = await auth.get(p.options);
  const body: Record<string, unknown> = { challenge_id: p.challengeId, assertion: encodeAssertion(cred) };
  if (note && p.action.endsWith("-deny")) body["note"] = note;
  return api.treePost!("decide", body);
}

/** Grant lengths the owner may pick: what was asked, and shorter round lengths. */
export function grantChoices(asked: number): number[] {
  return [...new Set([asked, ...[3600, 1800, 900, 300].filter((s) => s < asked)])];
}

/** "Don't ask again" lengths the owner may pick for a grant of ttl: none, or at least ttl and at
 * most max (the view's max_rule_seconds, the broker's ceiling): 1, 4, 8 and 24 hours, then 3,
 * 7 and 30 days and max itself only where max allows them. */
export function ruleChoices(ttl: number, max: number): number[] {
  return [0, ...ruleSteps(max, [3600, 4 * 3600, 8 * 3600, 86400]).filter((s) => s >= ttl)];
}

export interface TreeHooks {
  signedOut?: () => void;
}

/** Hosts → agents reading and changing aqmas. Loads by itself and redraws after each action. */
export class TreePanel {
  readonly el = h("div", { class: "tree-panel" });
  private view: TreeView | null = null;
  private loadError = "";
  private prepared: PreparedTree | null = null;
  private busy = false;
  private status = h("p", { class: "tree-status", role: "status" });
  private note = h("input", { type: "text", class: "tree-note", maxlength: "500", placeholder: "Reason for the refusal (optional, shown to the agent)" }) as HTMLInputElement;
  private choice = new Map<string, { ttl: number; standing: number }>();
  private timer: number | undefined;

  constructor(
    private api: Api,
    private auth: Authenticator,
    private hooks: TreeHooks = {},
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
      this.view = await this.api.tree!();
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
    let msg = done,
      bad = false;
    try {
      const v = await what();
      if (v && typeof v === "object" && Array.isArray((v as TreeView).pending)) this.view = v as TreeView;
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

  private chosen(r: TreeRequest): { ttl: number; standing: number } {
    return this.choice.get(r.id) ?? { ttl: r.ttl_seconds ?? 0, standing: 0 };
  }

  private review(action: TreeAction, r: TreeRequest): void {
    const c = this.chosen(r);
    void this.act(async () => {
      this.prepared = await prepareTree(this.api, action, r, c.ttl, c.standing);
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
    void this.act(() => completeTree(this.api, this.auth, p, note), p.action === "write-approve" ? "Applied." : p.action === "read-approve" ? "Approved." : "Refused.");
  }

  private revoke(id: string): void {
    void this.act(() => this.api.treePost!<TreeView>("revoke", { id }), "Ended. A \"don't ask again\" rule that came with it or approved it is ended too, with the read grants that rule approved.", false);
  }

  render(): void {
    const v = this.view;
    if (!v) {
      replace(this.el, this.loadError ? h("p", { class: "warn" }, vt(this.loadError)) : h("p", { class: "muted" }, "Loading…"), this.status);
      return;
    }
    const empty = !v.pending.length && !v.live.length;
    replace(
      this.el,
      this.prepared ? this.reviewCard(this.prepared) : null,
      empty
        ? h("p", { class: "empty" }, "No agent is reading or changing aqmas. An agent asks to read a branch (aqmas tree request) or proposes changes to settings (aqmas tree propose); each waits here for your passkey.")
        : [v.pending.map((r) => (r.kind === "write" ? this.writeCard(r) : this.readCard(r, v.max_rule_seconds))), this.liveGrants(v.live)],
      this.status,
    );
  }

  private reviewCard(p: PreparedTree): HTMLElement {
    const d = p.description;
    const deny = p.action.endsWith("-deny");
    return h(
      "article",
      { class: "card tree-review", "aria-label": "Confirm the decision" },
      h("h3", null, d.headlineParts.map((x) => (typeof x === "string" ? x : h("bdi", null, vt(x.value))))),
      d.warnings.map((w) => h("p", { class: "warn" }, w)),
      h("dl", { class: "facts" }, d.fields.map(([k, val]) => [h("dt", null, h("bdi", null, vt(k))), h("dd", null, h("bdi", null, vt(val)))])),
      deny ? h("label", null, "Reason ", this.note) : null,
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: `btn ${deny ? "deny" : "approve"}`, "data-act": "confirm", on: { click: () => this.confirm() } }, deny ? "Refuse with passkey" : p.action === "write-approve" ? "Apply with passkey" : "Approve with passkey"),
        h("button", { type: "button", class: "btn", "data-act": "cancel", on: { click: () => ((this.prepared = null), this.render()) } }, "Cancel"),
      ),
    );
  }

  private select(values: number[], current: number, label: (n: number) => string, set: (n: number) => void): HTMLSelectElement {
    const el = h("select", { on: { change: (e: Event) => set(Number((e.target as HTMLSelectElement).value)) } }, values.map((n) => h("option", { value: String(n) }, label(n)))) as HTMLSelectElement;
    el.value = String(current);
    return el;
  }

  private readCard(r: TreeRequest, maxRule: number): HTMLElement {
    const now = Date.now();
    const asked = r.ttl_seconds ?? 0;
    const c = this.chosen(r);
    const setTTL = (n: number) => {
      const standing = c.standing > 0 && c.standing < n ? 0 : c.standing;
      this.choice.set(r.id, { ttl: n, standing });
      this.render();
    };
    const setRule = (n: number) => {
      this.choice.set(r.id, { ttl: c.ttl, standing: n });
      this.render();
    };
    return h(
      "article",
      { class: "card tree-read pending", "data-id": r.id, id: `r-${r.id}` },
      h("h3", null, h("bdi", { class: "host-name" }, vt(r.host)), " wants to read ", h("bdi", null, vt(r.path ?? "")), ` · Ref ${vt(r.ref)}`),
      h(
        "dl",
        { class: "facts" },
        [
          ["Branch", `${r.path} and everything below it, within the organisations that admit ${r.host}; never secrets`],
          ["Asked for", duration(asked)],
          ["From", r.address],
          ["Asked", `${ago(r.created, now)}; lapses in ${countdown(r.expires, now)}`],
        ].map(([k, val]) => [h("dt", null, k!), h("dd", null, h("bdi", null, vt(val!)))]),
      ),
      h("p", { class: "reason" }, "Reason (from the agent, not verified): ", h("bdi", null, vt(r.reason))),
      h(
        "p",
        { class: "choices" },
        h("label", null, "Grant ", this.select(grantChoices(asked), c.ttl, duration, setTTL)),
        " ",
        h("label", null, "Don't ask again ", this.select(ruleChoices(c.ttl, maxRule), c.standing, (n) => (n === 0 ? "no" : `for ${duration(n)}`), setRule)),
      ),
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: "btn approve", "data-act": "approve", on: { click: () => this.review("read-approve", r) } }, "Approve…"),
        h("button", { type: "button", class: "btn deny", "data-act": "deny", on: { click: () => this.review("read-deny", r) } }, "Refuse…"),
      ),
    );
  }

  private writeCard(r: TreeRequest): HTMLElement {
    const now = Date.now();
    const writes = r.writes ?? [];
    const actions = [...new Set(writes.map((w) => w.action))];
    return h(
      "article",
      { class: "card tree-write pending", "data-id": r.id, id: `r-${r.id}` },
      h("h3", null, h("bdi", { class: "host-name" }, vt(r.host)), ` proposes ${writes.length} change${writes.length === 1 ? "" : "s"} to aqmas settings · Ref ${vt(r.ref)}`),
      h(
        "table",
        { class: "tree-changes" },
        h("thead", null, h("tr", null, h("th", null, "Setting"), h("th", null, "Now"), h("th", null, "Change to"))),
        h(
          "tbody",
          null,
          writes.map((w) => h("tr", { "data-path": w.path }, h("td", null, h("bdi", null, vt(w.path))), h("td", null, vt(oldText(w))), h("td", null, h("strong", null, vt(valueText(w.new) ?? "?"))))),
        ),
      ),
      actions.map((a) => h("p", { class: "warn" }, TREE_WRITE_ACTIONS[a] ?? a)),
      h("p", { class: "muted" }, "One tap applies all of these or none. If any setting is no longer the value shown under Now when you tap, nothing is applied."),
      h("p", { class: "reason" }, "Reason (from the agent, not verified): ", h("bdi", null, vt(r.reason))),
      h("p", { class: "muted" }, `From ${vt(r.address)}; asked ${ago(r.created, now)}; lapses in ${countdown(r.expires, now)}`),
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: "btn approve", "data-act": "approve", on: { click: () => this.review("write-approve", r) } }, "Apply…"),
        h("button", { type: "button", class: "btn deny", "data-act": "deny", on: { click: () => this.review("write-deny", r) } }, "Refuse…"),
      ),
    );
  }

  private liveGrants(rs: TreeRequest[]): Child {
    if (!rs.length) return null;
    const now = Date.now();
    return h(
      "section",
      { class: "tree-live" },
      h("h3", null, "Live read grants"),
      h(
        "ul",
        null,
        rs.map((r) =>
          h(
            "li",
            { "data-id": r.id },
            h("bdi", null, vt(r.host)),
            " reads ",
            h("bdi", null, vt(r.path ?? "")),
            (r.until ?? 0) > now ? ` for ${countdown(r.until!, now)} more` : " (grant ended)",
            (r.standing_until ?? 0) > now
              ? r.rule_paused
                ? `; "don't ask again" is paused since the broker restarted (or Close all): its next request is a card (${countdown(r.standing_until!, now)} left)`
                : `; asks again without a card for ${countdown(r.standing_until!, now)}`
              : "",
            r.rule ? " (approved by a rule)" : "",
            " ",
            h("button", { type: "button", class: "btn small", "data-act": "revoke", on: { click: () => this.revoke(r.id) } }, "End"),
          ),
        ),
      ),
    );
  }
}
