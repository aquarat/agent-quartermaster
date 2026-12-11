// Hosts → "aqmas on each host": every enrolled host's CLI version, whether it upgrades itself,
// and the owner's order for automatic fleet upgrades (docs/UPDATES.md "Automatic fleet
// upgrades", docs/API.md "Fleet CLI upgrades").
//
// The bastion never reaches into a host. A host that opted in (aqmas autoupgrade enable)
// checks in every few minutes; while the order is on it upgrades itself to the bastion's
// verified release through the same checks as `aqmas upgrade`. Turning the order on is a
// signed action (object "fleet"); turning it off needs only the session.

import { ApiError, type Api } from "./api";
import { decode, encode } from "./b64url";
import { challengeCommitsTo, describe, fleetParams, mismatches, parseCanonical, type Canonical, type Description } from "./canonical";
import { h, replace, type Child } from "./dom";
import { CHALLENGE_LIFETIME_MS, FlowError, explainError } from "./flows";
import { absoluteTime, ago, visibleText as vt } from "./format";
import { decodeRequestOptions, encodeAssertion, unwrapPublicKey, type Authenticator } from "./webauthn";

// ---- the server's answers (internal/api/fleet.go) ----

export interface FleetHost {
  id: string;
  name: string;
  class: string;
  version: string;
  os: string;
  arch: string;
  install: string;
  autoupgrade: string;
  seen_at: string | null;
  checkin_at: string | null;
  result: string;
  result_from: string;
  result_to: string;
  result_error: string;
  result_at: string | null;
  behind: boolean;
}

export interface FleetView {
  bastion_version: string;
  target: string;
  target_sha256?: Record<string, string> | null;
  mode: string;
  order_version?: string;
  order_set_at?: string | null;
  revision: number;
  hosts: FleetHost[];
}

const RELEASE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

/** a newer than b, both MAJOR.MINOR.PATCH (release.Newer); false for anything else. */
export function newer(a: string, b: string): boolean {
  if (!RELEASE.test(a) || !RELEASE.test(b)) return false;
  const x = a.split(".").map(Number), y = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i]! > y[i]!;
  return false;
}

/** One host's state in a few words, and how it should stand out. */
export function hostState(v: FleetView, host: FleetHost): { label: string; tone: "ok" | "behind" | "unknown" | "failed" } {
  if (!host.version) return { label: "not reported yet", tone: "unknown" };
  if (host.result === "failed" && host.result_to && newer(host.result_to, host.version)) return { label: `upgrade to ${host.result_to} failed`, tone: "failed" };
  // A root timer that refused because its enrolment no longer matches what it was enabled with.
  if (host.result === "failed" && !host.result_to) return { label: "automatic upgrade refused", tone: "failed" };
  if (v.target && newer(v.target, host.version)) return { label: `behind (${v.target} available)`, tone: "behind" };
  if (v.target && host.version === v.target) return { label: "current", tone: "ok" };
  if (v.target && newer(host.version, v.target)) return { label: "newer than the bastion's", tone: "ok" };
  return { label: RELEASE.test(host.version) ? "no verified target" : "development build", tone: "unknown" };
}

/** What the host's own timer does (or why it has none). */
export function autoWords(host: FleetHost): string {
  switch (host.autoupgrade) {
    case "user":
      return "on (user timer)";
    case "system":
      return "on (root timer)";
  }
  if (!host.version) return "unknown";
  if (!host.os) return "not reported (CLI before 0.13.0)";
  return "off";
}

/** The command that opts this host in, as the host's owner would type it. */
export function enableCommand(host: FleetHost): string {
  return host.install === "system" ? "sudo aqmas autoupgrade enable" : "aqmas autoupgrade enable";
}

export function platformWords(host: FleetHost): string {
  if (!host.os) return "";
  const os = host.os === "darwin" ? "macOS" : host.os === "linux" ? "Linux" : host.os;
  const install = host.install === "user" ? "user install" : host.install === "system" ? "system-wide" : host.install ? "other location" : "";
  return [`${os} ${host.arch}`.trim(), install].filter(Boolean).join(", ");
}

/** Counts for the summary line. */
const SUMMARY_KEY = "aqmas.fleet.summary-hidden";

/** Whether the owner hid the automatic-upgrades card in this browser. */
function summaryHidden(): boolean {
  try {
    return localStorage.getItem(SUMMARY_KEY) === "1";
  } catch {
    return false;
  }
}

function setSummaryHidden(hidden: boolean): void {
  try {
    if (hidden) localStorage.setItem(SUMMARY_KEY, "1");
    else localStorage.removeItem(SUMMARY_KEY);
  } catch {
    /* no storage: the card simply stays */
  }
}

export function fleetCounts(v: FleetView): { hosts: number; behind: number; auto: number; unreported: number; failed: number } {
  let behind = 0, auto = 0, unreported = 0, failed = 0;
  for (const x of v.hosts) {
    if (x.behind) behind++;
    if (x.autoupgrade) auto++;
    if (!x.version) unreported++;
    if (hostState(v, x).tone === "failed") failed++;
  }
  return { hosts: v.hosts.length, behind, auto, unreported, failed };
}

// ---- the signed order ----

export interface PreparedFleet {
  version: string;
  challengeId: string;
  canonicalText: string;
  canonical: Canonical;
  description: Description;
  options: PublicKeyCredentialRequestOptions;
  validUntil: number;
}

const ISSUED_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;

/** Ask for a challenge for "follow the bastion's release, now `version`" and check that its
 * canonical text is exactly that and that the WebAuthn challenge is its SHA-256. Nothing is
 * signed here. */
export async function prepareFleet(api: Api, version: string, now = Date.now()): Promise<PreparedFleet> {
  if (!api.fleetPost) throw new FlowError("This page cannot reach the fleet routes.");
  let params: string;
  try {
    params = fleetParams(version);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const r = await api.fleetPost<{ challenge_id?: unknown; canonical?: unknown; public_key?: unknown; open?: unknown }>("challenge", {
    action: "set",
    id: "cli",
    params: { mode: "follow", version },
  });
  if (!r || typeof r.challenge_id !== "string" || !r.challenge_id) throw new FlowError("The server sent no challenge id.");
  if (typeof r.canonical !== "string") throw new FlowError("The server sent no action text to confirm.");
  if (r.open !== undefined && r.open !== null) throw new FlowError("Not signing: a fleet order opens no bucket.");
  let c: Canonical;
  try {
    c = parseCanonical(r.canonical);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const problems = mismatches(c, { action: "set", object: "fleet", id: "cli", params });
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
  return { version, challengeId: r.challenge_id, canonicalText: r.canonical, canonical: c, description: describe(c), options, validUntil: now + timeout };
}

/** Passkey prompt + decide; call straight from the owner's tap (Safari's user gesture). */
export async function completeFleet(api: Api, auth: Authenticator, p: PreparedFleet): Promise<FleetView> {
  const cred = await auth.get(p.options);
  return api.fleetPost!<FleetView>("decide", { challenge_id: p.challengeId, assertion: encodeAssertion(cred) });
}

// ---- the panel ----

export interface FleetHooks {
  signedOut?: () => void;
}

/** Hosts → "aqmas on each host". Loads by itself and redraws after each action. */
export class FleetPanel {
  readonly el = h("div", { class: "fleet-panel" });
  private view: FleetView | null = null;
  private loadError = "";
  private prepared: PreparedFleet | null = null;
  private busy = false;
  private status = h("p", { class: "fleet-status", role: "status" });
  private timer: number | undefined;

  constructor(
    private api: Api,
    private auth: Authenticator,
    private hooks: FleetHooks = {},
  ) {}

  /** Load now and every 30 s while the page is open. */
  start(): void {
    void this.load();
    if (this.timer === undefined && typeof window !== "undefined") this.timer = window.setInterval(() => void this.load(), 30_000);
  }

  stop(): void {
    if (this.timer !== undefined) window.clearInterval(this.timer);
    this.timer = undefined;
  }

  async load(): Promise<void> {
    if (this.busy) return;
    try {
      this.view = await this.api.fleet!();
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

  private async act(what: () => Promise<FleetView | null>, done: string): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    for (const b of this.el.querySelectorAll<HTMLButtonElement>("button")) b.disabled = true;
    let msg = done, bad = false;
    try {
      const v = await what();
      if (v) this.view = v;
    } catch (e) {
      if (e instanceof ApiError && e.code === "unauthenticated") {
        this.busy = false;
        return this.hooks.signedOut?.();
      }
      msg = explainError(e);
      bad = true;
    }
    this.busy = false;
    this.render();
    if (msg) this.say(msg, bad);
  }

  /** Review step: fetch and check the challenge, then show exactly what the passkey signs. */
  private review(version: string): void {
    void this.act(async () => {
      this.prepared = await prepareFleet(this.api, version);
      return null;
    }, "");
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
    // The passkey prompt starts inside the tap, before any other await.
    void this.act(() => completeFleet(this.api, this.auth, p), `Automatic upgrades are on: opted-in hosts follow ${p.version}.`);
  }

  private turnOff(): void {
    const v = this.view;
    if (!v) return;
    void this.act(() => this.api.fleetPost!<FleetView>("off", { expected_revision: v.revision }), "Automatic upgrades are off. Hosts keep the version they run.");
  }

  render(): void {
    const v = this.view;
    if (!v) {
      replace(this.el, this.loadError ? h("p", { class: "warn" }, vt(this.loadError)) : h("p", { class: "muted" }, "Loading…"), this.status);
      return;
    }
    replace(this.el, this.summary(v), this.prepared ? this.reviewCard(this.prepared) : null, this.table(v), this.status);
  }

  private summary(v: FleetView): HTMLElement {
    const n = fleetCounts(v);
    const on = v.mode === "follow";
    // Hidden (this browser remembers): one line that still says whether hosts follow and how
    // many are behind or failed, with Show. A review in progress always shows the card.
    if (summaryHidden() && !this.prepared) {
      return h(
        "p",
        { class: "fleet-summary-line" },
        h("span", { class: `badge ${on ? "fleet-on" : ""}` }, on ? "Automatic upgrades on" : "Automatic upgrades off"),
        " ",
        n.hosts === 1 ? "1 enrolled host" : `${n.hosts} enrolled hosts`,
        n.behind ? `, ${n.behind} behind` : "",
        n.failed ? `, ${n.failed} failed` : "",
        ". ",
        h("button", { type: "button", class: "btn small", "data-act": "show-summary", on: { click: () => (setSummaryHidden(false), this.render()) } }, "Show"),
      );
    }
    const lines: Child[] = [];
    lines.push(
      h(
        "p",
        null,
        v.target
          ? ["The bastion's verified release is ", h("strong", null, vt(v.target)), v.bastion_version && v.bastion_version !== v.target ? ` (aqmasd runs ${vt(v.bastion_version)})` : "", ". "]
          : ["The bastion holds no verified release record yet, so there is nothing to upgrade hosts to (Settings → Setup sets up self-update). "],
        n.hosts === 1 ? "1 enrolled host" : `${n.hosts} enrolled hosts`,
        n.behind ? `, ${n.behind} behind` : "",
        n.unreported ? `, ${n.unreported} not reported yet` : "",
        `; ${n.auto} upgrade${n.auto === 1 ? "s" : ""} automatically.`,
      ),
    );
    if (on) {
      lines.push(
        h(
          "p",
          { class: "fleet-order on", "data-mode": "follow" },
          h("span", { class: "badge fleet-on" }, "Automatic upgrades on"),
          " Opted-in hosts follow the bastion's verified release",
          v.order_version ? [" (", vt(v.order_version), " when you turned this on", v.order_set_at ? `, ${absoluteTime(v.order_set_at)}` : "", ")"] : "",
          ", and each later release you approve for the bastion. A host upgrades within minutes of its next check-in.",
        ),
      );
    } else {
      lines.push(h("p", { class: "fleet-order off", "data-mode": "off" }, "Automatic upgrades are off: hosts are upgraded by hand (aqmas upgrade on each)."));
    }
    const actions: Child[] = [];
    if (!on && v.target && !this.prepared)
      actions.push(h("button", { type: "button", class: "btn approve", "data-act": "review", on: { click: () => this.review(v.target) } }, `Upgrade fleet CLIs to ${v.target}…`));
    if (on) actions.push(h("button", { type: "button", class: "btn", "data-act": "off", on: { click: () => this.turnOff() } }, "Turn automatic upgrades off"));
    actions.push(h("button", { type: "button", class: "btn", "data-act": "hide-summary", on: { click: () => (setSummaryHidden(true), this.render()) } }, "Hide"));
    return h(
      "article",
      { class: "card fleet-summary" },
      lines,
      h(
        "p",
        { class: "muted" },
        "A host takes part once its owner runs ",
        h("code", null, "aqmas autoupgrade enable"),
        " on it (",
        h("code", null, "sudo aqmas autoupgrade enable"),
        " for a system-wide install). The bastion never logs in to a host: each one checks in with its own enrolment, checks the release against GitHub itself, and never downgrades.",
      ),
      h("div", { class: "actions" }, actions),
    );
  }

  private reviewCard(p: PreparedFleet): HTMLElement {
    const d = p.description;
    return h(
      "article",
      { class: "card fleet-review", "aria-label": "Confirm the fleet upgrade order" },
      h("h3", null, d.headlineParts.map((x) => (typeof x === "string" ? x : h("bdi", null, vt(x.value))))),
      d.warnings.map((w) => h("p", { class: "warn" }, w)),
      h("details", null, h("summary", null, "Exactly what the passkey signs"), h("dl", { class: "facts" }, d.fields.map(([k, val]) => [h("dt", null, k), h("dd", null, h("bdi", null, vt(val)))]))),
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: "btn approve", "data-act": "confirm", on: { click: () => this.confirm() } }, "Approve with passkey"),
        h("button", { type: "button", class: "btn", "data-act": "cancel", on: { click: () => ((this.prepared = null), this.render()) } }, "Cancel"),
      ),
    );
  }

  private table(v: FleetView): HTMLElement {
    if (!v.hosts.length) return h("p", { class: "empty" }, "No enrolled hosts.");
    const now = Date.now();
    const rows = v.hosts.map((x) => {
      const st = hostState(v, x);
      const last = x.result
        ? [
            x.result === "upgraded" ? `upgraded ${vt(x.result_from)} → ${vt(x.result_to)}` : x.result_to ? `failed ${vt(x.result_from)} → ${vt(x.result_to)}` : "refused",
            x.result_at ? ` (${ago(x.result_at, now)})` : "",
            x.result_error ? h("div", { class: "fleet-error" }, vt(x.result_error)) : null,
          ]
        : "none";
      const auto: Child[] = [autoWords(x)];
      if (!x.autoupgrade && x.version) auto.push(h("div", { class: "muted small" }, "to opt in, on the host: ", h("code", null, enableCommand(x))));
      return h(
        "tr",
        { class: `fleet-host ${st.tone}`, "data-host": x.name, "data-tone": st.tone },
        h("th", null, h("bdi", null, vt(x.name))),
        h("td", null, x.version ? vt(x.version) : "—", " ", h("span", { class: `badge fleet-${st.tone}` }, st.label)),
        h("td", null, platformWords(x) || "—"),
        h("td", null, auto),
        h("td", null, x.seen_at ? ago(x.seen_at, now) : "never", x.checkin_at ? h("div", { class: "muted small" }, `check-in ${ago(x.checkin_at, now)}`) : null),
        h("td", null, last),
      );
    });
    return h(
      "div",
      { class: "fleet-table-wrap" },
      h(
        "table",
        { class: "fleet-table" },
        h("thead", null, h("tr", null, ["Host", "aqmas", "Platform", "Automatic upgrades", "Last seen", "Last automatic upgrade"].map((c) => h("th", null, c)))),
        h("tbody", null, rows),
      ),
    );
  }
}
