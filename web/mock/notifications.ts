// Mock of Settings → Notifications (docs/NOTIFICATIONS.md): GET /api/ui/notifications and the
// Web Push subscribe/remove/test and ntfy test endpoints, in memory. The VAPID public key is a
// real P-256 key made at start, so a real browser pointed at the mock can subscribe; tests
// are recorded, nothing is sent.
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { subscribeAddress } from "../src/notifications";

export interface MockSub {
  id: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  label: string;
  created_at: string;
  last_success_at?: string;
  last_failure_at?: string;
  last_error: string;
}

/** An Apple device registration as the broker stores it (MOBILE.md); the page never sees
 * `installation`. created/updated/from are absent for a row an earlier build stored. */
export interface MockAppleDevice {
  id: string;
  channel: string;
  installation: string;
  created_at?: string;
  updated_at?: string;
  from?: string;
}

const iso = (t = Date.now()) => new Date(t).toISOString().replace(/\.\d+Z$/, "Z");
const B64URL = /^[A-Za-z0-9_-]+$/;
const len = (s: string) => Buffer.from(s, "base64url").length;

/** What the ntfy reveal needs from the mock's passkey ceremony (as the config review). */
export interface RevealDeps {
  issue(text: string, canonical: Record<string, unknown>, session: string | undefined): { id: string; challenge: string };
  redeem(challengeId: unknown, assertion: unknown, session: string | undefined): Record<string, unknown>;
  requestOptions(req: Request, challenge: string): unknown;
  audit(action: string, object: string, detail: string): void;
  seal(): { installation: string; epoch: string } | null;
}

export class MockNotifications {
  /** Push available (false mimics a broker mode without Web Push). */
  available = true;
  ntfy = { configured: true, host: "ntfy.example.com", source: "config" as "config" | "database" | "" };
  /** The whole topic URL: the broker reveals it only after a passkey tap. */
  topicUrl = "https://ntfy.example.com/aqmas-0123456789abcdef0123456789abcdef";
  /** The address phones subscribe at ("" = not set) and the count of its changes. */
  subscribeAt = "";
  subscribeRevision = 0;
  /** Set by the mock server: the passkey ceremony for the reveal. */
  revealDeps?: RevealDeps;
  max = 10;
  subs: MockSub[] = [];
  /** Apple alerts: off by default (most brokers have no [apns]); tests turn them on. */
  apple = { available: false, channel: "production:com.example.approvals", max: 16, devices: [] as MockAppleDevice[] };
  /** What was audited here (action, object, detail), as the broker would. */
  audited: [string, string, string][] = [];
  /** What tests sent: subscription ids and "ntfy". */
  sent: string[] = [];
  /** The answer to the next push test (an HTTP status the "push service" gives). */
  nextTestStatus = 201;
  readonly vapid: string;
  private lastTest = 0;

  constructor() {
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = publicKey.export({ format: "jwk" });
    this.vapid = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]).toString("base64url");
  }

  view() {
    return {
      ntfy: { ...(this.ntfy.configured ? this.ntfy : { configured: false, host: "", source: "" }), subscribe_at: this.subscribeAt, subscribe_revision: this.subscribeRevision },
      push: {
        available: this.available,
        vapid_public_key: this.available ? this.vapid : "",
        max_subscriptions: this.max,
        subscriptions: this.available
          ? this.subs.map((s) => ({
              id: s.id,
              label: s.label,
              service: new URL(s.endpoint).hostname,
              endpoint_sha256: createHash("sha256").update(s.endpoint, "utf8").digest("hex"),
              created_at: s.created_at,
              ...(s.last_success_at ? { last_success_at: s.last_success_at } : {}),
              ...(s.last_failure_at ? { last_failure_at: s.last_failure_at } : {}),
              last_error: s.last_error,
            }))
          : [],
      },
      apple: {
        available: this.apple.available,
        channel: this.apple.available ? this.apple.channel : "",
        max_devices: this.apple.max,
        devices: this.apple.available
          ? this.apple.devices.map((d) => {
              const [environment, topic] = [d.channel.slice(0, d.channel.indexOf(":")), d.channel.slice(d.channel.indexOf(":") + 1)];
              return {
                id: d.id,
                ref: d.installation.slice(-6).toUpperCase(),
                installation_sha256: createHash("sha256").update(d.installation, "utf8").digest("hex"),
                environment,
                topic,
                active: d.channel === this.apple.channel,
                ...(d.created_at ? { created_at: d.created_at } : {}),
                ...(d.updated_at ? { updated_at: d.updated_at } : {}),
                ...(d.from ? { from: d.from } : {}),
              };
            })
          : [],
      },
    };
  }

  /** Add a device as the app's registration would (tests and a hand-run mock). */
  addAppleDevice(o: Partial<MockAppleDevice> = {}): MockAppleDevice {
    const now = iso();
    const d: MockAppleDevice = { id: randomBytes(16).toString("hex"), channel: this.apple.channel, installation: randomBytes(16).toString("hex"), created_at: now, updated_at: now, from: "192.0.2.10", ...o };
    this.apple.devices.push(d);
    return d;
  }

  /** POST /api/ui/notifications/ntfy/reveal/{challenge,finish} (docs/API.md "Notifications"). */
  reveal(req: Request, p: string, body: Record<string, unknown>, session: string | undefined, canonicalJSON: (v: unknown) => string, fail: (status: number, code: string, msg: string) => never): unknown {
    const d = this.revealDeps!;
    if (!this.ntfy.configured) return fail(409, "conflict", "no ntfy topic is configured (docs/NOTIFICATIONS.md)");
    if (p.endsWith("/challenge")) {
      if (body.host !== this.ntfy.host) fail(409, "conflict", "the ntfy topic changed since this page loaded it: reload and try again");
      const canonical: Record<string, unknown> = { v: 3, object: "notifications", action: "ntfy-reveal", id: "ntfy", host: this.ntfy.host, issued_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"), nonce: randomBytes(32).toString("base64url") };
      const seal = d.seal();
      if (seal) Object.assign(canonical, seal);
      const text = canonicalJSON(canonical);
      const { id, challenge } = d.issue(text, canonical, session);
      // As the broker's challenge record: which topic this tap is for, never sent.
      this.bound.set(id, this.topicHash());
      return { challenge_id: id, canonical: text, public_key: d.requestOptions(req, challenge) };
    }
    const c = d.redeem(body.challenge_id, body.assertion, session);
    const bound = this.bound.get(String(body.challenge_id));
    this.bound.delete(String(body.challenge_id));
    if (c.object !== "notifications" || c.action !== "ntfy-reveal" || c.host !== this.ntfy.host || bound !== this.topicHash()) return fail(409, "conflict", "the ntfy topic changed since the review: reload and try again");
    d.audit("ntfy_reveal", "ntfy", "host=" + this.ntfy.host);
    return { topic_url: this.topicUrl, host: this.ntfy.host };
  }
  private bound = new Map<string, string>();

  /** POST /api/ui/notifications/ntfy/subscribe-at/{challenge,finish} (docs/API.md
   * "Notifications"): the address phones subscribe at, changed with a passkey tap. */
  subscribe(req: Request, p: string, body: Record<string, unknown>, session: string | undefined, canonicalJSON: (v: unknown) => string, fail: (status: number, code: string, msg: string) => never): unknown {
    const d = this.revealDeps!;
    if (p.endsWith("/challenge")) {
      const next = typeof body.new === "string" ? body.new : "";
      const a = subscribeAddress(next);
      if (a.problem) return fail(400, "bad_request", "the address phones subscribe at: " + a.problem);
      if (a.value !== next) return fail(400, "bad_request", "write the address phones subscribe at as " + a.value);
      if (body.old !== this.subscribeAt || body.revision !== this.subscribeRevision) return fail(409, "conflict", "the address phones subscribe at changed since this page loaded it: reload and try again");
      if (next === this.subscribeAt) return fail(400, "bad_request", "nothing changes");
      if (next && !this.ntfy.configured) return fail(409, "conflict", "no ntfy topic is configured (docs/NOTIFICATIONS.md)");
      const canonical: Record<string, unknown> = { v: 3, object: "notifications", action: "ntfy-subscribe-at", id: "ntfy", old: this.subscribeAt, new: next, revision: this.subscribeRevision + 1, issued_at: iso(), nonce: randomBytes(32).toString("base64url") };
      const seal = d.seal();
      if (seal) Object.assign(canonical, seal);
      const text = canonicalJSON(canonical);
      const { id, challenge } = d.issue(text, canonical, session);
      return { challenge_id: id, canonical: text, public_key: d.requestOptions(req, challenge) };
    }
    const c = d.redeem(body.challenge_id, body.assertion, session);
    if (c.object !== "notifications" || c.action !== "ntfy-subscribe-at") return fail(400, "bad_request", "invalid change of the address phones subscribe at");
    if (c.old !== this.subscribeAt || c.revision !== this.subscribeRevision + 1) return fail(409, "conflict", "the address phones subscribe at changed since the review: reload and try again");
    this.subscribeAt = String(c.new);
    this.subscribeRevision = Number(c.revision);
    d.audit("ntfy_subscribe_at", "ntfy", `old=${String(c.old) || "none"} new=${this.subscribeAt || "none"} revision=${this.subscribeRevision}`);
    return { subscribe_at: this.subscribeAt, revision: this.subscribeRevision };
  }
  private topicHash(): string {
    return createHash("sha256").update(this.topicUrl, "utf8").digest("hex");
  }

  /** Answer one request under /api/ui/notifications, or undefined for another path. */
  handle(p: string, isPost: boolean, body: Record<string, unknown>, fail: (status: number, code: string, msg: string) => never): unknown {
    if (p === "/api/ui/notifications" && !isPost) return this.view();
    if (!isPost) return undefined;
    if (p === "/api/ui/notifications/ntfy/test") {
      if (!this.ntfy.configured) fail(409, "conflict", "ntfy is not configured on this broker");
      this.sent.push("ntfy");
      return { ok: true };
    }
    const apple = /^\/api\/ui\/notifications\/apple\/([A-Za-z0-9_-]{1,64})\/remove$/.exec(p);
    if (apple) {
      if (!this.apple.available) fail(404, "not_found", "Apple alerts are not configured on this broker");
      const d = this.apple.devices.find((x) => x.id === apple[1]);
      if (!d) return fail(404, "not_found", "not found");
      this.apple.devices = this.apple.devices.filter((x) => x !== d);
      this.audited.push(["apple_remove", "apple:" + d.installation.slice(-6).toUpperCase(), `channel=${d.channel} via=settings`]);
      return { ok: true };
    }
    if (!p.startsWith("/api/ui/notifications/push/")) return undefined;
    if (!this.available) fail(404, "not_found", "not found");
    if (p === "/api/ui/notifications/push/subscribe") {
      const keys = (body["keys"] ?? {}) as Record<string, unknown>;
      const endpoint = body["endpoint"], p256dh = keys["p256dh"], auth = keys["auth"], label = body["label"];
      if (typeof endpoint !== "string" || endpoint.length > 2048) fail(400, "bad_request", "invalid endpoint");
      let u: URL;
      try {
        u = new URL(endpoint as string);
      } catch {
        return fail(400, "bad_request", "invalid endpoint");
      }
      if (u.protocol !== "https:" || (u.port !== "" && u.port !== "443")) fail(400, "bad_request", "the endpoint must be an https URL on port 443");
      if (typeof p256dh !== "string" || !B64URL.test(p256dh) || len(p256dh) !== 65) fail(400, "bad_request", "invalid p256dh key");
      if (typeof auth !== "string" || !B64URL.test(auth) || len(auth) !== 16) fail(400, "bad_request", "invalid auth secret");
      if (typeof label !== "string" || !label.trim() || Buffer.byteLength(label) > 64 || /[\p{Cc}\p{Cf}]/u.test(label)) fail(400, "bad_request", "invalid label");
      const old = this.subs.find((s) => s.endpoint === endpoint);
      if (old) {
        Object.assign(old, { p256dh, auth, label: (label as string).trim() });
        return { id: old.id, created: false };
      }
      // A rotated endpoint naming its predecessor: the same entry, label kept (as the broker).
      const prev = typeof body["replaces"] === "string" ? this.subs.find((s) => s.endpoint === body["replaces"]) : undefined;
      if (prev) {
        Object.assign(prev, { endpoint, p256dh, auth, last_error: "" });
        return { id: prev.id, created: false };
      }
      if (this.subs.length >= this.max) fail(409, "conflict", `at most ${this.max} browsers can get notifications; remove one first`);
      const s: MockSub = { id: randomBytes(10).toString("hex"), endpoint: endpoint as string, p256dh: p256dh as string, auth: auth as string, label: (label as string).trim(), created_at: iso(), last_error: "" };
      this.subs.push(s);
      return { id: s.id, created: true };
    }
    const m = /^\/api\/ui\/notifications\/push\/([A-Za-z0-9_-]{1,64})\/(remove|test)$/.exec(p);
    if (!m) return undefined;
    const s = this.subs.find((x) => x.id === m[1]);
    if (!s) fail(404, "not_found", "not found");
    if (m[2] === "remove") {
      this.subs = this.subs.filter((x) => x !== s);
      return { ok: true };
    }
    if (Date.now() - this.lastTest < 5000 && this.lastTest !== 0 && this.rateLimit) fail(429, "rate_limited", "one test every 5 seconds");
    this.lastTest = Date.now();
    this.sent.push(s!.id);
    const st = this.nextTestStatus;
    this.nextTestStatus = 201;
    if (st === 404 || st === 410) {
      this.subs = this.subs.filter((x) => x !== s);
      fail(410, "expired", "the push service no longer knows this browser's subscription; it was removed");
    }
    if (st >= 300) {
      Object.assign(s!, { last_failure_at: iso(), last_error: `HTTP ${st}` });
      fail(502, "push_failed", `the push service answered HTTP ${st}`);
    }
    s!.last_success_at = iso();
    return { ok: true, status: st };
  }

  /** Tests turn the 5-second test limit off. */
  rateLimit = true;
}
