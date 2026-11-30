// Mock of the configuration change review (docs/API.md "Configuration change review"):
// GET /api/ui/config/review, POST /api/ui/config/review/{challenge,finish}. MOCK ONLY: the
// broker derives the review from its configuration file and the pin in its store, and signs
// each re-pin with its SSH CA (the mock signs nothing).
import { randomBytes } from "node:crypto";
import type { ConfigReview, ConfigView } from "../src/configReview";

export interface ConfigReviewDeps {
  issue(text: string, canonical: Record<string, unknown>, session: string | undefined): { id: string; challenge: string };
  redeem(challengeId: unknown, assertion: unknown, session: string | undefined): Record<string, unknown>;
  requestOptions(req: Request, challenge: string): unknown;
  fail(status: number, code: string, message: string): never;
  audit(action: string, object: string, detail: string): void;
  /** The sealed broker's installation and epoch, or null when it is not sealed. */
  seal(): { installation: string; epoch: string } | null;
}

const hex = () => randomBytes(32).toString("hex");

/** A neutral example, as aqmasd shows it: one target changed, one added (no host key pinned),
 * one removed. An added or removed target lists its set keys, false and 0 included. */
export function exampleReview(pinned = hex()): ConfigReview {
  return {
    pinned_sha256: pinned,
    config_sha256: hex(),
    pinned_verified: true,
    complete: true,
    targets: [
      { name: "db-1", change: "changed", fields: [{ key: "address", old: '"192.0.2.61"', new: '"192.0.2.62"' }] },
      {
        name: "forge",
        change: "added",
        fields: [
          { key: "address", old: "", new: '"192.0.2.50"' },
          { key: "port", old: "", new: "2222" },
          { key: "users", old: "", new: '["git"]' },
          { key: "principal", old: "", new: '"alice@forge"' },
          { key: "max_ttl_seconds", old: "", new: "0" },
          { key: "high_risk", old: "", new: "false" },
        ],
      },
      {
        name: "old-box",
        change: "removed",
        fields: [
          { key: "address", old: '"192.0.2.9"', new: "" },
          { key: "port", old: "22", new: "" },
          { key: "users", old: '["alice"]', new: "" },
          { key: "max_ttl_seconds", old: "0", new: "" },
          { key: "high_risk", old: "false", new: "" },
        ],
      },
    ],
    sections: [],
    effects: [
      { path: "personal/fleet/db-1", effect: "revise" },
      { path: "personal/fleet/forge", effect: "add" },
      { path: "personal/fleet/old-box", effect: "archive" },
    ],
    held: { targets: ["db-1", "forge", "old-box"], all_targets: false, cloudflare: false, ttl: false },
  };
}

export class MockConfigReview {
  pin = hex();
  review: ConfigReview | null = null;
  /** Fingerprints pinned by finished reviews (tests read this). */
  pinned: string[] = [];
  last: string | null = null;

  constructor(private deps: ConfigReviewDeps) {}

  /** The configuration file changed (the mock's "restart"). */
  change(): void {
    this.review = exampleReview(this.pin);
  }

  view(): ConfigView {
    return { pinned_sha256: this.pin, repins: this.pinned.length, last_repin_at: this.last, restart_required: false, review: this.review };
  }

  handle(req: Request, path: string, body: Record<string, unknown>, session: string | undefined, canonicalJSON: (v: unknown) => string): unknown {
    const d = this.deps;
    if (path === "/api/ui/config/review" && req.method === "GET") return this.view();
    if (req.method !== "POST") return undefined;
    if (path === "/api/ui/config/review/challenge") {
      const r = this.review;
      if (!r) return d.fail(409, "conflict", "no configuration change is waiting for review");
      if (body.pinned_sha256 !== r.pinned_sha256 || body.config_sha256 !== r.config_sha256) d.fail(409, "conflict", "the configuration or its pin changed since this page loaded it: reload and review again");
      const canonical: Record<string, unknown> = { v: 3, object: "config", action: "repin", id: r.config_sha256, issued_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"), nonce: randomBytes(32).toString("base64url"), review: JSON.stringify(r) };
      const seal = d.seal();
      if (seal) Object.assign(canonical, seal);
      const text = canonicalJSON(canonical);
      const { id, challenge } = d.issue(text, canonical, session);
      return { challenge_id: id, canonical: text, public_key: d.requestOptions(req, challenge) };
    }
    if (path === "/api/ui/config/review/finish") {
      const c = d.redeem(body.challenge_id, body.assertion, session);
      const r = this.review;
      if (c.object !== "config" || !r || c.review !== JSON.stringify(r)) return d.fail(409, "conflict", "the configuration or its pin changed since the review: reload and review again");
      this.pinned.push(r.config_sha256);
      this.pin = r.config_sha256;
      this.last = new Date().toISOString().replace(/\.\d+Z$/, "Z");
      d.audit("config_repin", "config:" + r.config_sha256, `pinned=${r.pinned_sha256}`);
      this.review = null;
      return { ok: true, pinned_sha256: r.config_sha256, restart_required: false };
    }
    return undefined;
  }
}
