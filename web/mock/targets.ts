// Mock of SSH target proposals (docs/API.md "SSH target proposals"): GET /api/ui/targets,
// POST /api/ui/targets/{preview,challenge,finish}. MOCK ONLY: aqmasd reads the machine's host
// key itself, derives the review from its pin and signs the re-pin with its SSH CA (the mock
// reads and signs nothing).
import { randomBytes } from "node:crypto";
import type { ConfigReview } from "../src/configReview";
import type { OwnerTargets, TargetPreview, TargetProposal, WebTarget } from "../src/targetProposals";
import type { ConfigReviewDeps } from "./configreview";

const hex = () => randomBytes(32).toString("hex");
const KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockMockMockMockMockMockMockMockMockMock0";
const FP = "SHA256:mOcKmOcKmOcKmOcKmOcKmOcKmOcKmOcKmOcKmOcKmOc";

export class MockTargets {
  pin = hex();
  proposals: TargetProposal[] = [];
  web: WebTarget[] = [];

  constructor(private deps: ConfigReviewDeps, private key = KEY) {}

  /** One proposal from a build host (the mock's example). */
  propose(): void {
    const now = Date.now();
    const id = "01KBTARGET" + randomBytes(8).toString("hex").toUpperCase();
    this.proposals.push({ id, ref: id.slice(-6), host: "build-1", address: "192.0.2.21", target: { name: "frame-2", address: "192.0.2.98", port: 22, users: ["root"], host_key: this.key }, reason: "the second photo frame: agents deploy the slideshow to it", status: "pending", created: now, expires: now + 600_000 });
  }

  view(): OwnerTargets {
    return { proposals: this.proposals, web: this.web, pinned_sha256: this.pin };
  }

  private review(name: string, change: "added" | "removed", t: WebTarget): ConfigReview {
    const v = (x: unknown) => JSON.stringify(x);
    const fields = [
      { key: "address", v: v(t.address) },
      { key: "port", v: String(t.port) },
      { key: "users", v: v(t.users) },
      { key: "host_key", v: v(t.host_key ?? "") },
      { key: "max_ttl_seconds", v: "0" },
      { key: "high_risk", v: "false" },
      { key: "source", v: '"web"' },
    ].map((f) => (change === "added" ? { key: f.key, old: "", new: f.v } : { key: f.key, old: f.v, new: "" }));
    return { pinned_sha256: this.pin, config_sha256: hex(), pinned_verified: true, complete: true, targets: [{ name, change, fields }], sections: [], effects: [{ path: "personal/fleet/" + name, effect: change === "added" ? "add" : "archive" }], held: { targets: [name], all_targets: false, cloudflare: false, ttl: false } };
  }

  private preview(body: Record<string, unknown>, json: (v: unknown) => string): TargetPreview {
    const d = this.deps;
    if (body.pinned_sha256 !== this.pin) d.fail(409, "conflict", "the configuration pin moved since this page loaded it: reload and try again");
    const action = body.action as TargetPreview["action"];
    if (action === "remove") {
      const t = this.web.find((x) => x.name === body.name) ?? d.fail(404, "not_found", "not found");
      const r = this.review(t.name, "removed", t);
      const { host_key_fingerprint: _, ...plain } = t;
      return { action, pinned_sha256: this.pin, config_sha256: r.config_sha256, review: JSON.stringify(r), target_text: json(plain), problems: [], warnings: [] };
    }
    const p = this.proposals.find((x) => x.id === body.id) ?? d.fail(404, "not_found", "not found");
    const proposal_text = json({ id: p.id, ref: p.ref, host: p.host, address: p.address, target: p.target });
    if (action === "deny") return { action, pinned_sha256: this.pin, proposal_text, problems: [], warnings: [] };
    const r = this.review(p.target.name, "added", { ...p.target, host_key: this.key });
    return { action, pinned_sha256: this.pin, config_sha256: r.config_sha256, review: JSON.stringify(r), proposal_text, key: { match: "match", scanned: this.key, scanned_fingerprint: FP, supplied: this.key, supplied_fingerprint: FP, pinned: this.key, pinned_fingerprint: FP }, problems: [], warnings: ["A login user is root: certificates for it give full control of the machine."] };
  }

  private last = new Map<string, TargetPreview>();

  handle(req: Request, path: string, body: Record<string, unknown>, session: string | undefined, canonicalJSON: (v: unknown) => string): unknown {
    const d = this.deps;
    if (path === "/api/ui/targets" && req.method === "GET") return this.view();
    if (req.method !== "POST") return undefined;
    if (path === "/api/ui/targets/preview") {
      const pv = this.preview(body, canonicalJSON);
      this.last.set(String(body.id ?? body.name), pv);
      return pv;
    }
    if (path === "/api/ui/targets/challenge") {
      const key = String(body.id ?? body.name);
      const pv = this.last.get(key) ?? d.fail(409, "conflict", "review it first");
      const m: Record<string, unknown> = { v: 3, object: "target", action: body.action, id: key, issued_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"), nonce: randomBytes(32).toString("base64url") };
      const seal = d.seal();
      if (seal) Object.assign(m, seal);
      if (body.action !== "remove") m.proposal = pv.proposal_text;
      if (body.action === "add") Object.assign(m, { host_key: pv.key?.pinned, host_key_check: pv.key?.match });
      if (body.action === "remove") m.target = pv.target_text;
      if (body.action !== "deny") Object.assign(m, { pinned_sha256: pv.pinned_sha256, config_sha256: pv.config_sha256, review: pv.review });
      const text = canonicalJSON(m);
      const { id, challenge } = d.issue(text, m, session);
      return { challenge_id: id, canonical: text, public_key: d.requestOptions(req, challenge) };
    }
    if (path === "/api/ui/targets/finish") {
      const c = d.redeem(body.challenge_id, body.assertion, session);
      if (c.object !== "target") return d.fail(409, "conflict", "wrong ceremony");
      const id = String(c.id);
      if (c.action === "remove") this.web = this.web.filter((t) => t.name !== id);
      else {
        const p = this.proposals.find((x) => x.id === id);
        this.proposals = this.proposals.filter((x) => x.id !== id);
        if (p && c.action === "add") this.web.push({ ...p.target, host_key: this.key, host_key_fingerprint: FP });
      }
      if (c.action !== "deny") this.pin = String(c.config_sha256);
      d.audit("target_" + String(c.action), "target:" + id, "");
      return { ok: true, pinned_sha256: this.pin };
    }
    return undefined;
  }
}
