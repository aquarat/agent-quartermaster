// Mock of the exec kind (docs/EXEC.md) for the page and its tests: pending commands with the
// canonical v2 text aqmasd builds (internal/server/exec.go, canon/exec.go), and an
// organisation's command templates (GET /api/ui/exec-templates, exec_templates:replace).

import { createHash, randomBytes } from "node:crypto";
import type { ExecFindingWire, ExecTemplate, PendingItem } from "../src/types";
import { execFlags } from "../src/execspec";
import { encodeFindings, findingWords } from "../src/cmdcheck";

const b64url = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64url");
const nowISO = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");
const id32 = (s: string) => createHash("sha256").update(s).digest("hex").slice(0, 32);
const sha256hex = (b: Uint8Array | Buffer) => createHash("sha256").update(b).digest("hex");

/** Sorted keys, no whitespace, no HTML escaping (canon.Build: SetEscapeHTML(false)). */
export function canonicalV2(v: Record<string, unknown>): string {
  const enc = (x: unknown): string => {
    if (Array.isArray(x)) return `[${x.map(enc).join(",")}]`;
    if (x !== null && typeof x === "object") {
      const o = x as Record<string, unknown>;
      return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${enc(o[k])}`).join(",")}}`;
    }
    return JSON.stringify(x);
  };
  return enc(v).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}

/** Go's json.Marshal (HTML escaping on). */
const goJSON = (v: unknown) => JSON.stringify(v).replace(/[<>&\u2028\u2029]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
const list = (l: string[]) => JSON.stringify(l).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");

export interface ExecDeps {
  pending: () => PendingItem[];
  setPending: (l: PendingItem[]) => void;
  issue(text: string, canonical: Record<string, unknown>, session: string | undefined): { id: string; challenge: string };
  redeem(challengeId: unknown, assertion: unknown, session: string | undefined): Record<string, unknown>;
  requestOptions(req: Request, challenge: string): unknown;
  fail(status: number, code: string, message: string): never;
  audit(actor: string, action: string, object: string, detail?: string): void;
}

/** The mock personal organisation's fleet: ssh-ca sets the templates can name. */
export const FLEET = {
  org: { id: id32("org fleet demo"), slug: "fleet-demo", title: "Fleet (exec demo)" },
  service: { id: id32("svc fleet"), slug: "fleet", title: "Fleet" },
  sets: [
    { id: id32("set web-1"), slug: "web-1", title: "web-1", kind: "ssh-ca", users: ["alice", "deploy"], high_risk: false },
    { id: id32("set db-1"), slug: "db-1", title: "db-1", kind: "ssh-ca", users: ["alice"], high_risk: true },
  ],
};

export class MockExec {
  enabled = false;
  /** org id -> { revision, templates } */
  templates = new Map<string, { revision: number; templates: ExecTemplate[] }>();
  owner = id32("owner");

  constructor(private deps: ExecDeps) {}

  private facts(set: (typeof FLEET.sets)[number], address: string, key: string, high: boolean): Record<string, string | number | boolean> {
    return {
      org_id: FLEET.org.id, org_slug: FLEET.org.slug, org_title: FLEET.org.title,
      service_id: FLEET.service.id, service_slug: FLEET.service.slug, service_title: FLEET.service.title,
      set_id: set.id, set_slug: set.slug, set_title: set.title,
      set_revision: 1, service_revision: 1, policy_revision: 1, admission_generation: 1,
      host_id: "01MOCKENROLLMENT000000EXEC", class: "agent", address, profile_revision: "e".repeat(64), max_standing_hours: 24,
      soft_cap: 86400, hard_cap: 86400, standing_soft_cap: 86400, standing_default: 3600,
      offers_indefinite: false, offers_standing: !high, offers_standing_indefinite: false,
      ssh_ca: "SHA256:mockSSHCA", host_key: "unpinned", cert_profile: "source-address;force-command",
      principal: `alice@${set.slug}`, target_address: set.slug === "db-1" ? "192.0.2.61" : "192.0.2.10", target_port: 22, key_fingerprint: key,
    };
  }

  /** A pending command. `stdin` is raw text (sent as base64, as Go's []byte). */
  spawn(o: { id?: string; target?: "web-1" | "db-1"; user?: string; argv: string[]; cwd?: string; env?: string[]; stdin?: string; reason?: string; template?: { id: string; name: string; revision: number; note?: string }; analysis?: ExecFindingWire[] }): PendingItem {
    const set = FLEET.sets.find((s) => s.slug === (o.target ?? "web-1"))!;
    const user = o.user ?? "alice";
    // The classification is the broker's (execspec.Flags); the page's mirror computes the same.
    // The analysis findings are given (internal/cmdcheck's, for the seeded commands): a high
    // one adds the flag "analysis".
    const analysis = (o.analysis ?? []).map((f) => ({ ...f, message: findingWords(f.code) }));
    const flags = execFlags(user, set.high_risk, o.argv, o.env ?? [], (o.stdin ?? "") !== "");
    if (analysis.some((f) => f.severity === "high")) flags.push("analysis"), flags.sort();
    const high = flags.length > 0;
    const key = "SHA256:" + randomBytes(32).toString("base64").replace(/=+$/, "");
    const stdin = Buffer.from(o.stdin ?? "", "utf8");
    const now = Date.now();
    const item: PendingItem = {
      id: o.id ?? (Date.now().toString(36) + randomBytes(8).toString("hex")).toUpperCase().slice(0, 26),
      kind: "exec",
      created_at: new Date(now - 30_000).toISOString(),
      expires_at: new Date(now + 10 * 60_000).toISOString(),
      requesting_host: "build-1",
      requesting_address: "192.0.2.14",
      requester: { tool: "claude-code", session_id: "mock-session", cwd: "/home/alice/src/app", pid: 4711, user: "alice" },
      reason: o.reason ?? "check why nginx did not reload",
      max_standing_hours: 24,
      scoped_facts: this.facts(set, "192.0.2.14", key, high) as Record<string, string | number>,
      exec: {
        target_host: set.slug, target_address: set.slug === "db-1" ? "192.0.2.61" : "192.0.2.10", target_port: 22, login_user: user, principal: `${user}@${set.slug}`,
        key_fingerprint: key, argv: o.argv, cwd: o.cwd ?? "", env: [...(o.env ?? [])].sort(), stdin: stdin.toString("base64"), stdin_sha256: stdin.length ? sha256hex(stdin) : "",
        exec_flags: flags, exec_helper: ".local/bin/aqmas", tier: high ? "high" : "ordinary", analysis,
        ...(o.template ? { template: o.template.id, template_name: o.template.name, template_revision: o.template.revision, template_note: o.template.note ?? "" } : {}),
      },
      ttl_requested: 60,
      ttl_max: 60,
      risk: high ? "high" : "normal",
      similar_recent: 0,
    };
    (item.scoped_facts as Record<string, unknown>).principal = `${user}@${set.slug}`;
    this.deps.setPending([item, ...this.deps.pending()]);
    this.deps.audit(`host:${item.requesting_host}`, "request", `request:${item.id}`, `exec ${user}@${set.slug} argv=${list(o.argv)}`);
    return item;
  }

  seed(): void {
    this.spawn({ id: "01MOCKEXEC0ORDINARY000001", argv: ["systemctl", "status", "--no-pager", "nginx.service"] });
    this.spawn({ id: "01MOCKEXEC0STDIN000000002", argv: ["crontab", "-"], stdin: "17 3 * * * /usr/local/bin/backup --quiet\n", reason: "install the nightly backup job" });
    this.spawn({ id: "01MOCKEXEC0HIGH000000003", target: "db-1", argv: ["sudo", "systemctl", "restart", "postgresql.service"], reason: "restart postgres after the config change" });
    this.spawn({
      id: "01MOCKEXEC0ANALYSIS000004", argv: ["sh", "-c", "systemctl stop sshd.service && rm -rf /srv/app/cache/* && curl -fsS https://example.com/health"], reason: "clear the cache and check the health endpoint",
      analysis: [
        { code: "service.stop-critical", severity: "high", word: 2, start: 15, end: 27 },
        { code: "destructive.rm-broad", severity: "high", word: 2, start: 38, end: 54 },
        { code: "network.external", severity: "warn", word: 2, start: 68, end: 94 },
      ],
    });
  }

  /** The canonical v2 object of a decision on a pending command (as aqmasd builds it). */
  canonical(p: PendingItem, action: string, body: Record<string, unknown>): Record<string, unknown> {
    const x = p.exec!;
    const f = p.scoped_facts as Record<string, unknown>;
    if (action !== "approve" && action !== "deny") this.deps.fail(400, "bad_request", "action must be approve or deny");
    const standing = Number(body.standing_seconds ?? 0);
    if (body.standing_hours || body.indefinite || body.standing_indefinite || (body.ttl_seconds !== undefined && body.ttl_seconds !== 0 && body.ttl_seconds !== 60))
      this.deps.fail(400, "bad_request", "an exec approval takes only standing_seconds: the certificate lives one minute");
    if (standing && (action !== "approve" || !f.offers_standing)) this.deps.fail(400, "bad_request", "invalid standing_seconds choice");
    const stdin = Buffer.from(x.stdin ?? "", "base64");
    return {
      v: 2, action, object: "request", id: p.id, nonce: b64url(randomBytes(32)), issued_at: nowISO(),
      requesting_host: p.requesting_host, kind: "exec", target: x.target_host, login_user: x.login_user, key_fingerprint: x.key_fingerprint,
      ttl_seconds: action === "approve" ? 60 : 0, standing_hours: 0,
      argv: list(x.argv), cwd: x.cwd, env: list(x.env ?? []), stdin_bytes: stdin.length, stdin_sha256: x.stdin_sha256,
      exec_flags: (x.exec_flags ?? []).join(","), exec_analysis: encodeFindings(x.analysis ?? []), exec_helper: x.exec_helper, template: x.template ?? "", template_revision: x.template_revision ?? 0,
      indefinite: false, standing_indefinite: false, beyond_soft_cap: false, standing_beyond_soft_cap: standing > Number(f.standing_soft_cap), standing_seconds: standing,
      ...f,
    };
  }

  /** POST /api/ui/requests/{id}/challenge for a command. */
  challenge(req: Request, p: PendingItem, body: Record<string, unknown>, session: string | undefined): unknown {
    const c = this.canonical(p, String(body.action), body);
    const text = canonicalV2(c);
    const ch = this.deps.issue(text, c, session);
    return { challenge_id: ch.id, canonical: text, public_key: this.deps.requestOptions(req, ch.challenge) };
  }

  /** POST /api/ui/requests/{id}/decide for a command. */
  decide(id: string, body: Record<string, unknown>, session: string | undefined): unknown {
    const c = this.deps.redeem(body.challenge_id, body.assertion, session);
    if (c.object !== "request" || c.id !== id || c.kind !== "exec") this.deps.fail(403, "forbidden", "challenge is for a different object");
    const p = this.deps.pending().find((x) => x.id === id);
    if (!p) return this.deps.fail(409, "conflict", "already decided or expired");
    this.deps.setPending(this.deps.pending().filter((x) => x.id !== id));
    const now = new Date().toISOString();
    if (c.action === "deny") {
      this.deps.audit("owner", "deny", `request:${id}`, "signed by passkey 1");
      return { id, kind: "exec", status: "denied", decided_at: now };
    }
    this.deps.audit("owner", "approve", `request:${id}`, `exec ${c.login_user}@${c.target} argv=${c.argv} signed by passkey 1`);
    if (Number(c.standing_seconds) > 0) this.deps.audit("owner", "standing_create", `standing:${id}`, `exec argv=${c.argv} seconds=${c.standing_seconds}`);
    return { id, kind: "exec", status: "approved", decided_at: now };
  }

  // ---- templates ----

  list(): unknown {
    const e = this.templates.get(FLEET.org.id) ?? { revision: 0, templates: [] };
    return [{ org_id: FLEET.org.id, revision: e.revision, templates: e.templates, uses_24h: Object.fromEntries(e.templates.map((t) => [t.id, t.approval === "auto" ? 3 : 0])) }];
  }

  /** The catalogue's fleet service for the personal organisation (ssh-ca sets). */
  fleetService() {
    return { id: FLEET.service.id, slug: FLEET.service.slug, title: FLEET.service.title, revision: 1, provider: "ssh-ca", sets: FLEET.sets.map((s) => ({ id: s.id, slug: s.slug, title: s.title, revision: 1, kind: "ssh-ca", archived: false })) };
  }

  private check(org: string, plan: unknown): { revision: number; templates: ExecTemplate[] } {
    const fail = this.deps.fail;
    if (org !== FLEET.org.id || typeof plan !== "string") return fail(400, "bad_request", "invalid template plan");
    const cur = this.templates.get(org) ?? { revision: 0, templates: [] };
    let c: { owner_id: string; organisation: { id: string; slug: string; title: string; revision: number }; old_templates: ExecTemplate[]; new_templates: ExecTemplate[]; result_revision: number };
    try {
      c = JSON.parse(plan);
    } catch {
      return fail(400, "bad_request", "invalid template plan");
    }
    const want = { owner_id: this.owner, organisation: { ...FLEET.org, revision: cur.revision }, old_templates: cur.templates, new_templates: c.new_templates, result_revision: cur.revision + 1 };
    if (goJSON(want) !== plan) fail(409, "conflict", "templates or catalogue changed; reload and review again");
    for (const t of c.new_templates) {
      for (const s of t.targets) {
        const set = FLEET.sets.find((x) => x.id === s);
        if (!set) fail(400, "bad_request", `template ${t.name}: a target is not an SSH target of this organisation`);
        if (t.approval === "auto" && set!.high_risk) fail(400, "bad_request", `template ${t.name}: target ${set!.slug} is high-risk; only a tap template may name it`);
        for (const u of t.users) if (!set!.users.includes(u)) fail(400, "bad_request", `template ${t.name}: ${u} is not a login user of ${set!.slug}`);
      }
    }
    return { revision: cur.revision + 1, templates: c.new_templates };
  }

  /** /api/ui/catalogue/exec_templates/{org}/challenge|decide */
  templatesAction(req: Request, org: string, verb: string, body: Record<string, unknown>, session: string | undefined): unknown {
    if (verb === "challenge") {
      if (body.action !== "replace") this.deps.fail(400, "bad_request", "invalid template proposal");
      this.check(org, body.plan);
      const c = { v: 2, action: "replace", object: "exec_templates", id: org, plan: body.plan, nonce: b64url(randomBytes(32)), issued_at: nowISO() };
      const text = canonicalV2(c);
      const ch = this.deps.issue(text, c, session);
      return { challenge_id: ch.id, canonical: text, public_key: this.deps.requestOptions(req, ch.challenge) };
    }
    const c = this.deps.redeem(body.challenge_id, body.assertion, session);
    if (c.object !== "exec_templates" || c.id !== org) this.deps.fail(403, "forbidden", "challenge is for a different object");
    const next = this.check(org, c.plan);
    this.templates.set(org, next);
    this.deps.audit("owner", "exec_templates_replace", `organisation:${org}`, `revision=${next.revision} templates=${next.templates.map((t) => `${t.name}(${t.approval})`).join(",")}`);
    return { ok: true };
  }
}
