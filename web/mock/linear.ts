// The mock's Linear items (docs/LINEAR.md), as aqmasd's linear_vault.go does them for a simpler
// state: POST /api/ui/linear/check and /recheck, and the Vault actions linear-create, -key,
// -bounds, -approve, -deny, -revoke and -standing-revoke. The signed metadata is built here from
// the mock's own records, as reviewLinear builds it (not with the page's builders), so the
// page's canonical check is a real one.
//
// The mock Linear: a key is eight or more printable ASCII characters. "bad" in it makes Linear
// refuse it; "lin_oauth_" at its start is an OAuth token (refused by the broker); "other" makes
// it another user's ("Someone Else"); "admin" a workspace admin's (a warning); "few" reach only
// ENG; anything else is "Owner Example" in "Example Co", reaching ENG and OPS.
import { createHash } from "node:crypto";
import { CAPABILITIES, type Bounds, type Team, accessHighRisk, accessProblem, boundsProblem, boundsRecord, defaultBounds, levelRank, sortedSet } from "../src/linaccess";
import type { LinCheck, LinOwnerRequest, LinRecheck } from "../src/types";
import type { VaultSet } from "../src/vault";
import type { Attempt, MockVault } from "./vault";
import { ulid } from "./ulid";

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const id32 = (seed: string) => sha("mock-id:" + seed).slice(0, 32);
const ref = (id: string) => id.slice(-6).toUpperCase();
const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const TITLE = /^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/;
export const LIN_VIEWER = "0b1d9c5e-1111-4a1b-9d2e-000000000001";
export const LIN_WORKSPACE = "9c1e2d3f-2222-4b2c-8e3f-000000000002";
export const LIN_TEAMS: Team[] = [
  { id: "t-eng", key: "ENG", name: "Engineering" },
  { id: "t-ops", key: "OPS", name: "Operations" },
];

export class MockLinear {
  /** Grant requests, grants and rules (every status; `state` lists the live ones). */
  requests: LinOwnerRequest[] = [];
  /** "Check again": `closed` answers 423 as a closed bucket does; `answer` overrides fields. */
  recheck: { closed?: boolean; answer?: Partial<LinRecheck> } = {};

  constructor(private v: MockVault) {}

  private get fail() {
    return this.v.deps.fail;
  }

  /** The mock Linear's answer to the broker's one check query for a key. */
  who(key: string): LinCheck {
    if (!/^[!-~]{8,255}$/.test(key)) return this.fail(400, "bad_request", "the key is one line of printable ASCII");
    if (key.startsWith("lin_oauth_")) return this.fail(400, "bad_request", "this is an OAuth access token; aqmas holds a personal API key (lin_api_...)");
    if (key.includes("bad")) return this.fail(400, "bad_request", "Linear did not accept the key: Linear answered 400: Authentication required, not authenticated");
    const other = key.includes("other"), admin = key.includes("admin");
    const name = other ? "Someone Else" : "Owner Example";
    const warnings: string[] = [];
    if (admin) warnings.push(name + " is a workspace admin: make sure the key itself has no Admin permission in Linear (Settings, Account, Security & access). aqmas never proxies administration, but a key with it could do it if it left the bastion");
    if (!key.startsWith("lin_api_")) warnings.push("the key does not start with lin_api_, as Linear's personal API keys do");
    return {
      viewer_id: other ? "0b1d9c5e-3333-4a1b-9d2e-000000000003" : LIN_VIEWER, viewer_name: name, admin,
      workspace: "Example Co", workspace_id: LIN_WORKSPACE, workspace_key: "example",
      teams: key.includes("few") ? [LIN_TEAMS[0]!] : [...LIN_TEAMS], digest: sha("linear-key\x00" + key).slice(0, 16), warnings,
    };
  }

  /** A Linear item as the broker lists it (the mock keeps no key). */
  addItem(path: string, title: string, opts: { bounds?: Partial<Bounds>; teams?: Team[] } = {}): VaultSet {
    const [o, sv, slug] = path.split("/") as [string, string, string];
    const org = this.v.orgs.find((x) => x.slug === o)!;
    let svc = this.v.services.find((x) => x.org_id === org.id && x.slug === sv);
    if (!svc) this.v.services.push((svc = { id: id32(o + "/" + sv), org_id: org.id, slug: sv, title: sv === "linear" ? "Linear" : sv }));
    const s: VaultSet = {
      org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: id32("linear:" + path), set_slug: slug, set_title: title, kind: "linear", revision: 0, names: [], allow_reveal: org.allow_reveal, signatures: 0,
      linear: { viewer_id: LIN_VIEWER, viewer_name: "Owner Example", admin: false, workspace: "Example Co", workspace_id: LIN_WORKSPACE, workspace_key: "example", teams: opts.teams ?? [...LIN_TEAMS], digest: sha("linear-key\x00mock " + path).slice(0, 16), bounds: { ...defaultBounds(), ...opts.bounds }, checked_at: Date.now() },
    };
    this.v.sets.push(s);
    return s;
  }

  private itemAt(path: string): VaultSet {
    const s = this.v.sets.find((x) => `${x.org_slug}/${x.service_slug}/${x.set_slug}` === path && x.kind === "linear");
    if (!s) throw new Error("no Linear item " + path);
    return s;
  }

  /** A host asks for Linear access (as `aqmas linear --access … --cap … -- linear …` would). */
  addRequest(path: string, access: { level: string; caps?: string[] }, opts: { host?: string; ttl?: number; reason?: string } = {}): string {
    const s = this.itemAt(path);
    const hst = this.v.hosts.find((x) => x.name === (opts.host ?? "build-1"))!;
    const id = ulid();
    const caps = sortedSet(access.caps ?? []);
    const g = s.linear!;
    this.requests.push({
      id, ref: ref(id), kind: "linear", status: "pending", path: `${s.org_slug}/${s.service_slug}/${s.set_slug}`, set_id: s.set_id, host: hst.name, address: hst.address, enrollment: hst.enrollment, class: hst.class,
      admission_generation: hst.orgs.get(s.org_id)?.generation ?? 1, policy_revision: this.v.policies.get(s.org_id)?.revision ?? 1, service_revision: 1,
      viewer_id: g.viewer_id, viewer_name: g.viewer_name, workspace: g.workspace, reason: opts.reason ?? "triage the open bugs in ENG and comment on each",
      created_at: Date.now(), expires_at: Date.now() + 600_000, level: access.level, caps, ttl_seconds: opts.ttl ?? 3600,
      high_risk: accessHighRisk({ caps }), soft_cap_seconds: 86400, standing_cap_seconds: g.bounds.standing_cap_seconds, calls: 0, writes: 0,
      host_usage: { calls: 0, points: 0, calls_cap: 1000, points_cap: 1_500_000 },
    });
    return id;
  }

  /** The Linear part of the Vault state. */
  state() {
    const now = Date.now();
    return {
      linear: this.requests.filter((r) => (r.status === "pending" && r.expires_at > now) || (r.status === "approved" && ((r.until ?? 0) > now || (r.standing_until ?? 0) > now))),
      linear_capabilities: CAPABILITIES,
    };
  }

  /** POST /api/ui/linear/check and /recheck. */
  route(p: string, body: Record<string, unknown>, session: string | undefined): unknown {
    if (p === "/api/ui/linear/check") {
      const set = typeof body.set_id === "string" && /^[0-9a-f]{32}$/.test(body.set_id) ? body.set_id : this.fail(400, "bad_request", "invalid set id");
      const known = this.v.sets.find((s) => s.set_id === set);
      if (known && known.kind !== "linear") this.fail(400, "bad_request", "not a Linear item");
      const a = this.v.submit(session, body, "linear-key", set);
      return this.v.open(a, "linear-key", body.attempt_id as string, set).then((plain) => {
        let key: unknown;
        try {
          key = (JSON.parse(plain.toString("utf8")) as { key?: unknown }).key;
        } catch {
          /* refused below */
        }
        if (typeof key !== "string") return this.fail(400, "bad_request", "invalid key packet");
        a.linCheck = this.who(key.trim());
        return a.linCheck;
      });
    }
    if (p === "/api/ui/linear/recheck") {
      const set = this.v.sets.find((s) => s.set_id === body.set_id && s.kind === "linear") ?? this.fail(404, "not_found", "not found");
      if (this.recheck.closed) this.fail(423, "locked", `${set.org_slug}/${set.service_slug}/${set.set_slug} is closed: waiting for the owner to reopen it`);
      const out: LinRecheck = { set_id: set.set_id, checked_at: Date.now(), ok: true, status: "ok", problems: [], teams: [...set.linear!.teams], ...this.recheck.answer };
      if (out.ok) set.linear!.checked_at = out.checked_at;
      return out;
    }
    return undefined;
  }

  private sealed(session: string | undefined, attempt: unknown, target: string): { a: Attempt; check: LinCheck } {
    const a = this.v.live(session, attempt);
    if (a.purpose !== "linear-key" || a.target !== target || !a.linCheck) return this.fail(409, "conflict", "the key check expired; paste the key again");
    return { a, check: a.linCheck };
  }
  private bounds(raw: unknown): Bounds {
    if (!raw || typeof raw !== "object") return this.fail(400, "bad_request", "bounds required");
    const b = boundsRecord(raw as Bounds);
    const p = boundsProblem(b);
    if (p) this.fail(400, "bad_request", p);
    return b;
  }
  private target(s: VaultSet) {
    return { org_id: s.org_id, org_slug: s.org_slug, org_title: s.org_title, service_id: s.service_id, service_slug: s.service_slug, service_title: s.service_title, set_id: s.set_id, set_slug: s.set_slug, set_title: s.set_title, kind: s.kind, revision: s.revision };
  }

  /** The bucket a linear-approve opens: its item's. */
  bucketSet(c: Record<string, unknown>): VaultSet | undefined {
    const set = c.action === "linear-approve" ? this.requests.find((r) => r.id === c.id)?.set_id : undefined;
    return set ? this.v.sets.find((s) => s.set_id === set) : undefined;
  }

  /** The metadata the broker signs for a linear-* action (reviewLinear). */
  review(session: string | undefined, c: Record<string, unknown>): Record<string, unknown> {
    const fail = this.fail;
    switch (c.action) {
      case "linear-create": {
        const svc = this.v.services.find((x) => x.id === c.service_id) ?? fail(404, "not_found", "not found");
        const po = this.v.orgs.find((o) => o.id === svc.org_id)!;
        if (typeof c.id !== "string" || !/^[0-9a-f]{32}$/.test(c.id) || typeof c.set_slug !== "string" || !SLUG.test(c.set_slug) || typeof c.set_title !== "string" || !TITLE.test(c.set_title)) return fail(400, "bad_request", "invalid Linear item");
        if (this.v.sets.some((s) => s.set_id === c.id || (s.service_id === svc.id && s.set_slug === c.set_slug))) fail(409, "conflict", "a set with that name or ID exists; reload");
        const { a, check } = this.sealed(session, c.attempt_id, c.id);
        const bounds = this.bounds(c.linear_bounds);
        return {
          org_id: po.id, org_slug: po.slug, org_title: po.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: c.id, set_slug: c.set_slug, set_title: c.set_title, kind: "linear", revision: 0,
          attempt_id: c.attempt_id, recipient: a.recipient ?? "", viewer_id: check.viewer_id, viewer_name: check.viewer_name, admin: check.admin,
          workspace: check.workspace, workspace_id: check.workspace_id, workspace_key: check.workspace_key, teams: check.teams, digest: check.digest, bounds, result_revision: 0,
        };
      }
      case "linear-key":
      case "linear-bounds": {
        const s = this.v.sets.find((x) => x.set_id === c.id) ?? fail(404, "not_found", "not found");
        if (s.kind !== "linear") fail(400, "bad_request", "not a Linear item");
        const g = s.linear!;
        const m: Record<string, unknown> = { ...this.target(s), viewer_id: g.viewer_id, viewer_name: g.viewer_name, workspace_id: g.workspace_id, workspace: g.workspace };
        if (c.action === "linear-bounds") return { ...m, old_bounds: boundsRecord(g.bounds), bounds: this.bounds(c.linear_bounds), result_revision: s.revision + 1 };
        const { a, check } = this.sealed(session, c.attempt_id, s.set_id);
        if (check.viewer_id !== g.viewer_id || check.workspace_id !== g.workspace_id) fail(400, "bad_request", "the new key acts as another user or in another workspace: make a new item for it");
        return {
          ...m, attempt_id: c.attempt_id, recipient: a.recipient ?? "", old_digest: g.digest, digest: check.digest,
          new_viewer_name: check.viewer_name, admin: check.admin, new_workspace: check.workspace, workspace_key: check.workspace_key, old_teams: g.teams, teams: check.teams, result_revision: s.revision + 1,
        };
      }
      case "linear-approve":
      case "linear-deny":
      case "linear-revoke":
      case "linear-standing-revoke": {
        const r = this.requests.find((x) => x.id === c.id) ?? fail(404, "not_found", "not found");
        const s = this.v.sets.find((x) => x.set_id === r.set_id && x.kind === "linear") ?? fail(409, "conflict", "the Linear item is no longer available");
        const now = Date.now();
        const none = c.ttl_seconds === undefined && c.standing_seconds === undefined && c.repositories === undefined && c.caps === undefined && c.level === undefined;
        let level: string, caps: string[], ttl: number, standing: number;
        if (c.action === "linear-approve") {
          if (r.status !== "pending" || r.expires_at <= now) fail(409, "conflict", "decision no longer available");
          if (c.repositories !== undefined) fail(400, "bad_request", "a Linear grant names no repositories");
          [level, caps, ttl, standing] = [c.level as string, (c.caps as string[]) ?? [], c.ttl_seconds as number, (c.standing_seconds as number) ?? 0];
          if (!Array.isArray(caps) || accessProblem({ level, caps })) fail(400, "bad_request", "capabilities must be sorted and distinct");
          if (!caps.every((x) => r.caps.includes(x))) fail(400, "bad_request", "approve only capabilities the host asked for");
          if (levelRank(level) < 0 || levelRank(level) > levelRank(r.level)) fail(400, "bad_request", "the level can only be lowered");
          const high = accessHighRisk({ caps });
          const maxTTL = high ? Math.min(r.ttl_seconds, 3600) : r.ttl_seconds;
          if (typeof ttl !== "number" || !Number.isSafeInteger(ttl) || ttl < 60 || ttl > maxTTL) fail(400, "bad_request", `the TTL is 60 to ${maxTTL} seconds`);
          if (typeof standing !== "number" || (standing !== 0 && (high || standing < 60 || standing > s.linear!.bounds.standing_cap_seconds || standing % 60 !== 0))) fail(400, "bad_request", "don't ask again is not available for this request at that length");
        } else if (c.action === "linear-deny") {
          if (r.status !== "pending" || r.expires_at <= now) fail(409, "conflict", "decision no longer available");
          if (!none) fail(400, "bad_request", "a denial carries no choices");
          [level, caps, ttl, standing] = ["", [], 0, 0];
        } else {
          if (c.action === "linear-revoke" && (r.status !== "approved" || ((r.until ?? 0) <= now && (r.standing_until ?? 0) <= now))) fail(409, "conflict", "nothing left to revoke");
          if (c.action === "linear-standing-revoke" && (r.status !== "approved" || (r.standing_until ?? 0) <= now)) fail(409, "conflict", "no live don't-ask-again rule");
          if (!none) fail(400, "bad_request", "a revocation carries no choices");
          [level, caps, ttl, standing] = [r.grant_level ?? "", r.grant_caps ?? [], r.grant_ttl_seconds ?? 0, 0];
        }
        const m: Record<string, unknown> = {
          ...this.target(s),
          request_id: r.id, host: r.host, enrollment: r.enrollment, address: r.address, class: r.class, admission_generation: r.admission_generation, policy_revision: r.policy_revision, service_revision: r.service_revision,
          viewer_id: r.viewer_id, viewer_name: r.viewer_name, workspace: r.workspace,
          requested_level: r.level, requested_caps: r.caps, requested_ttl_seconds: r.ttl_seconds, soft_cap_seconds: r.soft_cap_seconds,
          level, caps, high_risk: accessHighRisk({ caps }), ttl_seconds: ttl, standing_seconds: standing, beyond_soft_cap: ttl > r.soft_cap_seconds,
        };
        if (c.action === "linear-standing-revoke") m.standing_until = r.standing_until;
        return m;
      }
    }
    return fail(400, "bad_request", "unknown vault action");
  }

  /** A revision bump ends the item's grants, rules and waiting requests. */
  private end(set: string): void {
    for (const r of this.requests) if (r.set_id === set && (r.status === "pending" || r.status === "approved")) r.status = r.status === "pending" ? "expired" : "revoked";
  }

  /** Applies a signed linear-* action (applyLinear); `note` is the owner's reason for a denial. */
  apply(action: string, id: string, signed: Record<string, unknown>, note: string | undefined): unknown {
    const audit = (what: string, object: string, detail: string) => this.v.deps.audit("vault_" + what.replaceAll("-", "_"), object, detail);
    switch (action) {
      case "linear-create": {
        const m = signed;
        const s: VaultSet = {
          org_id: m.org_id as string, org_slug: m.org_slug as string, org_title: m.org_title as string, service_id: m.service_id as string, service_slug: m.service_slug as string, service_title: m.service_title as string,
          set_id: m.set_id as string, set_slug: m.set_slug as string, set_title: m.set_title as string, kind: "linear", revision: 0, names: [], allow_reveal: true, signatures: 0,
          linear: { viewer_id: m.viewer_id as string, viewer_name: m.viewer_name as string, admin: m.admin as boolean, workspace: m.workspace as string, workspace_id: m.workspace_id as string, workspace_key: m.workspace_key as string, teams: m.teams as Team[], digest: m.digest as string, bounds: m.bounds as Bounds, checked_at: Date.now() },
        };
        this.v.sets.push(s);
        const path = `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
        audit(action, "set:" + s.set_id, `${path} viewer=${s.linear!.viewer_id} digest=${s.linear!.digest}`);
        return { set_id: s.set_id, path, viewer_name: s.linear!.viewer_name, workspace: s.linear!.workspace };
      }
      case "linear-key":
      case "linear-bounds": {
        const s = this.v.sets.find((x) => x.set_id === id)!;
        if (action === "linear-key") Object.assign(s.linear!, { digest: signed.digest, viewer_name: signed.new_viewer_name, admin: signed.admin, workspace: signed.new_workspace, workspace_key: signed.workspace_key, teams: signed.teams, checked_at: Date.now() });
        else s.linear!.bounds = signed.bounds as Bounds;
        s.revision++;
        this.end(s.set_id);
        audit(action, "set:" + s.set_id, `${s.org_slug}/${s.service_slug}/${s.set_slug} revision=${s.revision}`);
        return { ok: true };
      }
      case "linear-approve":
      case "linear-deny":
      case "linear-revoke":
      case "linear-standing-revoke": {
        const r = this.requests.find((x) => x.id === id)!;
        if (action === "linear-approve") {
          const ttl = signed.ttl_seconds as number, st = signed.standing_seconds as number;
          Object.assign(r, { status: "approved", grant_level: signed.level, grant_caps: signed.caps, grant_ttl_seconds: ttl, until: Date.now() + ttl * 1000, ...(st > 0 ? { standing_until: Date.now() + st * 1000 } : {}) });
        } else if (action === "linear-deny") Object.assign(r, { status: "denied", ...(note ? { owner_note: note } : {}) });
        else if (action === "linear-revoke") Object.assign(r, { status: "revoked", until: 0, standing_until: 0 });
        else r.standing_until = 0;
        audit(action, "request:" + r.id, `${r.path} host=${r.host}`);
        return { ok: true };
      }
    }
    return this.fail(400, "bad_request", "unknown vault action");
  }

  /** linChoice: the choice a finish rebuilds from the signed metadata alone. */
  choice(action: string, id: string, signed: Record<string, unknown>): Record<string, unknown> {
    const c: Record<string, unknown> = { action, id, attempt_id: signed.attempt_id };
    if (action === "linear-create") Object.assign(c, { service_id: signed.service_id, set_slug: signed.set_slug, set_title: signed.set_title, linear_bounds: signed.bounds });
    if (action === "linear-bounds") c.linear_bounds = signed.bounds;
    if (action === "linear-approve") Object.assign(c, { level: signed.level, caps: signed.caps, ttl_seconds: signed.ttl_seconds, standing_seconds: signed.standing_seconds });
    return c;
  }
}
