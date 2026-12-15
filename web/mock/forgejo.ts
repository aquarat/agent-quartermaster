// The mock's Forgejo items (docs/FORGEJO.md), as aqmasd's forgejo_vault.go does them for a
// simpler state: POST /api/ui/forgejo/check and /recheck, and the Vault actions forgejo-create,
// -token, -bounds, -approve, -deny, -revoke, -standing-revoke, -issue-approve and -issue-deny.
// The signed metadata is built here from the mock's own records, as reviewForgejo builds it (not
// with the page's builders), so the page's canonical check is a real one.
//
// The mock Forgejo: a token is eight or more printable ASCII characters. "admin" in it makes its
// account a site administrator (refused), "other" another account ("someone-else"), "norepo"
// an account that sees no repository yet (a warning); anything else is the bot "aqmas-agent".
// Filing an issue succeeds with the next number (12, 13, …) unless `fileError` is set.
import { createHash } from "node:crypto";
import { CAPABILITIES, type Bounds, accessHighRisk, accessProblem, boundsProblem, boundsRecord, defaultBounds, issueFooter, levelRank, registryProblem, sortedSet } from "../src/fjaccess";
import type { FJCheck, FJIssue, FJOwnerIssue, FJOwnerRequest, FJRecheck } from "../src/types";
import type { VaultSet } from "../src/vault";
import type { Attempt, MockVault } from "./vault";
import { ulid } from "./ulid";

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const id32 = (seed: string) => sha("mock-id:" + seed).slice(0, 32);
const ref = (id: string) => id.slice(-6).toUpperCase();
const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const TITLE = /^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/;
export const FJ_BASE = "https://forgejo.example.com";

type Issue = FJOwnerIssue & { result?: FJIssue };

export class MockForgejo {
  /** Grant requests, grants and rules (every status; `state` lists the live ones). */
  requests: FJOwnerRequest[] = [];
  /** Issues to file (every status; `state` lists the pending ones). */
  issues: Issue[] = [];
  /** "Check again": `closed` answers 423 as a closed bucket does; `answer` overrides fields. */
  recheck: { closed?: boolean; answer?: Partial<FJRecheck> } = {};
  /** What Forgejo answers when an approved issue is filed ("" = it is filed). */
  fileError = "";
  private nextNumber = 12;

  constructor(private v: MockVault) {}

  private get fail() {
    return this.v.deps.fail;
  }

  /** fjBaseURL: https, a host, no user, query or fragment; a path prefix without its slash. */
  baseURL(raw: unknown): string {
    const t = typeof raw === "string" ? raw.trim() : "";
    let u: URL;
    try {
      u = new URL(t);
    } catch {
      return this.fail(400, "bad_request", "the Forgejo address is https://HOST (no user, query or fragment)");
    }
    if (u.protocol !== "https:" || !u.host || u.username || u.password || u.search || u.hash || t.includes("?") || t.includes("#")) this.fail(400, "bad_request", "the Forgejo address is https://HOST (no user, query or fragment)");
    if (/[\s%\\]/.test(t) || u.pathname.includes("/api/")) this.fail(400, "bad_request", "the Forgejo address is the site's address, not an API path");
    return `https://${u.host.toLowerCase()}${u.pathname.replace(/\/+$/, "")}`;
  }

  /** The mock Forgejo's GET /version and GET /user for a token. */
  who(base: string, token: string): FJCheck {
    if (!/^[!-~]{8,255}$/.test(token)) return this.fail(400, "bad_request", "Forgejo did not accept the token (it needs the read:user scope): 401 Unauthorized");
    if (token.includes("admin")) return this.fail(400, "bad_request", "the token's account aqmas-admin is a site administrator: make a dedicated account for agents that is not one");
    const other = token.includes("other");
    const login = other ? "someone-else" : "aqmas-agent";
    const host = new URL(base).hostname;
    const warnings = token.includes("norepo") ? [`the account ${login} sees no repository yet: add it as a collaborator on the repositories agents may use`] : [];
    return { base_url: base, version: "11.0.1+gitea-1.22.0", login, user_id: other ? 9 : 7, digest: sha("forgejo-token\x00" + token).slice(0, 16), clone_hosts: token.includes("norepo") ? [host] : sortedSet([host, "ssh." + host]), warnings };
  }

  /** A Forgejo item as the broker lists it (the mock keeps no token). */
  addItem(path: string, title: string, opts: { bounds?: Partial<Bounds>; login?: string; base?: string } = {}): VaultSet {
    const [o, sv, slug] = path.split("/") as [string, string, string];
    const org = this.v.orgs.find((x) => x.slug === o)!;
    let svc = this.v.services.find((x) => x.org_id === org.id && x.slug === sv);
    if (!svc) this.v.services.push((svc = { id: id32(o + "/" + sv), org_id: org.id, slug: sv, title: sv === "forgejo" ? "Forgejo" : sv }));
    const base = opts.base ?? FJ_BASE;
    const bounds: Bounds = { ...defaultBounds(), ...opts.bounds };
    const s: VaultSet = {
      org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: id32("forgejo:" + path), set_slug: slug, set_title: title, kind: "forgejo", revision: 0, names: [], allow_reveal: org.allow_reveal, signatures: 0,
      forgejo: { base_url: base, login: opts.login ?? "aqmas-agent", user_id: 7, digest: sha("forgejo-token\x00mock " + path).slice(0, 16), clone_hosts: sortedSet([new URL(base).hostname, "ssh." + new URL(base).hostname]), bounds, checked_at: Date.now() },
    };
    this.v.sets.push(s);
    return s;
  }

  private itemAt(path: string): VaultSet {
    const s = this.v.sets.find((x) => `${x.org_slug}/${x.service_slug}/${x.set_slug}` === path && x.kind === "forgejo");
    if (!s) throw new Error("no Forgejo item " + path);
    return s;
  }
  private asker(s: VaultSet, host: string | undefined) {
    const hst = this.v.hosts.find((x) => x.name === (host ?? "build-1"))!;
    return {
      path: `${s.org_slug}/${s.service_slug}/${s.set_slug}`, set_id: s.set_id, host: hst.name, address: hst.address, enrollment: hst.enrollment, class: hst.class,
      admission_generation: hst.orgs.get(s.org_id)?.generation ?? 1, policy_revision: this.v.policies.get(s.org_id)?.revision ?? 1, service_revision: 1, login: s.forgejo!.login,
    };
  }

  /** A host asks for Forgejo access (as `aqmas fj … --repo … --access … --cap …` would). */
  addRequest(path: string, access: { repositories: string[]; level: string; caps?: string[]; registry?: string[] }, opts: { host?: string; ttl?: number; reason?: string } = {}): string {
    const s = this.itemAt(path);
    const id = ulid();
    const caps = sortedSet(access.caps ?? []);
    this.requests.push({
      id, ref: ref(id), kind: "forgejo", status: "pending", ...this.asker(s, opts.host), reason: opts.reason ?? "triage the open issues and label them",
      created_at: Date.now(), expires_at: Date.now() + 600_000, repositories: sortedSet(access.repositories), level: access.level, caps, ttl_seconds: opts.ttl ?? 3600,
      high_risk: accessHighRisk({ caps }), soft_cap_seconds: 86400, standing_cap_seconds: s.forgejo!.bounds.standing_cap_seconds, calls: 0, writes: 0,
      ...(access.registry?.length ? { registry: sortedSet(access.registry) } : {}),
    });
    return id;
  }

  /** A host asks to file an issue with its exact text (`aqmas fj issue create`): the broker adds
   * the footer naming the host and the Ref. */
  addIssue(path: string, issue: { repository: string; title: string; body: string; labels?: string[] }, opts: { host?: string; reason?: string } = {}): string {
    const s = this.itemAt(path);
    const id = ulid();
    const who = this.asker(s, opts.host);
    const body = issue.body.replaceAll("\r\n", "\n") + issueFooter(who.host, ref(id));
    this.issues.push({
      id, ref: ref(id), kind: "forgejo-issue", status: "pending", ...who, reason: opts.reason ?? "the nightly build fails one run in ten; this records what I found",
      created_at: Date.now(), expires_at: Date.now() + 600_000, repository: issue.repository, title: issue.title, body, body_sha256: sha(body), labels: sortedSet(issue.labels ?? []),
    });
    return id;
  }

  /** The Forgejo part of the Vault state. */
  state() {
    const now = Date.now();
    return {
      forgejo: this.requests.filter((r) => (r.status === "pending" && r.expires_at > now) || (r.status === "approved" && ((r.until ?? 0) > now || (r.standing_until ?? 0) > now))),
      forgejo_issues: this.issues.filter((x) => x.status === "pending" && x.expires_at > now).map(({ result: _r, ...x }) => x),
      forgejo_capabilities: CAPABILITIES,
    };
  }

  /** POST /api/ui/forgejo/check and /recheck. */
  route(p: string, body: Record<string, unknown>, session: string | undefined): unknown {
    if (p === "/api/ui/forgejo/check") {
      const set = typeof body.set_id === "string" && /^[0-9a-f]{32}$/.test(body.set_id) ? body.set_id : this.fail(400, "bad_request", "invalid set id");
      const base = this.baseURL(body.base_url);
      const known = this.v.sets.find((s) => s.set_id === set);
      if (known && known.kind !== "forgejo") this.fail(400, "bad_request", "not a Forgejo item");
      const a = this.v.submit(session, body, "forgejo-token", set);
      return this.v.open(a, "forgejo-token", body.attempt_id as string, set).then((plain) => {
        let tok: unknown;
        try {
          tok = (JSON.parse(plain.toString("utf8")) as { token?: unknown }).token;
        } catch {
          /* refused below */
        }
        if (typeof tok !== "string") return this.fail(400, "bad_request", "invalid token packet");
        const t = tok.trim();
        if (!t || t.length > 255 || /[^!-~]/.test(t)) return this.fail(400, "bad_request", "the token is one line of printable ASCII");
        a.fjCheck = this.who(base, t);
        return a.fjCheck;
      });
    }
    if (p === "/api/ui/forgejo/recheck") {
      const set = this.v.sets.find((s) => s.set_id === body.set_id && s.kind === "forgejo") ?? this.fail(404, "not_found", "not found");
      if (this.recheck.closed) this.fail(423, "locked", `${set.org_slug}/${set.service_slug}/${set.set_slug} is closed: waiting for the owner to reopen it`);
      const out: FJRecheck = { set_id: set.set_id, checked_at: Date.now(), ok: true, status: "ok", problems: [], ...this.recheck.answer };
      if (out.ok) set.forgejo!.checked_at = out.checked_at;
      return out;
    }
    return undefined;
  }

  private sealed(session: string | undefined, attempt: unknown, target: string): { a: Attempt; check: FJCheck } {
    const a = this.v.live(session, attempt);
    if (a.purpose !== "forgejo-token" || a.target !== target || !a.fjCheck) return this.fail(409, "conflict", "the token check expired; paste the token again");
    return { a, check: a.fjCheck };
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
  private askedBy(r: FJOwnerRequest | FJOwnerIssue) {
    return { request_id: r.id, host: r.host, enrollment: r.enrollment, address: r.address, class: r.class, admission_generation: r.admission_generation, policy_revision: r.policy_revision, service_revision: r.service_revision, login: r.login };
  }

  /** The bucket a forgejo-approve or forgejo-issue-approve opens: its item's. */
  bucketSet(c: Record<string, unknown>): VaultSet | undefined {
    const set = c.action === "forgejo-approve" ? this.requests.find((r) => r.id === c.id)?.set_id : c.action === "forgejo-issue-approve" ? this.issues.find((x) => x.id === c.id)?.set_id : undefined;
    return set ? this.v.sets.find((s) => s.set_id === set) : undefined;
  }

  /** The metadata the broker signs for a forgejo-* action (reviewForgejo). */
  review(session: string | undefined, c: Record<string, unknown>): Record<string, unknown> {
    const fail = this.fail;
    switch (c.action) {
      case "forgejo-create": {
        const svc = this.v.services.find((x) => x.id === c.service_id) ?? fail(404, "not_found", "not found");
        const po = this.v.orgs.find((o) => o.id === svc.org_id)!;
        if (typeof c.id !== "string" || !/^[0-9a-f]{32}$/.test(c.id) || typeof c.set_slug !== "string" || !SLUG.test(c.set_slug) || typeof c.set_title !== "string" || !TITLE.test(c.set_title)) return fail(400, "bad_request", "invalid Forgejo item");
        if (this.v.sets.some((s) => s.set_id === c.id || (s.service_id === svc.id && s.set_slug === c.set_slug))) fail(409, "conflict", "a set with that name or ID exists; reload");
        const { a, check } = this.sealed(session, c.attempt_id, c.id);
        const bounds = this.bounds(c.forgejo_bounds);
        return {
          org_id: po.id, org_slug: po.slug, org_title: po.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: c.id, set_slug: c.set_slug, set_title: c.set_title, kind: "forgejo", revision: 0,
          attempt_id: c.attempt_id, recipient: a.recipient ?? "", base_url: check.base_url, login: check.login, user_id: check.user_id, digest: check.digest, clone_hosts: check.clone_hosts, bounds, result_revision: 0,
        };
      }
      case "forgejo-token":
      case "forgejo-bounds": {
        const s = this.v.sets.find((x) => x.set_id === c.id) ?? fail(404, "not_found", "not found");
        if (s.kind !== "forgejo") fail(400, "bad_request", "not a Forgejo item");
        const g = s.forgejo!;
        const m: Record<string, unknown> = { ...this.target(s), base_url: g.base_url, login: g.login };
        if (c.action === "forgejo-bounds") return { ...m, old_bounds: boundsRecord(g.bounds), bounds: this.bounds(c.forgejo_bounds), result_revision: s.revision + 1 };
        const { a, check } = this.sealed(session, c.attempt_id, s.set_id);
        if (check.user_id !== g.user_id || check.base_url !== g.base_url) fail(400, "bad_request", "the new token is another account's or another Forgejo's: make a new item for it");
        return { ...m, attempt_id: c.attempt_id, recipient: a.recipient ?? "", user_id: g.user_id, old_digest: g.digest, digest: check.digest, clone_hosts: check.clone_hosts, result_revision: s.revision + 1 };
      }
      case "forgejo-approve":
      case "forgejo-deny":
      case "forgejo-revoke":
      case "forgejo-standing-revoke": {
        const r = this.requests.find((x) => x.id === c.id) ?? fail(404, "not_found", "not found");
        const s = this.v.sets.find((x) => x.set_id === r.set_id && x.kind === "forgejo") ?? fail(409, "conflict", "the Forgejo item is no longer available");
        const now = Date.now();
        const none = c.ttl_seconds === undefined && c.standing_seconds === undefined && c.repositories === undefined && c.caps === undefined && c.level === undefined && c.registry === undefined;
        let repositories: string[], level: string, caps: string[], ttl: number, standing: number;
        let registry: string[] = [];
        if (c.action === "forgejo-approve") {
          if (r.status !== "pending" || r.expires_at <= now) fail(409, "conflict", "decision no longer available");
          [repositories, level, caps, ttl, standing] = [c.repositories as string[], c.level as string, c.caps as string[], c.ttl_seconds as number, (c.standing_seconds as number) ?? 0];
          registry = (c.registry as string[] | undefined) ?? [];
          const a = { repositories, level, caps };
          if (!Array.isArray(registry) || registryProblem({ ...a, registry })) fail(400, "bad_request", "keep the registry capability with at least one owner, or drop both");
          if (!Array.isArray(repositories) || !Array.isArray(caps) || accessProblem({ ...a, registry }, true)) fail(400, "bad_request", "repositories and capabilities must be sorted and distinct");
          if (!repositories.every((x) => r.repositories.includes(x))) fail(400, "bad_request", "approve only repositories the host asked for");
          if (!caps.every((x) => r.caps.includes(x))) fail(400, "bad_request", "approve only capabilities the host asked for");
          if (!Array.isArray(registry) || !registry.every((x) => (r.registry ?? []).includes(x))) fail(400, "bad_request", "approve only registry owners the host asked for");
          if (registryProblem({ repositories, level, caps, registry })) fail(400, "bad_request", "keep the registry capability with at least one owner, or drop both");
          if (levelRank(level) < 0 || levelRank(level) > levelRank(r.level)) fail(400, "bad_request", "the level can only be lowered");
          const high = accessHighRisk(a);
          const maxTTL = high ? Math.min(r.ttl_seconds, 3600) : r.ttl_seconds;
          if (typeof ttl !== "number" || !Number.isSafeInteger(ttl) || ttl < 60 || ttl > maxTTL) fail(400, "bad_request", `the TTL is 60 to ${maxTTL} seconds`);
          if (typeof standing !== "number" || (standing !== 0 && (high || standing < 60 || standing > s.forgejo!.bounds.standing_cap_seconds || standing % 60 !== 0))) fail(400, "bad_request", "don't ask again is not available for this request at that length");
        } else if (c.action === "forgejo-deny") {
          if (r.status !== "pending" || r.expires_at <= now) fail(409, "conflict", "decision no longer available");
          if (!none) fail(400, "bad_request", "a denial carries no choices");
          [repositories, level, caps, ttl, standing] = [[], "", [], 0, 0];
        } else {
          if (c.action === "forgejo-revoke" && (r.status !== "approved" || ((r.until ?? 0) <= now && (r.standing_until ?? 0) <= now))) fail(409, "conflict", "nothing left to revoke");
          if (c.action === "forgejo-standing-revoke" && (r.status !== "approved" || (r.standing_until ?? 0) <= now)) fail(409, "conflict", "no live don't-ask-again rule");
          if (!none) fail(400, "bad_request", "a revocation carries no choices");
          [repositories, level, caps, ttl, standing] = [r.grant_repositories ?? [], r.grant_level ?? "", r.grant_caps ?? [], r.grant_ttl_seconds ?? 0, 0];
          registry = r.grant_registry ?? [];
        }
        const m: Record<string, unknown> = {
          ...this.target(s), ...this.askedBy(r),
          requested_repositories: r.repositories, requested_level: r.level, requested_caps: r.caps, requested_ttl_seconds: r.ttl_seconds, soft_cap_seconds: r.soft_cap_seconds,
          repositories, level, caps, high_risk: accessHighRisk({ caps }), ttl_seconds: ttl, standing_seconds: standing, beyond_soft_cap: ttl > r.soft_cap_seconds,
        };
        if (c.action === "forgejo-standing-revoke") m.standing_until = r.standing_until;
        if (r.registry?.length) Object.assign(m, { requested_registry: r.registry, registry });
        return m;
      }
      case "forgejo-issue-approve":
      case "forgejo-issue-deny": {
        const x = this.issues.find((i) => i.id === c.id) ?? fail(404, "not_found", "not found");
        const s = this.v.sets.find((y) => y.set_id === x.set_id && y.kind === "forgejo") ?? fail(409, "conflict", "the Forgejo item is no longer available");
        if (x.status !== "pending" || x.expires_at <= Date.now()) fail(409, "conflict", "decision no longer available");
        if (c.ttl_seconds !== undefined || c.standing_seconds !== undefined || c.repositories !== undefined || c.caps !== undefined || c.level !== undefined) fail(400, "bad_request", "an issue is approved or denied as it is");
        return { ...this.target(s), ...this.askedBy(x), base_url: s.forgejo!.base_url, repository: x.repository, title: x.title, labels: sortedSet(x.labels), body_sha256: sha(x.body) };
      }
    }
    return fail(400, "bad_request", "unknown vault action");
  }

  /** A revision bump ends the item's grants, rules and waiting requests and issues. */
  private end(set: string): void {
    for (const r of this.requests) if (r.set_id === set && (r.status === "pending" || r.status === "approved")) r.status = r.status === "pending" ? "expired" : "revoked";
    for (const x of this.issues) if (x.set_id === set && x.status === "pending") x.status = "expired";
  }

  /** Applies a signed forgejo-* action (applyForgejo); `note` is the owner's reason for a denial. */
  apply(action: string, id: string, signed: Record<string, unknown>, note: string | undefined): unknown {
    const audit = (what: string, object: string, detail: string) => this.v.deps.audit("vault_" + what.replaceAll("-", "_"), object, detail);
    switch (action) {
      case "forgejo-create": {
        const m = signed;
        const s: VaultSet = {
          org_id: m.org_id as string, org_slug: m.org_slug as string, org_title: m.org_title as string, service_id: m.service_id as string, service_slug: m.service_slug as string, service_title: m.service_title as string,
          set_id: m.set_id as string, set_slug: m.set_slug as string, set_title: m.set_title as string, kind: "forgejo", revision: 0, names: [], allow_reveal: true, signatures: 0,
          forgejo: { base_url: m.base_url as string, login: m.login as string, user_id: m.user_id as number, digest: m.digest as string, clone_hosts: m.clone_hosts as string[], bounds: m.bounds as Bounds, checked_at: Date.now() },
        };
        this.v.sets.push(s);
        const path = `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
        audit(action, "set:" + s.set_id, `${path} base=${s.forgejo!.base_url} login=${s.forgejo!.login} digest=${s.forgejo!.digest}`);
        return { set_id: s.set_id, path, login: s.forgejo!.login };
      }
      case "forgejo-token":
      case "forgejo-bounds": {
        const s = this.v.sets.find((x) => x.set_id === id)!;
        if (action === "forgejo-token") Object.assign(s.forgejo!, { digest: signed.digest, clone_hosts: signed.clone_hosts, checked_at: Date.now() });
        else s.forgejo!.bounds = signed.bounds as Bounds;
        s.revision++;
        this.end(s.set_id);
        for (const r of this.requests) if (r.set_id === s.set_id) r.standing_cap_seconds = s.forgejo!.bounds.standing_cap_seconds;
        audit(action, "set:" + s.set_id, `${s.org_slug}/${s.service_slug}/${s.set_slug} revision=${s.revision}`);
        return { ok: true };
      }
      case "forgejo-approve":
      case "forgejo-deny":
      case "forgejo-revoke":
      case "forgejo-standing-revoke": {
        const r = this.requests.find((x) => x.id === id)!;
        if (action === "forgejo-approve") {
          const ttl = signed.ttl_seconds as number, st = signed.standing_seconds as number;
          Object.assign(r, { status: "approved", grant_repositories: signed.repositories, grant_level: signed.level, grant_caps: signed.caps, grant_ttl_seconds: ttl, until: Date.now() + ttl * 1000, ...(st > 0 ? { standing_until: Date.now() + st * 1000 } : {}), ...(signed.registry ? { grant_registry: signed.registry } : {}) });
        } else if (action === "forgejo-deny") Object.assign(r, { status: "denied", ...(note ? { owner_note: note } : {}) });
        else if (action === "forgejo-revoke") Object.assign(r, { status: "revoked", until: 0, standing_until: 0 });
        else r.standing_until = 0;
        audit(action, "request:" + r.id, `${r.path} host=${r.host}`);
        return { ok: true };
      }
      case "forgejo-issue-approve":
      case "forgejo-issue-deny": {
        const x = this.issues.find((i) => i.id === id)!;
        audit(action, "request:" + x.id, `${x.path} host=${x.host} ${x.repository} body_sha256=${x.body_sha256}`);
        const { body: _b, body_sha256: _h, result: _r, kind: _k, host: _host, address: _a, enrollment: _e, class: _c, admission_generation: _g, policy_revision: _p, service_revision: _s, login: _l, reason: _why, set_id: _set, ...rest } = x;
        if (action === "forgejo-issue-deny") {
          Object.assign(x, { status: "denied", ...(note ? { owner_note: note } : {}) });
          return { ok: true };
        }
        const base = this.v.sets.find((s) => s.set_id === x.set_id)!.forgejo!.base_url;
        let result: FJIssue;
        if (this.fileError) result = { ...rest, status: "failed", approve_url: "", error: this.fileError };
        else {
          const n = this.nextNumber++;
          result = { ...rest, status: "filed", approve_url: "", number: n, url: `${base}/${x.repository}/issues/${n}` };
          this.v.deps.audit("forgejo_issue_filed", "request:" + x.id, `${x.path} ${x.repository}#${n} ${result.url}`);
        }
        Object.assign(x, { status: result.status, result });
        return result;
      }
    }
    return this.fail(400, "bad_request", "unknown vault action");
  }

  /** fjChoice: the choice a finish rebuilds from the signed metadata alone. */
  choice(action: string, id: string, signed: Record<string, unknown>): Record<string, unknown> {
    const c: Record<string, unknown> = { action, id, attempt_id: signed.attempt_id };
    if (action === "forgejo-create") Object.assign(c, { service_id: signed.service_id, set_slug: signed.set_slug, set_title: signed.set_title, forgejo_bounds: signed.bounds });
    if (action === "forgejo-bounds") c.forgejo_bounds = signed.bounds;
    if (action === "forgejo-approve") Object.assign(c, { repositories: signed.repositories, level: signed.level, caps: signed.caps, ttl_seconds: signed.ttl_seconds, standing_seconds: signed.standing_seconds, ...((signed.registry as string[] | undefined)?.length ? { registry: signed.registry } : {}) });
    return c;
  }
}
