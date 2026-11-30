// GitHub items (docs/GITHUB.md): the vocabulary against the shared vectors, the request record,
// and every Vault action against the mock with the canonical binding of each.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { createApi, type Api } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth } from "./helpers";
import * as gh from "../src/ghaccess";
import { type GHOwnerRequest, catalogueMismatch, choiceProblem, expiryWarning, githubBounds, githubCheck, githubCreate, githubDecision, githubReplace, requestRecord, workflowCapable } from "../src/github";
import { canonicalJSON, newSetId, vaultCommit, vaultDelete, vaultStandingCap, type VaultSet, type VaultState } from "../src/vault";
import type { SealView } from "../src/sealPanel";

type Json = Record<string, unknown>;
const V = JSON.parse(readFileSync(new URL("../../test/vectors/github.json", import.meta.url), "utf8"));

describe("vocabulary (test/vectors/github.json)", () => {
  test("capabilities: names, titles and risk as Go's", () => {
    expect(gh.CAPABILITIES).toEqual(V.capabilities);
    expect(catalogueMismatch(V.capabilities)).toBeNull();
    expect(catalogueMismatch([...V.capabilities].reverse())).not.toBeNull();
    expect(catalogueMismatch(V.capabilities.map((c: Json) => (c.name === "approve" ? { ...c, high_risk: false } : c)))).not.toBeNull();
  });
  test("names, patterns, normalise", () => {
    for (const n of V.names.valid) expect([n, gh.validName(n)]).toEqual([n, true]);
    for (const n of V.names.invalid) expect([n, gh.validName(n)]).toEqual([n, false]);
    for (const p of V.patterns.valid) expect([p, gh.validPattern(p)]).toEqual([p, true]);
    for (const p of V.patterns.invalid) expect([p, gh.validPattern(p)]).toEqual([p, false]);
    for (const [i, o] of V.normalise) expect(gh.normalise(i)).toBe(o);
  });
  test("match, covers, within", () => {
    for (const [p, n, r] of V.match) expect([p, n, gh.match(p, n)]).toEqual([p, n, r]);
    for (const [a, b, r] of V.covers) expect([a, b, gh.patternCovers(a, b)]).toEqual([a, b, r]);
    for (const w of V.within) expect([w, gh.within(w.a, w.b)]).toEqual([w, w.result]);
  });
  test("access, bounds, admits, default bounds", () => {
    for (const x of V.access) expect([x, gh.accessProblem(x.access, x.wildcards) === null]).toEqual([x, x.ok]);
    for (const x of V.bounds) expect([x, gh.boundsProblem(x.bounds, x.workflows) === null]).toEqual([x, x.ok]);
    for (const x of V.admits) expect([x, gh.admitsProblem(x.bounds, x.access) === null]).toEqual([x, x.ok]);
    expect(gh.defaultBounds(true)).toEqual(V.default_bounds.workflows);
    expect(gh.defaultBounds(false)).toEqual(V.default_bounds.no_workflows);
  });
});

describe("request record", () => {
  const set = V.records.set as VaultSet;
  const base = V.records.request as GHOwnerRequest;
  test("the cases build exactly", () => {
    for (const c of V.records.cases) {
      const req = { ...base, ...(c.request ?? {}) } as GHOwnerRequest;
      const rec = requestRecord(set, req, c.action, c.choice);
      if (c.metadata) expect(canonicalJSON(rec)).toBe(c.metadata);
      if (c.expect) expect(rec).toMatchObject(c.expect);
      expect(Object.keys(rec).length).toBe(c.action === "github-standing-revoke" ? 33 : 32);
    }
  });
  test("the refused choices are refused", () => {
    for (const c of V.records.refused) {
      // The page sorts what the owner ticked before building the record; the wire form is refused.
      expect(choiceProblem(base, c.choice)).not.toBeNull();
      if (!c.raw) expect(() => requestRecord(set, base, "github-approve", c.choice)).toThrow();
    }
  });
  test("state rules: approve and deny only while pending; revoke only a live grant; no choice on deny", () => {
    expect(() => requestRecord(set, { ...base, status: "approved" }, "github-deny")).toThrow("no longer waiting");
    expect(() => requestRecord(set, base, "github-revoke")).toThrow("no longer live");
    expect(() => requestRecord(set, base, "github-deny", V.records.cases[0].choice)).toThrow("no choices");
    expect(() => requestRecord(set, { ...base, status: "approved", grant_level: "read", grant_repositories: ["acme-dev/web"], grant_caps: [], grant_ttl_seconds: 60 }, "github-standing-revoke")).toThrow("no “don't ask again”");
    expect(() => requestRecord({ ...set, set_id: "f".repeat(32) }, base, "github-deny")).toThrow("another GitHub item");
    expect(() => requestRecord({ ...set, kind: "ssh-key" }, base, "github-deny")).toThrow();
  });
  test("token helpers", () => {
    const rec = { digest: "0123456789abcdef", expires_at: "", scopes: ["repo"] };
    expect(workflowCapable(rec, { digest: "", expires_at: "", scopes: [] })).toBe(false);
    expect(workflowCapable({ ...rec, scopes: ["repo", "workflow"] }, undefined)).toBe(true);
    expect(workflowCapable(rec, { digest: "fedcba9876543210", expires_at: "", scopes: ["workflow"] })).toBe(true);
    const now = Date.parse("2026-11-30T00:00:00Z");
    expect(expiryWarning(rec, now)).toBeNull();
    expect(expiryWarning({ ...rec, expires_at: "2027-01-30T00:00:00Z" }, now)).toBeNull();
    expect(expiryWarning({ ...rec, expires_at: "2026-12-04T00:00:00Z" }, now)).toContain("4 days");
    expect(expiryWarning({ ...rec, expires_at: "2026-11-29T00:00:00Z" }, now)).toContain("expired");
  });
});

/** An Api whose challenge answers pass through `tamper` (a hostile or stale server). */
function tampering(api: Api, tamper: (canonical: Json, meta: Json, res: Json) => void): Api {
  return {
    ...api,
    vaultPost: async <T>(path: "attempt" | "challenge" | "finish", body: unknown) => {
      const res = (await api.vaultPost!<Json>(path, body)) as Json;
      if (path === "challenge") {
        const c = JSON.parse(res.canonical as string) as Json;
        const meta = JSON.parse(c.metadata as string) as Json;
        tamper(c, meta, res);
        c.metadata = canonicalJSON(meta);
        res.canonical = canonicalJSON(c);
      }
      return res as T;
    },
  };
}

describe("GitHub items against the mock", () => {
  const m = startMock({ port: 0, distDir: null, vault: true });
  const api = createApi({ base: m.url, fetch: jarFetch() });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  const rp = new URL(m.url).hostname;
  let seal: SealView;
  let state: VaultState;
  const refresh = async () => void (state = await api.vaultState!());
  const set = (path: string) => state.sets.find((s) => `${s.org_slug}/${s.service_slug}/${s.set_slug}` === path)!;
  const parent = () => {
    const s = set("client-a/paas/staging");
    return { org_id: s.org_id, org_slug: s.org_slug, org_title: s.org_title, service_id: s.service_id, service_slug: s.service_slug, service_title: s.service_title };
  };
  beforeAll(async () => {
    await completeLogin(api, auth, await prepareLogin(api));
    seal = await api.sealStatus!();
    await refresh();
  });
  afterAll(() => m.stop());

  test("check: the tokens leave the page sealed; GitHub's answer is read strictly", async () => {
    const sent: unknown[] = [];
    const spy: Api = { ...api, vaultPost: async <T>(p: "attempt" | "challenge" | "finish", b: unknown) => (sent.push(b), api.vaultPost!<T>(p, b)), githubPost: async <T>(p: "check", b: unknown) => (sent.push(b), api.githubPost!<T>(p, b)) };
    const token = "ghp_sentinelMainToken1234";
    const s = await githubCheck(spy, seal, newSetId(), token, "");
    expect(JSON.stringify(sent)).not.toContain("sentinelMainToken");
    expect(s.check).toMatchObject({ login: "octo-owner", user_id: 583231, workflow: { digest: "", expires_at: "", scopes: [] } });
    expect(s.check.main.digest).toMatch(/^[0-9a-f]{16}$/);
    expect(s.check.main.scopes).not.toContain("workflow");
    await expect(githubCheck(api, seal, newSetId(), "not-a-token", "")).rejects.toThrow("refused");
    await expect(githubCheck(api, seal, newSetId(), "ghp_aaaaaaaaaaaa", "ghp_otherbbbbbbbbb")).rejects.toThrow("different");
    await expect(githubCheck(api, seal, newSetId(), "", "")).rejects.toThrow("Paste");
    await expect(githubCheck(api, seal, newSetId(), "ghp_aaaaaaaaaaaa", "ghp_aaaaaaaaaaaa")).rejects.toThrow("second token");
    await expect(githubCheck(api, seal, "x", "ghp_aaaaaaaaaaaa", "")).rejects.toThrow("set ID");
    const lying: Api = { ...api, githubPost: async <T>(p: "check", b: unknown) => ({ ...(await api.githubPost!<Json>(p, b)), workflow: { digest: "0123456789abcdef", expires_at: "", scopes: ["workflow"] } }) as T };
    await expect(githubCheck(lying, seal, newSetId(), "ghp_aaaaaaaaaaaa", "")).rejects.toThrow("another set of tokens");
  });

  test("create: one tap signs the checked tokens and the bounds", async () => {
    const id = newSetId();
    const sealed = await githubCheck(api, seal, id, "ghp_mainTokenForCreate1", "ghp_workflowTokenCreate2");
    const node = { id, slug: "github", title: "GitHub" };
    const bounds = gh.defaultBounds(true);
    await expect(githubCreate(api, seal, parent(), { ...node, id: newSetId() }, sealed, bounds, rp)).rejects.toThrow("another item");
    await expect(githubCreate(api, seal, parent(), node, sealed, { ...bounds, max_repositories: 0 }, rp)).rejects.toThrow("Bounds");
    const tampers: ((c: Json, meta: Json) => unknown)[] = [
      (_c, meta) => (meta.login = "someone"),
      (_c, meta) => (meta.user_id = 1),
      (_c, meta) => ((meta.main as Json).digest = "0".repeat(16)),
      (_c, meta) => ((meta.workflow as Json).scopes = []),
      (_c, meta) => ((meta.bounds as Json).wildcards = true),
      (_c, meta) => ((meta.bounds as Json).caps = []),
      (_c, meta) => (meta.kind = "signer"),
      (_c, meta) => (meta.recipient = "x"),
      (_c, meta) => (meta.extra = 1),
      (_c, meta) => delete meta.result_revision,
      (c) => (c.action = "github-replace"),
    ];
    for (const t of tampers) await expect(githubCreate(tampering(api, t as never), seal, parent(), node, await githubCheck(api, seal, id, "ghp_mainTokenForCreate1", "ghp_workflowTokenCreate2"), bounds, rp)).rejects.toThrow();
    const fresh = await githubCheck(api, seal, id, "ghp_mainTokenForCreate1", "ghp_workflowTokenCreate2");
    const p = await githubCreate(api, seal, parent(), node, fresh, bounds, rp);
    expect(p.detail).toContain("acts as octo-owner");
    expect(await p.tap(auth)).toMatchObject({ set_id: id, path: "client-a/paas/github" });
    await refresh();
    expect(set("client-a/paas/github")).toMatchObject({ kind: "github", revision: 0, login: "octo-owner", user_id: 583231, main: fresh.check.main, workflow: fresh.check.workflow, bounds });
    // The same sealed tokens cannot create a second item.
    await expect(githubCreate(api, seal, parent(), { id, slug: "github-2", title: "Again" }, fresh, bounds, rp)).rejects.toThrow();
  });

  test("an item has no values, no reveal, no separate limit; it can be deleted", async () => {
    const s = set("client-a/paas/github");
    await expect(vaultCommit(api, seal, s, { operation: "merge", entries: [{ name: "APP_KEY", value: "v" }], remove: [] }, rp)).rejects.toThrow();
    await expect(vaultStandingCap(api, seal, s, 0, rp)).rejects.toThrow("bounds");
    const d = await vaultDelete(api, seal, { ...s, revision: s.revision }, rp);
    expect(d.detail).toContain("Delete github");
  });

  test("bounds: bound to the old and new bounds; workflows only with a capable token", async () => {
    const s = set("client-a/paas/github");
    const nb = { ...s.bounds!, standing_cap_seconds: 21600, repositories: ["acme-dev/*"] };
    await expect(githubBounds(api, seal, s, s.bounds!, rp)).rejects.toThrow("already");
    for (const t of [(_c: Json, meta: Json) => ((meta.old_bounds as Json).levels = ["read"]), (_c: Json, meta: Json) => ((meta.bounds as Json).standing_cap_seconds = 86400), (_c: Json, meta: Json) => (meta.result_revision = 5)])
      await expect(githubBounds(tampering(api, t as never), seal, s, nb, rp)).rejects.toThrow();
    await (await githubBounds(api, seal, s, nb, rp)).tap(auth);
    await refresh();
    expect(set("client-a/paas/github")).toMatchObject({ revision: 1, bounds: nb });
    const plain = m.store.vault.addGithubItem("client-a/paas/plain-github", "Plain");
    await refresh();
    await expect(githubBounds(api, seal, set("client-a/paas/plain-github"), { ...plain.bounds!, caps: gh.sortedSet([...plain.bounds!.caps, "workflows"]) }, rp)).rejects.toThrow("workflow scope");
  });

  test("decisions: narrowing, high risk, don't ask again, revoke and standing revoke", async () => {
    const path = "client-a/paas/github";
    const id = m.store.vault.addGithubRequest(path, { repositories: ["acme-dev/docs", "acme-dev/web"], level: "write", caps: ["approve", "gists"] });
    await refresh();
    const s = set(path);
    const req = () => state.github!.find((r) => r.id === id)!;
    expect(req()).toMatchObject({ status: "pending", high_risk: true, standing_cap_seconds: 21600 });
    const narrow = { repositories: ["acme-dev/web"], level: "read", caps: ["gists"], ttl_seconds: 900, standing_seconds: 21600 };
    const tampers: ((c: Json, meta: Json) => unknown)[] = [
      (_c, meta) => (meta.repositories = ["acme-dev/docs", "acme-dev/web"]),
      (_c, meta) => (meta.level = "write"),
      (_c, meta) => (meta.caps = ["approve", "gists"]),
      (_c, meta) => (meta.ttl_seconds = 3600),
      (_c, meta) => (meta.standing_seconds = 0),
      (_c, meta) => (meta.high_risk = true),
      (_c, meta) => (meta.host = "web-1"),
      (_c, meta) => (meta.login = "someone"),
      (_c, meta) => (meta.requested_repositories = ["acme-dev/web"]),
      (_c, meta) => delete meta.class,
      (_c, meta) => (meta.extra = 1),
      (c) => (c.action = "github-deny"),
    ];
    for (const t of tampers) await expect(githubDecision(tampering(api, t as never), seal, s, req(), "github-approve", narrow, rp)).rejects.toThrow();
    await expect(githubDecision(api, seal, s, req(), "github-approve", { ...narrow, caps: ["approve"], standing_seconds: 3600 }, rp)).rejects.toThrow("high-risk");
    await expect(githubDecision(api, seal, s, req(), "github-approve", { ...narrow, level: "admin" }, rp)).rejects.toThrow();
    const p = await githubDecision(api, seal, s, req(), "github-approve", narrow, rp);
    expect(p.detail).toContain("AS octo-owner");
    expect(p.detail).toContain("acme-dev/web");
    expect(p.record).toMatchObject({ repositories: ["acme-dev/web"], level: "read", caps: ["gists"], high_risk: false, standing_seconds: 21600 });
    await p.tap(auth);
    await refresh();
    expect(req()).toMatchObject({ status: "approved", grant_repositories: ["acme-dev/web"], grant_level: "read", grant_caps: ["gists"], grant_ttl_seconds: 900 });
    expect(req().standing_until).toBeGreaterThan(Date.now());
    // Stop "don't ask again", then revoke the grant.
    await (await githubDecision(api, seal, s, req(), "github-standing-revoke", undefined, rp)).tap(auth);
    await refresh();
    expect(req().standing_until).toBeFalsy();
    for (const t of [(_c: Json, meta: Json) => (meta.standing_seconds = 21600), (_c: Json, meta: Json) => (meta.ttl_seconds = 3600)])
      await expect(githubDecision(tampering(api, t as never), seal, s, req(), "github-revoke", undefined, rp)).rejects.toThrow();
    await (await githubDecision(api, seal, s, req(), "github-revoke", undefined, rp)).tap(auth);
    await refresh();
    expect(state.github!.some((r) => r.id === id)).toBe(false);
    // A deny of a high-risk request.
    const id2 = m.store.vault.addGithubRequest(path, { repositories: ["acme-dev/web"], level: "write", caps: ["admin"] });
    await refresh();
    const d = await githubDecision(api, seal, s, state.github!.find((r) => r.id === id2)!, "github-deny", undefined, rp);
    expect(d.record).toMatchObject({ repositories: [], level: "", caps: [], ttl_seconds: 0 });
    await d.tap(auth);
    await refresh();
    expect(state.github!.some((r) => r.id === id2)).toBe(false);
  });

  test("replace: same user only; the revision moves and live grants end", async () => {
    const path = "client-a/paas/github";
    const id = m.store.vault.addGithubRequest(path, { repositories: ["acme-dev/web"], level: "read" });
    await refresh();
    await (await githubDecision(api, seal, set(path), state.github!.find((r) => r.id === id)!, "github-approve", { repositories: ["acme-dev/web"], level: "read", caps: [], ttl_seconds: 600, standing_seconds: 0 }, rp)).tap(auth);
    await refresh();
    const s = set(path);
    await expect(githubReplace(api, seal, s, await githubCheck(api, seal, s.set_id, "ghp_otherUserTokenAbc", "ghp_otherWorkflowTokn"), rp)).rejects.toThrow("someone-else");
    await expect(githubReplace(api, seal, s, await githubCheck(api, seal, s.set_id, "ghp_newMainTokenOnly1", ""), rp)).rejects.toThrow("workflows");
    const sealed = await githubCheck(api, seal, s.set_id, "ghp_newMainToken12345", "ghp_newWorkflowTok123");
    for (const t of [(_c: Json, meta: Json) => (meta.old_main_digest = "0".repeat(16)), (_c: Json, meta: Json) => (meta.result_revision = s.revision)])
      await expect(githubReplace(tampering(api, t as never), seal, s, await githubCheck(api, seal, s.set_id, "ghp_newMainToken12345", "ghp_newWorkflowTok123"), rp)).rejects.toThrow();
    const p = await githubReplace(api, seal, s, sealed, rp);
    expect(p.detail).toContain(s.main!.digest);
    await p.tap(auth);
    await refresh();
    expect(set(path)).toMatchObject({ revision: s.revision + 1, main: sealed.check.main });
    expect(state.github!.some((r) => r.id === id)).toBe(false);
  });
});
