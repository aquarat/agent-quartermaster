// Forgejo items (docs/FORGEJO.md): the vocabulary against Go's own catalogue, the records the
// page signs, and every Vault action against the mock with the canonical binding of each: a
// changed byte is refused before the tap, and so is a changed body hash.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { createApi, type Api } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth } from "./helpers";
import * as fj from "../src/fjaccess";
import { catalogueMismatch, choiceProblem, forgejoBounds, forgejoCheck, forgejoCreate, forgejoDecision, forgejoIssueDecision, forgejoRecheck, forgejoToken, issueRecord, normaliseBaseURL, requestRecord, sha256Hex } from "../src/forgejo";
import { canonicalJSON, newSetId, type VaultSet, type VaultState } from "../src/vault";
import type { FJOwnerIssue, FJOwnerRequest } from "../src/types";
import type { SealView } from "../src/sealPanel";

type Json = Record<string, unknown>;

describe("vocabulary (internal/fjaccess)", () => {
  // The Go source is the contract: names, titles and risk are read from it, not copied.
  const go = readFileSync(new URL("../../internal/fjaccess/fjaccess.go", import.meta.url), "utf8");
  test("capabilities: names, titles and risk as Go's", () => {
    const names = new Map([...go.matchAll(/^\t(Cap\w+)\s*=\s*"([a-z-]+)"/gm)].map((m) => [m[1]!, m[2]!]));
    const cat = [...go.matchAll(/^\t\{(Cap\w+), "([^"]*)", (true|false)\},$/gm)].map((m) => ({ name: names.get(m[1]!)!, title: m[2]!, high_risk: m[3] === "true" }));
    expect(cat.length).toBe(13);
    expect(fj.CAPABILITIES).toEqual(cat);
    expect(catalogueMismatch(cat)).toBeNull();
    expect(catalogueMismatch(cat.map((c) => (c.name === "admin" ? { ...c, high_risk: false } : c)))).not.toBeNull();
  });
  test("limits as Go's", () => {
    const lim = (n: string) => Number(new RegExp(`\\b${n}\\s*=\\s*(\\d+)`).exec(go)![1]);
    expect([fj.HIGH_RISK_MAX_SECONDS, fj.MIN_TTL_SECONDS, fj.DEFAULT_TTL_SECONDS, fj.MAX_REPOSITORIES, fj.DEFAULT_MAX_REPOS, fj.MAX_PATTERNS, fj.MAX_STANDING_SECONDS, fj.MAX_ISSUE_TITLE, fj.MAX_ISSUE_BODY, fj.MAX_ISSUE_LABELS]).toEqual(
      ["HighRiskMaxSeconds", "MinTTLSeconds", "DefaultTTLSeconds", "MaxRepositories", "DefaultMaxRepos", "MaxPatterns", "MaxStandingSeconds", "MaxIssueTitle", "MaxIssueBody", "MaxIssueLabels"].map(lim),
    );
  });
  test("names and patterns (Forgejo's: dots and underscores in owners)", () => {
    for (const n of ["aquarat/agent-quartermaster", "my.org/x", "a_b/c.d", "o/r_x"]) expect([n, fj.validName(n)]).toEqual([n, true]);
    for (const n of ["Aquarat/x", "a/b.git", "a/b.wiki", "a/..", "-a/b", "a./b", "a..b/c", "a--b/c", "a/b/c", "a", "*/x"]) expect([n, fj.validName(n)]).toEqual([n, false]);
    for (const p of ["*/*", "aquarat/*", "aquarat/x"]) expect(fj.validPattern(p)).toBe(true);
    for (const p of ["*/x", "a/*x", "*"]) expect(fj.validPattern(p)).toBe(false);
    expect(fj.normalise(" Aquarat/X.git ")).toBe("aquarat/x");
  });
  test("bounds: the defaults validate; issues is part of them", () => {
    const b = fj.defaultBounds();
    expect(fj.boundsProblem(b)).toBeNull();
    expect(b.issues).toBe(true);
    expect(Object.keys(fj.boundsRecord(b)).sort()).toEqual(["caps", "default_ttl_seconds", "issues", "levels", "max_repositories", "max_ttl_seconds", "repositories", "standing_cap_seconds", "wildcards"]);
    expect(fj.boundsProblem({ ...b, issues: undefined as unknown as boolean })).toContain("issues");
    expect(fj.boundsProblem({ ...b, levels: ["write"] })).not.toBeNull();
  });
  test("an issue's form, as Go's Validate", () => {
    const ok = { repository: "aquarat/x", title: "Flaky build", body: "One run in ten.\n\tindented" + fj.issueFooter("build-1", "ABC123"), labels: ["bug", "ci"] };
    expect(fj.issueProblem(ok)).toBeNull();
    expect(fj.issueProblem({ ...ok, title: "two\nlines" })).toContain("line break");
    expect(fj.issueProblem({ ...ok, title: " padded" })).toContain("surrounding space");
    expect(fj.issueProblem({ ...ok, body: "evil \u202E txt" })).toContain("control character");
    expect(fj.issueProblem({ ...ok, body: "a\u2028b" })).toContain("control character");
    expect(fj.issueProblem({ ...ok, labels: ["ci", "bug"] })).toContain("sorted");
    expect(fj.issueProblem({ ...ok, body: "x".repeat(fj.MAX_ISSUE_BODY + 1) })).toContain("longer");
  });
  test("the address as the broker keeps it", () => {
    expect(normaliseBaseURL(" https://Forge.Example.com/ ")).toBe("https://forge.example.com");
    expect(normaliseBaseURL("https://h.example/git/")).toBe("https://h.example/git");
    for (const bad of ["http://h.example", "https://u:p@h.example", "https://h.example/?x", "https://h.example/#x", "https://h.example/api/v1", "not a url"]) expect(() => normaliseBaseURL(bad)).toThrow();
  });
});

const SET = {
  org_id: "o".repeat(32), org_slug: "client-a", org_title: "Client A", service_id: "s".repeat(32), service_slug: "forgejo", service_title: "Forgejo",
  set_id: "f".repeat(32), set_slug: "bot", set_title: "Bot", kind: "forgejo", revision: 3, names: [], allow_reveal: true, signatures: 0,
  forgejo: { base_url: "https://forgejo.example.com", login: "aqmas-agent", user_id: 7, digest: "0123456789abcdef", clone_hosts: ["forgejo.example.com"], bounds: fj.defaultBounds(), checked_at: 1 },
} as VaultSet;
const ASK = { host: "build-1", address: "192.0.2.10", enrollment: "e".repeat(32), class: "agent", admission_generation: 2, policy_revision: 4, service_revision: 1, login: "aqmas-agent", path: "client-a/forgejo/bot", set_id: SET.set_id };
const REQ: FJOwnerRequest = { id: "01JFORGEJOREQUEST000000001", ref: "000001", kind: "forgejo", status: "pending", ...ASK, reason: "label issues", created_at: 1, expires_at: 2, repositories: ["aquarat/a", "aquarat/b"], level: "write", caps: ["account", "approve"], ttl_seconds: 3600, high_risk: true, soft_cap_seconds: 1800, standing_cap_seconds: 3600, calls: 0, writes: 0 };

describe("records the page signs", () => {
  test("a grant decision names the item, who asked, what was asked and what is approved", () => {
    const rec = requestRecord(SET, REQ, "forgejo-approve", { repositories: ["aquarat/b"], level: "read", caps: ["account"], ttl_seconds: 600, standing_seconds: 3600 });
    expect(Object.keys(rec).length).toBe(32);
    expect(rec).toMatchObject({ kind: "forgejo", revision: 3, request_id: REQ.id, login: "aqmas-agent", requested_repositories: ["aquarat/a", "aquarat/b"], repositories: ["aquarat/b"], level: "read", caps: ["account"], high_risk: false, ttl_seconds: 600, standing_seconds: 3600, beyond_soft_cap: false });
    expect(Object.keys(requestRecord(SET, { ...REQ, status: "approved", grant_level: "read", grant_repositories: ["aquarat/b"], grant_caps: [], grant_ttl_seconds: 600, standing_until: 5 }, "forgejo-standing-revoke")).length).toBe(33);
    expect(requestRecord(SET, REQ, "forgejo-deny")).toMatchObject({ repositories: [], level: "", caps: [], ttl_seconds: 0, standing_seconds: 0 });
  });
  test("never wider than asked", () => {
    const c = { repositories: ["aquarat/a"], level: "write", caps: ["account"], ttl_seconds: 600, standing_seconds: 0 };
    expect(choiceProblem(REQ, c)).toBeNull();
    expect(choiceProblem(REQ, { ...c, repositories: ["aquarat/c"] })).toContain("only repositories");
    expect(choiceProblem(REQ, { ...c, caps: ["admin"] })).toContain("only capabilities");
    expect(choiceProblem({ ...REQ, level: "read" }, c)).toContain("lowered");
    expect(choiceProblem(REQ, { ...c, ttl_seconds: 7200 })).not.toBeNull();
    expect(choiceProblem(REQ, { ...c, caps: ["approve"], ttl_seconds: 3600, standing_seconds: 3600 })).toContain("never");
    expect(choiceProblem(REQ, { ...c, standing_seconds: 7200 })).not.toBeNull();
    expect(() => requestRecord({ ...SET, set_id: "e".repeat(32) }, REQ, "forgejo-deny")).toThrow("another Forgejo item");
  });
  test("an issue decision signs the hash of the body shown, computed here", async () => {
    const body = "It fails.\n" + fj.issueFooter("build-1", "000002");
    const issue: FJOwnerIssue = { id: "01JFORGEJOISSUE00000000002", ref: "000002", kind: "forgejo-issue", status: "pending", ...ASK, reason: "r", created_at: 1, expires_at: 2, repository: "aquarat/a", title: "Flaky", body, body_sha256: await sha256Hex(body), labels: ["bug", "ci"] };
    const rec = await issueRecord(SET, issue, "forgejo-issue-approve");
    expect(rec).toMatchObject({ base_url: SET.forgejo!.base_url, repository: "aquarat/a", title: "Flaky", labels: ["bug", "ci"], body_sha256: await sha256Hex(body), request_id: issue.id });
    expect(Object.keys(rec).length).toBe(25);
    // A server whose own hash is not the body's: refused before anything is asked.
    await expect(issueRecord(SET, { ...issue, body_sha256: "0".repeat(64) }, "forgejo-issue-approve")).rejects.toThrow("not the hash of the body shown");
    await expect(issueRecord(SET, { ...issue, title: "a\u202Eb" }, "forgejo-issue-approve")).rejects.toThrow("control character");
    await expect(issueRecord(SET, { ...issue, labels: ["ci", "bug"] }, "forgejo-issue-approve")).rejects.toThrow("sorted");
    // A denial still signs what was shown.
    expect((await issueRecord(SET, issue, "forgejo-issue-deny")).body_sha256).toBe(await sha256Hex(body));
  });
});

describe("the container registry (docs/FORGEJO.md §6)", () => {
  const RREQ: FJOwnerRequest = { ...REQ, id: "01JFORGEJOREQUEST000000009", repositories: [], level: "write", caps: ["registry"], registry: ["acme", "widgets"], high_risk: false };
  test("a registry grant signs the owners asked for and approved; other grants are unchanged", () => {
    const rec = requestRecord(SET, RREQ, "forgejo-approve", { repositories: [], level: "write", caps: ["registry"], registry: ["widgets"], ttl_seconds: 600, standing_seconds: 0 });
    expect(rec).toMatchObject({ requested_registry: ["acme", "widgets"], registry: ["widgets"], caps: ["registry"], level: "write" });
    expect(Object.keys(rec).length).toBe(34);
    expect(requestRecord(SET, RREQ, "forgejo-deny")).toMatchObject({ requested_registry: ["acme", "widgets"], registry: [] });
    expect(requestRecord(SET, { ...RREQ, status: "approved", grant_level: "write", grant_repositories: [], grant_caps: ["registry"], grant_registry: ["widgets"], grant_ttl_seconds: 600 }, "forgejo-revoke")).toMatchObject({ registry: ["widgets"] });
    const plain = requestRecord(SET, REQ, "forgejo-approve", { repositories: ["aquarat/b"], level: "read", caps: ["account"], ttl_seconds: 600, standing_seconds: 0 });
    expect("registry" in plain || "requested_registry" in plain).toBe(false);
  });
  test("never more owners than asked; the capability and the owners go together", () => {
    const c = { repositories: [], level: "write", caps: ["registry"], registry: ["widgets"], ttl_seconds: 600, standing_seconds: 0 };
    expect(choiceProblem(RREQ, c)).toBeNull();
    expect(choiceProblem(RREQ, { ...c, registry: ["evil"] })).toContain("only registry owners");
    expect(choiceProblem(RREQ, { ...c, registry: [] })).toContain("names the owners");
    expect(choiceProblem(RREQ, { ...c, caps: [], registry: ["widgets"] })).not.toBeNull();
  });
  test("access and bounds, as Go's", () => {
    const a = { repositories: [], level: "write", caps: ["registry"], registry: ["widgets"] };
    expect(fj.accessProblem(a, false)).toBeNull();
    expect(fj.within({ ...a, level: "read" }, a)).toBe(true);
    expect(fj.within({ ...a, registry: ["acme"] }, a)).toBe(false);
    const b = fj.defaultBounds();
    expect(b.caps).toContain("registry");
    expect(fj.admitsProblem(b, a)).toBeNull();
    expect(fj.admitsProblem({ ...b, repositories: ["widgets/web"] }, a)).toContain("widgets/*");
    expect(fj.admitsProblem({ ...b, repositories: ["widgets/*"] }, a)).toBeNull();
    for (const u of ["https://forge.example.com", "https://forge.example.com:8443", "https://192.0.2.7:443", "https://[2001:db8::1]:8443"]) expect([u, fj.validRegistryURL(u)]).toEqual([u, true]);
    for (const u of ["http://forge.example.com", "https://Forge.example.com", "https://forge.example.com/", "https://forge.example.com/v2", "https://u@forge.example.com", "https://forge.example.com:0", "https://forge.example.com:70000", "https://forge.example.com?x", "https://-x.example.com"]) expect([u, fj.validRegistryURL(u)]).toEqual([u, false]);
    expect(Object.keys(fj.boundsRecord(b))).not.toContain("registry_url");
    expect(fj.boundsRecord({ ...b, registry_url: "https://forge.example.com:8443" }).registry_url).toBe("https://forge.example.com:8443");
    expect(fj.boundsProblem({ ...b, registry_url: "http://x.example" })).toContain("registry_url");
  });
});

/** An Api whose challenge answers pass through `tamper` (a hostile or stale server). */
function tampering(api: Api, tamper: (canonical: Json, meta: Json) => void): Api {
  return {
    ...api,
    vaultPost: async <T>(path: "attempt" | "challenge" | "finish", body: unknown) => {
      const res = (await api.vaultPost!<Json>(path, body)) as Json;
      if (path === "challenge") {
        const c = JSON.parse(res.canonical as string) as Json;
        const meta = JSON.parse(c.metadata as string) as Json;
        tamper(c, meta);
        c.metadata = canonicalJSON(meta);
        res.canonical = canonicalJSON(c);
      }
      return res as T;
    },
  };
}
/** Flip one byte of a string field. */
const flip = (s: string) => s.slice(0, -1) + (s.endsWith("a") ? "b" : "a");

describe("Forgejo items against the mock", () => {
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
  const BASE = "https://forgejo.example.com";
  beforeAll(async () => {
    await completeLogin(api, auth, await prepareLogin(api));
    seal = await api.sealStatus!();
    await refresh();
  });
  afterAll(() => m.stop());

  test("check: the token leaves the page sealed; Forgejo's answer is read strictly", async () => {
    const sent: unknown[] = [];
    const spy: Api = { ...api, vaultPost: async <T>(p: "attempt" | "challenge" | "finish", b: unknown) => (sent.push(b), api.vaultPost!<T>(p, b)), forgejoPost: async <T>(p: "check" | "recheck", b: unknown) => (sent.push(b), api.forgejoPost!<T>(p, b)) };
    const s = await forgejoCheck(spy, seal, newSetId(), BASE + "/", "sentinelBotToken1234");
    expect(JSON.stringify(sent)).not.toContain("sentinelBotToken");
    expect(s.check).toMatchObject({ base_url: BASE, login: "aqmas-agent", user_id: 7 });
    expect(s.check.digest).toMatch(/^[0-9a-f]{16}$/);
    await expect(forgejoCheck(api, seal, newSetId(), BASE, "tok admin x")).rejects.toThrow("one word");
    await expect(forgejoCheck(api, seal, newSetId(), BASE, "adminToken123")).rejects.toThrow("site administrator");
    await expect(forgejoCheck(api, seal, newSetId(), "http://forgejo.example.com", "goodToken123")).rejects.toThrow("https");
    const lying: Api = { ...api, forgejoPost: async <T>(p: "check" | "recheck", b: unknown) => ({ ...(await api.forgejoPost!<Json>(p, b)), base_url: "https://evil.example" }) as T };
    await expect(forgejoCheck(lying, seal, newSetId(), BASE, "goodToken123")).rejects.toThrow("another Forgejo address");
  });

  test("create: one tap signs the checked token, the address, the bot and the bounds; a changed byte is refused", async () => {
    const id = newSetId();
    const node = { id, slug: "forgejo", title: "Forgejo" };
    const bounds = fj.defaultBounds();
    // Each tamper is refused before the tap (and each spends its sealed attempt, so a fresh check each time).
    const tampers: ((c: Json, meta: Json) => void)[] = [
      (_c, meta) => void (meta.login = "aqmas-admin"),
      (_c, meta) => void (meta.digest = flip(meta.digest as string)),
      (_c, meta) => void (meta.base_url = "https://evil.example"),
      (_c, meta) => void ((meta.bounds as Json).issues = false),
      (_c, meta) => void (meta.clone_hosts = ["evil.example"]),
      (c) => void (c.action = "forgejo-token"),
    ];
    for (const t of tampers) {
      const sealed = await forgejoCheck(api, seal, id, BASE, "createToken1234");
      await expect(forgejoCreate(tampering(api, t), seal, parent(), node, sealed, bounds, rp)).rejects.toThrow("Canonical differs");
    }
    const sealed = await forgejoCheck(api, seal, id, BASE, "createToken1234");
    await expect(forgejoCreate(api, seal, parent(), { ...node, id: newSetId() }, sealed, bounds, rp)).rejects.toThrow("another item");
    await expect(forgejoCreate(api, seal, parent(), node, sealed, { ...bounds, max_repositories: 0 }, rp)).rejects.toThrow("Bounds");
    const r = await forgejoCreate(api, seal, parent(), node, sealed, { ...bounds, standing_cap_seconds: 3600 }, rp);
    expect(r.detail).toContain("aqmas-agent");
    expect((await r.tap(auth)).set_id).toBe(id);
    await refresh();
    expect(set("client-a/paas/forgejo").forgejo).toMatchObject({ base_url: BASE, login: "aqmas-agent", user_id: 7, digest: sealed.check.digest });
  });

  test("bounds and token: one tap each, the revision moves", async () => {
    const s = set("client-a/paas/forgejo");
    await expect(forgejoBounds(tampering(api, (_c, meta) => void ((meta.old_bounds as Json).issues = false)), seal, s, { ...s.forgejo!.bounds, issues: false }, rp)).rejects.toThrow("Canonical differs");
    await expect(forgejoBounds(api, seal, s, s.forgejo!.bounds, rp)).rejects.toThrow("already have");
    await (await forgejoBounds(api, seal, s, { ...s.forgejo!.bounds, issues: false }, rp)).tap(auth);
    await refresh();
    const s2 = set("client-a/paas/forgejo");
    expect([s2.revision, s2.forgejo!.bounds.issues]).toEqual([1, false]);
    // A token of another account is refused on the page; the same token too.
    await expect(forgejoToken(api, seal, s2, await forgejoCheck(api, seal, s2.set_id, BASE, "otherToken1234"), rp)).rejects.toThrow("someone-else");
    await expect(forgejoToken(api, seal, s2, await forgejoCheck(api, seal, s2.set_id, BASE, "createToken1234"), rp)).rejects.toThrow("holds already");
    await expect(forgejoToken(tampering(api, (_c, meta) => void (meta.old_digest = flip(meta.old_digest as string))), seal, s2, await forgejoCheck(api, seal, s2.set_id, BASE, "rotatedToken1234"), rp)).rejects.toThrow("Canonical differs");
    await (await forgejoToken(api, seal, s2, await forgejoCheck(api, seal, s2.set_id, BASE, "rotatedToken1234"), rp)).tap(auth);
    await refresh();
    expect(set("client-a/paas/forgejo").revision).toBe(2);
    expect((await forgejoRecheck(api, set("client-a/paas/forgejo"))).status).toBe("ok");
  });

  test("grant decisions: a changed byte in any signed field is refused; the narrowed choice is applied", async () => {
    const path = "client-a/paas/forgejo";
    const id = m.store.vault.fj.addRequest(path, { repositories: ["aquarat/a", "aquarat/b"], level: "write", caps: ["account", "approve"] });
    await refresh();
    const req = state.forgejo!.find((r) => r.id === id)!;
    const choice = { repositories: ["aquarat/b"], level: "read", caps: ["account"], ttl_seconds: 600, standing_seconds: 3600 };
    for (const t of [
      (_c: Json, meta: Json) => void (meta.repositories = ["aquarat/a", "aquarat/b"]),
      (_c: Json, meta: Json) => void (meta.level = "write"),
      (_c: Json, meta: Json) => void (meta.login = "aqmas-agenu"),
      (_c: Json, meta: Json) => void (meta.address = "192.0.2.99"),
      (_c: Json, meta: Json) => void (meta.standing_seconds = 86400),
      (c: Json) => void (c.id = flip(c.id as string)),
    ])
      await expect(forgejoDecision(tampering(api, t), seal, set(path), req, "forgejo-approve", choice, rp)).rejects.toThrow("Canonical differs");
    await (await forgejoDecision(api, seal, set(path), req, "forgejo-approve", choice, rp)).tap(auth);
    await refresh();
    const g = state.forgejo!.find((r) => r.id === id)!;
    expect(g).toMatchObject({ status: "approved", grant_repositories: ["aquarat/b"], grant_level: "read", grant_caps: ["account"], grant_ttl_seconds: 600 });
    expect(g.standing_until).toBeGreaterThan(Date.now());
    await (await forgejoDecision(api, seal, set(path), g, "forgejo-standing-revoke", undefined, rp)).tap(auth);
    await refresh();
    await (await forgejoDecision(api, seal, set(path), state.forgejo!.find((r) => r.id === id)!, "forgejo-revoke", undefined, rp)).tap(auth);
    await refresh();
    expect(state.forgejo!.some((r) => r.id === id)).toBe(false);
  });

  test("issues: a changed body hash, title or label is refused; approval files it; denial carries the reason", async () => {
    const path = "client-a/paas/forgejo";
    // Issues are off for this item since the bounds test: the mock does not check, the page does not care.
    const id = m.store.vault.fj.addIssue(path, { repository: "aquarat/a", title: "Nightly build is flaky", body: "It fails one run in ten.\n\n**Bold** <b>not html</b>", labels: ["ci", "bug"] });
    await refresh();
    const issue = state.forgejo_issues!.find((x) => x.id === id)!;
    for (const t of [
      (_c: Json, meta: Json) => void (meta.body_sha256 = flip(meta.body_sha256 as string)),
      (_c: Json, meta: Json) => void (meta.title = "Nightly build is flaky!"),
      (_c: Json, meta: Json) => void (meta.labels = ["bug"]),
      (_c: Json, meta: Json) => void (meta.repository = "aquarat/b"),
      (_c: Json, meta: Json) => void (meta.base_url = "https://evil.example"),
    ])
      await expect(forgejoIssueDecision(tampering(api, t), seal, set(path), issue, "forgejo-issue-approve", rp)).rejects.toThrow("Canonical differs");
    // The server lists a body other than the one it hashes and signs: the page's own hash differs.
    await expect(forgejoIssueDecision(api, seal, set(path), { ...issue, body: issue.body + " " }, "forgejo-issue-approve", rp)).rejects.toThrow("not the hash of the body shown");
    await expect(forgejoIssueDecision(api, seal, set(path), { ...issue, body: issue.body + " ", body_sha256: await sha256Hex(issue.body + " ") }, "forgejo-issue-approve", rp)).rejects.toThrow("Canonical differs");
    const out = await (await forgejoIssueDecision(api, seal, set(path), issue, "forgejo-issue-approve", rp)).tap(auth);
    expect(out).toMatchObject({ id, status: "filed", number: 12, url: "https://forgejo.example.com/aquarat/a/issues/12" });
    const id2 = m.store.vault.fj.addIssue(path, { repository: "aquarat/a", title: "Another", body: "x" });
    await refresh();
    const deny = await forgejoIssueDecision(api, seal, set(path), state.forgejo_issues!.find((x) => x.id === id2)!, "forgejo-issue-deny", rp);
    expect(await deny.tap(auth, "File it in aquarat/b instead.")).toBeNull();
    expect(m.store.notes.at(-1)).toEqual({ path: "/api/ui/seal/vault/finish", note: "File it in aquarat/b instead." });
    expect(m.store.vault.fj.issues.find((x) => x.id === id2)).toMatchObject({ status: "denied", owner_note: "File it in aquarat/b instead." });
  });
});
