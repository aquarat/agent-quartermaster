// Linear items (docs/LINEAR.md): the vocabulary against Go's own catalogue, the key checks, the
// records the page signs, and every Vault action against the mock with the canonical binding of
// each: a changed byte is refused before the tap.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { createApi, type Api } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth } from "./helpers";
import * as lin from "../src/linaccess";
import { catalogueMismatch, choiceProblem, createRecord, keyProblem, keyWarning, linearBounds, linearCheck, linearCreate, linearDecision, linearKey, linearRecheck, requestRecord, teamDiff, teamsOf } from "../src/linear";
import { canonicalJSON, newSetId, type VaultSet, type VaultState } from "../src/vault";
import type { LinOwnerRequest } from "../src/types";
import type { SealView } from "../src/sealPanel";

type Json = Record<string, unknown>;

describe("vocabulary (internal/linaccess)", () => {
  // The Go source is the contract: names, titles, risk and level words are read from it.
  const go = readFileSync(new URL("../../internal/linaccess/linaccess.go", import.meta.url), "utf8");
  test("capabilities: names, titles and risk as Go's", () => {
    const names = new Map([...go.matchAll(/^\t(Cap\w+)\s*=\s*"([a-z-]+)"/gm)].map((m) => [m[1]!, m[2]!]));
    const cat = [...go.matchAll(/^\t\{(Cap\w+), "([^"]*)", (true|false)\},$/gm)].map((m) => ({ name: names.get(m[1]!)!, title: m[2]!, high_risk: m[3] === "true" }));
    expect(cat.length).toBe(9);
    expect(lin.CAPABILITIES).toEqual(cat);
    expect(catalogueMismatch(cat)).toBeNull();
    expect(catalogueMismatch(cat.map((c) => (c.name === "delete" ? { ...c, high_risk: false } : c)))).not.toBeNull();
  });
  test("levels and their words as Go's", () => {
    expect([...lin.LEVELS]).toEqual(["read", "comment", "write"]);
    const titles = Object.fromEntries([...go.matchAll(/^\t(Level\w+):\s*"([^"]*)",$/gm)].map((m) => [m[1]!.replace("Level", "").toLowerCase(), m[2]!]));
    expect(titles).toEqual({ ...lin.LEVEL_TITLES });
  });
  test("limits as Go's", () => {
    const lim = (n: string) => Number(new RegExp(`\\b${n}\\s*=\\s*(\\d[\\d *]*)`).exec(go)![1]!.split("*").reduce((a, b) => a * Number(b.trim()), 1));
    expect([lin.HIGH_RISK_MAX_SECONDS, lin.MAX_TTL_SECONDS, lin.MIN_TTL_SECONDS, lin.DEFAULT_TTL_SECONDS, lin.MAX_STANDING_SECONDS]).toEqual(["HighRiskMaxSeconds", "MaxTTLSeconds", "MinTTLSeconds", "DefaultTTLSeconds", "MaxStandingSeconds"].map(lim));
  });
  test("bounds: the defaults validate; levels are a prefix; don't ask again 0-720 h (the broker checks its ceiling)", () => {
    const b = lin.defaultBounds();
    expect(lin.boundsProblem(b)).toBeNull();
    expect(b.standing_cap_seconds).toBe(0);
    expect(Object.keys(lin.boundsRecord(b)).sort()).toEqual(["caps", "default_ttl_seconds", "levels", "max_ttl_seconds", "standing_cap_seconds"]);
    expect(lin.boundsProblem({ ...b, levels: ["comment"] })).not.toBeNull();
    expect(lin.boundsProblem({ ...b, levels: ["read", "comment"] })).toBeNull();
    expect(lin.boundsProblem({ ...b, standing_cap_seconds: 86400 })).toBeNull();
    expect(lin.boundsProblem({ ...b, standing_cap_seconds: 86460 })).toBeNull();
    expect(lin.boundsProblem({ ...b, standing_cap_seconds: 720 * 3600 })).toBeNull();
    expect(lin.boundsProblem({ ...b, standing_cap_seconds: 720 * 3600 + 60 })).toContain("standing");
    expect(lin.boundsProblem({ ...b, standing_cap_seconds: 86430 })).toContain("standing");
    expect(lin.admitsProblem({ ...b, levels: ["read"] }, { level: "comment", caps: [] })).toContain("level comment");
    expect(lin.admitsProblem({ ...b, caps: ["files"] }, { level: "read", caps: ["delete"] })).toContain("delete");
    expect(lin.within({ level: "read", caps: ["files"] }, { level: "comment", caps: ["files", "move"] })).toBe(true);
    expect(lin.within({ level: "write", caps: [] }, { level: "comment", caps: [] })).toBe(false);
  });
  test("the key: one word, never an OAuth token; lin_api_ expected", () => {
    expect(keyProblem("")).toContain("Paste");
    expect(keyProblem("lin_api_a b")).toContain("one word");
    expect(keyProblem("lin_oauth_0123456789")).toContain("OAuth");
    expect(keyProblem("lin_api_é")).toContain("printable");
    expect(keyProblem(" lin_api_0123456789 ")).toBeNull();
    expect(keyWarning("lin_api_0123456789")).toBeNull();
    expect(keyWarning("something0123456789")).toContain("lin_api_");
  });
  test("teams: checked and sorted as the broker sends them; a change is named", () => {
    const t = [{ id: "t-eng", key: "ENG", name: "Engineering" }, { id: "t-ops", key: "OPS", name: "Operations" }];
    expect(teamsOf(t)).toEqual(t);
    expect(() => teamsOf([t[1], t[0]])).toThrow("sorted");
    expect(() => teamsOf([{ id: "x", key: "E NG", name: "x" }])).toThrow("Invalid team");
    expect(teamDiff(t, [t[0]!, { id: "t-web", key: "WEB", name: "Web" }])).toEqual({ added: ["WEB"], gone: ["OPS"] });
  });
});

const TEAMS = [{ id: "t-eng", key: "ENG", name: "Engineering" }];
const SET = {
  org_id: "o".repeat(32), org_slug: "client-a", org_title: "Client A", service_id: "s".repeat(32), service_slug: "linear", service_title: "Linear",
  set_id: "f".repeat(32), set_slug: "eng", set_title: "ENG", kind: "linear", revision: 3, names: [], allow_reveal: true, signatures: 0,
  linear: { viewer_id: "u-1", viewer_name: "Owner Example", admin: false, workspace: "Example Co", workspace_id: "w-1", workspace_key: "example", teams: TEAMS, digest: "0123456789abcdef", bounds: lin.defaultBounds(), checked_at: 1 },
} as VaultSet;
const REQ: LinOwnerRequest = {
  id: "01JLINEARREQUEST0000000001", ref: "000001", kind: "linear", status: "pending", path: "client-a/linear/eng", set_id: SET.set_id, host: "build-1", address: "192.0.2.10", enrollment: "e".repeat(32), class: "agent",
  admission_generation: 2, policy_revision: 4, service_revision: 1, viewer_id: "u-1", viewer_name: "Owner Example", workspace: "Example Co", reason: "triage", created_at: 1, expires_at: 2,
  level: "write", caps: ["delete", "files"], ttl_seconds: 3600, high_risk: true, soft_cap_seconds: 1800, standing_cap_seconds: 3600, calls: 0, writes: 0,
};

describe("records the page signs", () => {
  test("a grant decision names the item, who asked, what the key acts as, what was asked and what is approved", () => {
    const rec = requestRecord(SET, REQ, "linear-approve", { level: "comment", caps: ["files"], ttl_seconds: 600, standing_seconds: 3600 });
    expect(Object.keys(rec).length).toBe(32);
    expect(rec).toMatchObject({ kind: "linear", revision: 3, request_id: REQ.id, viewer_id: "u-1", viewer_name: "Owner Example", workspace: "Example Co", requested_level: "write", level: "comment", requested_caps: ["delete", "files"], caps: ["files"], high_risk: false, ttl_seconds: 600, standing_seconds: 3600, beyond_soft_cap: false });
    expect(Object.keys(requestRecord(SET, { ...REQ, status: "approved", grant_level: "read", grant_caps: [], grant_ttl_seconds: 600, standing_until: 5 }, "linear-standing-revoke")).length).toBe(33);
    expect(requestRecord(SET, REQ, "linear-deny")).toMatchObject({ level: "", caps: [], ttl_seconds: 0, standing_seconds: 0 });
    expect("repositories" in rec).toBe(false);
  });
  test("never wider than asked; never don't-ask-again when high risk", () => {
    const c = { level: "write", caps: ["files"], ttl_seconds: 600, standing_seconds: 0 };
    expect(choiceProblem(REQ, c)).toBeNull();
    expect(choiceProblem(REQ, { ...c, caps: ["move"] })).toContain("only capabilities");
    expect(choiceProblem({ ...REQ, level: "comment" }, c)).toContain("lowered");
    expect(choiceProblem(REQ, { ...c, ttl_seconds: 7200 })).not.toBeNull();
    expect(choiceProblem(REQ, { ...c, caps: ["delete"], standing_seconds: 3600 })).toContain("never");
    expect(choiceProblem(REQ, { ...c, standing_seconds: 7200 })).not.toBeNull();
    expect(() => requestRecord({ ...SET, set_id: "e".repeat(32) }, REQ, "linear-deny")).toThrow("another Linear item");
    expect(() => requestRecord(SET, { ...REQ, viewer_id: "u-2" }, "linear-approve", c)).toThrow("reload");
  });
  test("create signs who, the workspace, the teams, the digest and the bounds", () => {
    const sealed = { setId: SET.set_id, attempt_id: "a", recipient: "r", check: { viewer_id: "u-1", viewer_name: "Owner Example", admin: true, workspace: "Example Co", workspace_id: "w-1", workspace_key: "example", teams: TEAMS, digest: "0123456789abcdef", warnings: [] } };
    const rec = createRecord({ org_id: "o", org_slug: "o", org_title: "O", service_id: "s", service_slug: "s", service_title: "S" }, { id: SET.set_id, slug: "eng", title: "ENG" }, sealed, lin.defaultBounds());
    expect(Object.keys(rec).sort()).toEqual(["admin", "attempt_id", "bounds", "digest", "kind", "org_id", "org_slug", "org_title", "recipient", "result_revision", "revision", "service_id", "service_slug", "service_title", "set_id", "set_slug", "set_title", "teams", "viewer_id", "viewer_name", "workspace", "workspace_id", "workspace_key"]);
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
const flip = (s: string) => s.slice(0, -1) + (s.endsWith("a") ? "b" : "a");

describe("Linear items against the mock", () => {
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
  const PATH = "client-a/paas/linear";
  beforeAll(async () => {
    await completeLogin(api, auth, await prepareLogin(api));
    seal = await api.sealStatus!();
    await refresh();
  });
  afterAll(() => m.stop());

  test("check: the key leaves the page sealed; Linear's answer is read strictly", async () => {
    const sent: unknown[] = [];
    const spy: Api = { ...api, vaultPost: async <T>(p: "attempt" | "challenge" | "finish", b: unknown) => (sent.push(b), api.vaultPost!<T>(p, b)), linearPost: async <T>(p: "check" | "recheck", b: unknown) => (sent.push(b), api.linearPost!<T>(p, b)) };
    const s = await linearCheck(spy, seal, newSetId(), "lin_api_sentinelKey1234");
    expect(JSON.stringify(sent)).not.toContain("sentinelKey");
    expect(s.check).toMatchObject({ viewer_name: "Owner Example", workspace: "Example Co", workspace_key: "example", admin: false, warnings: [] });
    expect(s.check.teams.map((t) => t.key)).toEqual(["ENG", "OPS"]);
    expect(s.check.digest).toMatch(/^[0-9a-f]{16}$/);
    await expect(linearCheck(api, seal, newSetId(), "lin_oauth_0123456789")).rejects.toThrow("OAuth");
    await expect(linearCheck(api, seal, newSetId(), "lin_api_badKey123456")).rejects.toThrow("did not accept");
    expect((await linearCheck(api, seal, newSetId(), "lin_api_adminKey1234")).check.warnings[0]).toContain("workspace admin");
    const lying: Api = { ...api, linearPost: async <T>(p: "check" | "recheck", b: unknown) => ({ ...(await api.linearPost!<Json>(p, b)), teams: [{ id: "x", key: "OPS", name: "O" }, { id: "y", key: "ENG", name: "E" }] }) as T };
    await expect(linearCheck(lying, seal, newSetId(), "lin_api_goodKey1234")).rejects.toThrow("sorted");
  });

  test("create: one tap signs the checked key, who it acts as, its teams and the bounds; a changed byte is refused", async () => {
    const id = newSetId();
    const node = { id, slug: "linear", title: "Linear" };
    const bounds = lin.defaultBounds();
    const tampers: ((c: Json, meta: Json) => void)[] = [
      (_c, meta) => void (meta.viewer_name = "Someone Else"),
      (_c, meta) => void (meta.digest = flip(meta.digest as string)),
      (_c, meta) => void (meta.teams = [...(meta.teams as Json[]), { id: "t-x", key: "X", name: "X" }]),
      (_c, meta) => void (meta.admin = true),
      (_c, meta) => void ((meta.bounds as Json).standing_cap_seconds = 86400),
      (c) => void (c.action = "linear-key"),
    ];
    for (const t of tampers) {
      const sealed = await linearCheck(api, seal, id, "lin_api_createKey1234");
      await expect(linearCreate(tampering(api, t), seal, parent(), node, sealed, bounds, rp)).rejects.toThrow("Canonical differs");
    }
    const sealed = await linearCheck(api, seal, id, "lin_api_createKey1234");
    await expect(linearCreate(api, seal, parent(), { ...node, id: newSetId() }, sealed, bounds, rp)).rejects.toThrow("another item");
    await expect(linearCreate(api, seal, parent(), node, sealed, { ...bounds, levels: ["write"] }, rp)).rejects.toThrow("Bounds");
    const r = await linearCreate(api, seal, parent(), node, sealed, { ...bounds, standing_cap_seconds: 21600 }, rp);
    expect(r.detail).toContain("YOU (Owner Example)");
    expect(r.detail).toContain("ENG (Engineering), OPS (Operations)");
    expect((await r.tap(auth)).set_id).toBe(id);
    await refresh();
    expect(set(PATH).linear).toMatchObject({ viewer_name: "Owner Example", workspace: "Example Co", digest: sealed.check.digest });
    expect(set(PATH).linear!.bounds.standing_cap_seconds).toBe(21600);
  });

  test("bounds and key: one tap each, the revision moves; the same key records the teams it reaches now", async () => {
    const s = set(PATH);
    await expect(linearBounds(tampering(api, (_c, meta) => void ((meta.old_bounds as Json).levels = ["read"])), seal, s, { ...s.linear!.bounds, levels: ["read", "comment"] }, rp)).rejects.toThrow("Canonical differs");
    await expect(linearBounds(api, seal, s, s.linear!.bounds, rp)).rejects.toThrow("already have");
    await (await linearBounds(api, seal, s, { ...s.linear!.bounds, levels: ["read", "comment"] }, rp)).tap(auth);
    await refresh();
    const s2 = set(PATH);
    expect([s2.revision, s2.linear!.bounds.levels]).toEqual([1, ["read", "comment"]]);
    await expect(linearKey(api, seal, s2, await linearCheck(api, seal, s2.set_id, "lin_api_otherKey1234"), rp)).rejects.toThrow("Someone Else");
    await expect(linearKey(tampering(api, (_c, meta) => void (meta.old_teams = [])), seal, s2, await linearCheck(api, seal, s2.set_id, "lin_api_fewKey123456"), rp)).rejects.toThrow("Canonical differs");
    const k = await linearKey(api, seal, s2, await linearCheck(api, seal, s2.set_id, "lin_api_fewKey123456"), rp);
    expect(k.detail).toContain("no longer OPS");
    await k.tap(auth);
    await refresh();
    expect(set(PATH).revision).toBe(2);
    expect(set(PATH).linear!.teams.map((t) => t.key)).toEqual(["ENG"]);
    const rc = await linearRecheck(api, set(PATH));
    expect([rc.status, rc.teams.map((t) => t.key)]).toEqual(["ok", ["ENG"]]);
  });

  test("grant decisions: a changed byte in any signed field is refused; the narrowed choice is applied", async () => {
    const id = m.store.vault.lin.addRequest(PATH, { level: "comment", caps: ["files", "move"] });
    await refresh();
    const req = state.linear!.find((r) => r.id === id)!;
    const choice = { level: "read", caps: ["files"], ttl_seconds: 600, standing_seconds: 3600 };
    for (const t of [
      (_c: Json, meta: Json) => void (meta.caps = ["files", "move"]),
      (_c: Json, meta: Json) => void (meta.level = "comment"),
      (_c: Json, meta: Json) => void (meta.viewer_name = "Owner Exampla"),
      (_c: Json, meta: Json) => void (meta.address = "192.0.2.99"),
      (_c: Json, meta: Json) => void (meta.standing_seconds = 21600),
      (c: Json) => void (c.id = flip(c.id as string)),
    ])
      await expect(linearDecision(tampering(api, t), seal, set(PATH), req, "linear-approve", choice, rp)).rejects.toThrow("Canonical differs");
    await (await linearDecision(api, seal, set(PATH), req, "linear-approve", choice, rp)).tap(auth);
    await refresh();
    const g = state.linear!.find((r) => r.id === id)!;
    expect(g).toMatchObject({ status: "approved", grant_level: "read", grant_caps: ["files"], grant_ttl_seconds: 600 });
    expect(g.standing_until).toBeGreaterThan(Date.now());
    await (await linearDecision(api, seal, set(PATH), g, "linear-standing-revoke", undefined, rp)).tap(auth);
    await refresh();
    await (await linearDecision(api, seal, set(PATH), state.linear!.find((r) => r.id === id)!, "linear-revoke", undefined, rp)).tap(auth);
    await refresh();
    expect(state.linear!.some((r) => r.id === id)).toBe(false);
    // A denial with the owner's reason.
    const id2 = m.store.vault.lin.addRequest(PATH, { level: "read" });
    await refresh();
    await (await linearDecision(api, seal, set(PATH), state.linear!.find((r) => r.id === id2)!, "linear-deny", undefined, rp)).tap(auth, "Read the docs instead.");
    expect(m.store.vault.lin.requests.find((x) => x.id === id2)).toMatchObject({ status: "denied", owner_note: "Read the docs instead." });
  });
});
