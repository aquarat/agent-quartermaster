// LLM vetting (shadow votes): the pure helpers of the Shadow votes page and its signed flow.
import { describe, expect, test } from "bun:test";
import { ApiError, type Api } from "../src/api";
import { encode } from "../src/b64url";
import { FlowError } from "../src/flows";
import {
  CONCERNS,
  agreementCells,
  capAction,
  capRoute,
  choiceProblem,
  concernWords,
  defaultPeriod,
  exportHref,
  needsPasskey,
  outcomeWords,
  parseUSD,
  pct,
  prepareVetting,
  purgeAction,
  query,
  replayRequest,
  riskDistribution,
  riskWords,
  scopeAction,
  scopeChanged,
  signVetting,
  summaryCells,
  costWords,
  priceWords,
  builtinPrice,
  turnOnAction,
  usd,
  widens,
  type ScopeSetting,
  type VettingAction,
} from "../src/vetting";
import { canonicalJSON } from "../mock/server";
import { fakeAuth } from "./helpers";

const base: ScopeSetting = { scope: "installation", label: "personal", mode: "shadow", vetters: ["anthropic", "openai", "local"], withheld: [], retention_days: 365, revision: 3 };

describe("which change needs a passkey", () => {
  const choice = (o: Partial<ScopeSetting> = {}) => ({ mode: base.mode, vetters: [...base.vetters], withheld: [...base.withheld], retention_days: base.retention_days, ...o });
  test("narrowing needs none", () => {
    expect(widens(base, choice({ mode: "off" }))).toBe(false);
    expect(widens(base, choice({ vetters: ["local"] }))).toBe(false);
    expect(widens(base, choice({ withheld: ["paths", "reason"] }))).toBe(false);
    expect(widens(base, choice({ retention_days: 30 }))).toBe(false);
    expect(widens(base, choice({ mode: "off", vetters: [], withheld: ["paths"], retention_days: 1 }))).toBe(false);
    expect(widens(base, choice({ vetters: ["openai", "local", "anthropic"] }))).toBe(false); // the same set
  });
  test("widening anything does", () => {
    const off: ScopeSetting = { ...base, mode: "off", vetters: ["local"], withheld: ["paths"], retention_days: 30 };
    expect(widens(off, { mode: "shadow", vetters: ["local"], withheld: ["paths"], retention_days: 30 })).toBe(true);
    expect(widens(off, { mode: "off", vetters: ["local", "openai"], withheld: ["paths"], retention_days: 30 })).toBe(true);
    expect(widens(off, { mode: "off", vetters: ["local"], withheld: [], retention_days: 30 })).toBe(true);
    expect(widens(off, { mode: "off", vetters: ["local"], withheld: ["paths"], retention_days: 31 })).toBe(true);
    // A narrowing and a widening together: still a tap.
    expect(widens(base, choice({ vetters: ["local"], retention_days: 400 }))).toBe(true);
  });
  test("changed ignores order", () => {
    expect(scopeChanged(base, choice({ vetters: ["local", "openai", "anthropic"] }))).toBe(false);
    expect(scopeChanged(base, choice({ withheld: ["paths"] }))).toBe(true);
    expect(scopeChanged({ ...base, withheld: null as unknown as string[] }, choice())).toBe(false);
  });
  test("caps: set or lower without a passkey, raise or remove with one", () => {
    expect(capRoute(0, 0)).toBe("none");
    expect(capRoute(30, 30)).toBe("none");
    expect(capRoute(0, 30)).toBe("narrow");
    expect(capRoute(30, 10)).toBe("narrow");
    expect(capRoute(30, 50)).toBe("signed");
    expect(capRoute(30, 0)).toBe("signed");
  });
  test("choice problems", () => {
    expect(choiceProblem(choice())).toBe("");
    expect(choiceProblem(choice({ retention_days: 0 }))).not.toBe("");
    expect(choiceProblem(choice({ retention_days: 3651 }))).not.toBe("");
    expect(choiceProblem(choice({ retention_days: Number("") || NaN }))).not.toBe("");
    expect(choiceProblem(choice({ vetters: [] }))).not.toBe("");
    expect(choiceProblem(choice({ mode: "off", vetters: [] }))).toBe("");
    expect(choiceProblem(choice({ mode: "enforce" }))).not.toBe("");
    expect(parseUSD(" 50 ")).toBe(50);
    expect(parseUSD("0")).toBe(0);
    for (const s of ["", "-1", "1.5", "100001", "5e3", "abc"]) expect(parseUSD(s)).toBeNull();
  });
});

describe("signed parameters", () => {
  test("canonical text: keys and lists sorted, no whitespace", () => {
    expect(turnOnAction()).toEqual({ action: "set", id: "global", params: '{"enabled":true}' });
    expect(scopeAction("01JAORG", { label: "Client <A>", mode: "shadow", retention_days: 30, vetters: ["openai", "local"], withheld: ["requester", "paths"] })).toEqual({
      action: "set",
      id: "01JAORG",
      params: '{"label":"Client <A>","mode":"shadow","retention_days":30,"vetters":["local","openai"],"withheld":["paths","requester"]}',
    });
    expect(capAction("openai", 50).params).toBe('{"month_usd":50}');
    expect(purgeAction("all", "", "").params).toBe('{"before":"","label":""}');
    expect(purgeAction("installation", "2026-06-01", "personal").params).toBe('{"before":"2026-06-01","label":"personal"}');
  });
  test("refused before anything is sent", () => {
    expect(() => scopeAction("installation", { label: "x", mode: "shadow", retention_days: 0, vetters: [], withheld: [] })).toThrow(FlowError);
    expect(() => scopeAction("installation", { label: "x", mode: "shadow", retention_days: 30, vetters: ["gemini"], withheld: [] })).toThrow(FlowError);
    expect(() => capAction("local", 5)).toThrow(FlowError);
    expect(() => purgeAction("all", "2026-02-30", "")).toThrow(FlowError);
  });
});

describe("words and numbers", () => {
  test("concerns come from a fixed map; anything else is an unknown concern", () => {
    expect(concernWords("reads-secrets")).toBe("reads secrets");
    expect(concernWords("<img src=x>")).toBe("unknown concern");
    expect(concernWords("constructor")).toBe("unknown concern");
    expect(concernWords("__proto__")).toBe("unknown concern");
    expect(concernWords(7)).toBe("unknown concern");
    expect(Object.keys(CONCERNS)).toHaveLength(15);
    expect(riskWords("high")).toBe("high");
    expect(riskWords("catastrophic")).toBe("unknown risk");
    expect(outcomeWords("timeout")).toBe("timed out");
    expect(outcomeWords("toString")).toBe("unknown outcome");
  });
  const summaryRow = () => ({
    kind: "exec",
    vetter: "openai",
    prompt: "action/1",
    inputs: 10,
    calls: 11,
    errors: 1,
    risk: null,
    labeled: 0,
    agree: 0,
    disagree: 0,
    false_low: 0,
    fast_path_candidates: 0,
    tripwire_candidates: 0,
    latency_p50_ms: 0,
    latency_p95_ms: 0,
    cost_microusd: 0,
  });
  test("summary rows", () => {
    const cells = summaryCells({
      kind: "exec",
      vetter: "openai",
      prompt: "action/1",
      inputs: 10,
      calls: 11,
      errors: 1,
      risk: { low: 6, high: 2, medium: 0, odd: 2 },
      labeled: 8,
      agree: 6,
      disagree: 2,
      false_low: 1,
      fast_path_candidates: 4,
      tripwire_candidates: 0,
      latency_p50_ms: 850,
      latency_p95_ms: 2400,
      cost_microusd: 12_345,
    });
    expect(cells).toEqual(["exec", "openai", "action/1", "10", "11", "1", "low 6 · high 2 · other 2", "75 % (6 of 8)", "1", "4", "0", "850 ms", "2.4 s", "USD 0.0123"]);
    expect(agreementCells({ kind: "ssh", prompt: "story/1", inputs: 4, all_agree: 2, majority: 1, split: 1 })).toEqual(["ssh", "story/1", "4", "50 % (2 of 4)", "25 % (1 of 4)", "25 % (1 of 4)"]);
    expect(pct(0, 0)).toBe("–");
    expect(riskDistribution(null)).toBe("–");
    expect(usd(0)).toBe("USD 0");
    expect(usd(2_500_000)).toBe("USD 2.50");
  });
  test("unknown cost is never shown as 0", () => {
    const row = { ...summaryRow(), calls: 4, cost_microusd: 12_345, cost_unknown_calls: 3 };
    expect(summaryCells(row).at(-1)).toBe("USD 0.0123 + 3 calls of unknown cost");
    expect(summaryCells({ ...row, cost_microusd: 0, cost_unknown_calls: 4 }).at(-1)).toBe("unknown (4 calls)");
    expect(costWords(0, 1, 1)).toBe("unknown (1 call)");
    expect(costWords(0, 0)).toBe("USD 0");
    expect(costWords(500, Number.NaN)).toBe("USD 0.0005");
    expect(priceWords({ source: "built-in", version: "b", input: 2, output: 10, cache_read: 0.1, cache_write: 2.5 }, 0)).toBe(
      "built-in: input 2 · output 10 · cached input 0.1 · cache write 2.5 USD per million tokens",
    );
    expect(priceWords({ source: "configured", input: 3, output: 15 }, 0)).toBe("entered in the setup: input 3 · output 15 USD per million tokens");
    expect(priceWords({ source: "unknown" }, 0)).toContain("unknown cost");
    expect(priceWords({ source: "unknown" }, 5)).toContain("no call is made while the cap is set");
    expect(priceWords(undefined, 0)).toBe("–");
    expect(builtinPrice([{ vetter: "anthropic", model: "m", input: 1, output: 2, cache_known: true, source: "s", version: "v" }], "anthropic", "m")?.input).toBe(1);
    expect(builtinPrice(null, "anthropic", "m")).toBeUndefined();
  });
  test("period, query and export link", () => {
    const now = new Date(2026, 10, 30, 12).getTime();
    expect(defaultPeriod(now)).toEqual({ from: "2026-11-01", to: "2026-11-30" });
    expect(query({ from: "2026-11-01", to: "", scope: undefined, limit: 100 })).toBe("?from=2026-11-01&limit=100");
    expect(query({})).toBe("");
    expect(exportHref("2026-11-01", "2026-11-30", "a&b")).toBe("/api/ui/vetting/export?from=2026-11-01&to=2026-11-30&scope=a%26b");
  });
  test("replay form", () => {
    const f = { from: "2026-11-01", to: "2026-11-30", kinds: ["exec"], scope: "", vetter: "local", model: "", prompts: ["action/1", "bogus"], repeat: 2, maxCost: "0", note: " try " };
    expect(replayRequest(f)).toEqual({ filter: { from: "2026-11-01", to: "2026-11-30", kinds: ["exec"] }, vetter: "local", prompts: ["action/1"], repeat: 2, max_cost_usd: 0, note: "try" });
    expect(replayRequest({ ...f, vetter: "openai", maxCost: "2.5", model: "gpt-x" })).toMatchObject({ vetter: "openai", model: "gpt-x", max_cost_usd: 2.5 });
    expect(() => replayRequest({ ...f, vetter: "openai" })).toThrow(FlowError); // a cloud replay needs a limit
    expect(() => replayRequest({ ...f, repeat: 6 })).toThrow(FlowError);
    expect(() => replayRequest({ ...f, from: "2026-12-01" })).toThrow(FlowError);
    expect(() => replayRequest({ ...f, vetter: "gemini" })).toThrow(FlowError);
  });
  test("a 409 that asks for a passkey", () => {
    expect(needsPasskey(new ApiError(409, "conflict", "needs a passkey"))).toBe(true);
    expect(needsPasskey(new ApiError(409, "conflict", "revision changed"))).toBe(false);
  });
});

/** A fake broker for the signed routes: builds the canonical text the way the server does. */
function fakeBroker(tamper?: (c: Record<string, unknown>) => void) {
  const sent: { path: string; body: unknown }[] = [];
  const api = {
    async vettingPost(path: string, body: unknown) {
      sent.push({ path, body });
      if (path === "/challenge") {
        const b = body as { action: string; id: string; params: Record<string, unknown> };
        const sorted = (o: Record<string, unknown>) => canonicalJSON(Object.fromEntries(Object.entries(o).map(([k, v]) => [k, Array.isArray(v) ? [...v].sort() : v])));
        const c: Record<string, unknown> = { v: 1, action: b.action, object: "vetting", id: b.id, params: sorted(b.params), nonce: encode(new Uint8Array(32).fill(7)), issued_at: "2026-11-30T10:00:00Z" };
        tamper?.(c);
        const canonical = canonicalJSON(c);
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical)));
        return { challenge_id: "ch1", canonical, public_key: { publicKey: { challenge: encode(digest), rpId: "localhost", timeout: 60000, userVerification: "required" } } };
      }
      if (path === "/decide") return { configured: true, enabled: true, reachable: true, health: null, scopes: [], caps: {}, groups: [], vetters: [], kinds: [], dropped: 0 };
      throw new Error("unexpected " + path);
    },
  } as unknown as Api;
  return { api, sent };
}

describe("the signed flow", () => {
  const acts: VettingAction[] = [
    turnOnAction(),
    scopeAction("01JAORG", { label: "R&D <lab>", mode: "shadow", retention_days: 365, vetters: ["openai", "anthropic", "local"], withheld: [] }),
    capAction("anthropic", 0),
    purgeAction("all", "2026-06-01", ""),
  ];
  test("each action: challenge, checked text, passkey, decide", async () => {
    for (const a of acts) {
      const { api, sent } = fakeBroker();
      const auth = fakeAuth();
      const v = await signVetting(api, auth, a);
      expect(v.configured).toBe(true);
      expect(sent.map((s) => s.path)).toEqual(["/challenge", "/decide"]);
      expect(sent[0]!.body).toEqual({ action: a.action, id: a.id, params: JSON.parse(a.params) });
      expect(sent[1]!.body).toMatchObject({ challenge_id: "ch1" });
      expect(auth.gets).toHaveLength(1);
    }
  });
  test("the description comes from the signed text", async () => {
    const { api } = fakeBroker();
    const p = await prepareVetting(api, acts[1]!);
    expect(p.description.headline).toBe("Vetting for R&D <lab>: shadow votes by anthropic, local, openai; nothing withheld; kept 365 days.");
  });
  test("refuses text that differs from what was chosen, and a challenge that is not its digest", async () => {
    const tampers: ((c: Record<string, unknown>) => void)[] = [
      (c) => (c["id"] = "installation"),
      (c) => (c["action"] = "purge"),
      (c) => (c["params"] = String(c["params"]).replace("365", "3650")),
      (c) => (c["params"] = String(c["params"]).replace('"withheld":[]', '"withheld":["paths"]')),
      (c) => (c["nonce"] = "short"),
      (c) => (c["issued_at"] = "yesterday"),
      (c) => (c["extra"] = 1),
    ];
    for (const t of tampers) {
      const { api, sent } = fakeBroker(t);
      const auth = fakeAuth();
      await expect(signVetting(api, auth, acts[1]!)).rejects.toThrow(/Not signing/);
      expect(auth.gets).toHaveLength(0);
      expect(sent.map((s) => s.path)).toEqual(["/challenge"]);
    }
    // A challenge that commits to other bytes.
    const { api } = fakeBroker();
    const wrapped = {
      vettingPost: async (path: string, body: unknown) => {
        const r = (await api.vettingPost!(path, body)) as { public_key: { publicKey: { challenge: string } } };
        r.public_key.publicKey.challenge = encode(new Uint8Array(32));
        return r;
      },
    } as unknown as Api;
    await expect(prepareVetting(wrapped, acts[0]!)).rejects.toThrow(/does not match/);
  });
});
