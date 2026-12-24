// Multi-set env releases on the page: the Go↔TS vectors for the env-group canonical, the
// card (every match listed, untick, one tap), and env releases as Batch items.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth, prepared } from "./helpers";
import type { SealView } from "../src/sealPanel";
import { groupMetadata, groupReadable, clashes, type EnvGroup } from "../src/envsets";
import { checkReviewText } from "../src/review";
import { checkEnvItem, envOrdinary } from "../src/approvals";
import { canonicalJSON } from "../src/vault";
import vectors from "./fixtures/env-group-vectors.json";

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];
const STAGING = "client-a/paas/staging", PRODUCTION = "client-a/paas/production";

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out: " + [...(win.document as unknown as Document).querySelectorAll(".error, [role=status]")].map((e) => e.textContent).join(" | "));
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("env-group canonical: the page encodes exactly what aqmasd signs", () => {
  test("shared vectors (internal/server reads the same file)", () => {
    expect(vectors.length).toBeGreaterThanOrEqual(3);
    for (const v of vectors) {
      const g = v.group as unknown as EnvGroup;
      expect(groupReadable(g)).toBe(true);
      const c = JSON.parse(v.text);
      expect(groupMetadata(g)).toBe(c.metadata);
      const expected = { v: 3, object: "env-group", action: v.choice.action, id: g.id, installation: v.installation, epoch: v.epoch, metadata: groupMetadata(g), sets: v.choice.sets, ttl_seconds: v.choice.ttl_seconds, ...("standing_seconds" in v.choice ? { standing_seconds: v.choice.standing_seconds } : {}) };
      expect(() => checkReviewText(v.text, expected)).not.toThrow();
      // Another revision, another set or another duration is another text.
      if (g.members.length) {
        const older = structuredClone(g);
        older.members[0]!.revision--;
        expect(() => checkReviewText(v.text, { ...expected, metadata: groupMetadata(older) })).toThrow();
      }
      expect(() => checkReviewText(v.text, { ...expected, ttl_seconds: 1 })).toThrow();
      if (v.choice.sets.length) expect(() => checkReviewText(v.text, { ...expected, sets: [] })).toThrow();
    }
    // Escaping as Go's: <, > and & stay as they are, U+2028 is escaped.
    expect(vectors[0]!.text).toContain("\\\\u2028");
    expect(groupMetadata(vectors[0]!.group as unknown as EnvGroup)).toContain("<b>&amp;</b>");
  });
  test("a group the page cannot read is refused", () => {
    const g = vectors[0]!.group as unknown as EnvGroup;
    for (const bad of [{ ...g, extra: 1 }, { ...g, ref: "ZZZZZZ" }, { ...g, mode: "get" }, { ...g, members: [{ ...g.members[0]!, path: "other/a/b" }] }, { ...g, selectors: { ...g.selectors, x: 1 } }])
      expect(groupReadable(bad as EnvGroup)).toBe(false);
    expect(clashes([{ ...g.members[0]!, names: ["A", "B"] }, { ...g.members[1]!, names: ["B", "C"] }])).toEqual(["B"]);
  });
});

describe("the multi-set card in a DOM", () => {
  const vault = m.store.vault;
  const api = createApi({ base: m.url, fetch: jarFetch() });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  let seal: SealView;
  let refreshed = 0;
  const body = () => win.document.body as unknown as HTMLElement;
  const click = (root: ParentNode, text: string) => {
    const b = [...root.querySelectorAll("button")].find((x) => x.textContent === text);
    if (!b) throw new Error("no button " + text + " among " + [...root.querySelectorAll("button")].map((x) => x.textContent).join(" | "));
    b.click();
  };
  const draw = async () => {
    const { envPanel } = await import("../src/envsets");
    const el = envPanel(api, auth, seal, await api.envState!(), null, () => void refreshed++);
    body().append(el);
    return el;
  };
  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    await completeLogin(api, auth, await prepareLogin(api));
    seal = await api.sealStatus!();
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("every match is listed with its revision and key names; untick one; one tap approves the rest", async () => {
    const id = vault.addGroup([STAGING, PRODUCTION], "process", "build-1", "start the <stack>");
    const panel = await draw();
    const card = panel.querySelector<HTMLElement>(`[data-group="${id}"]`)!;
    // The same top line, what sentence and unverified box as every card.
    expect(card.querySelector(".card-top .kind")!.textContent).toBe("Env sets");
    expect(card.querySelector(".card-top .card-from")!.textContent).toBe("build-1 192.0.2.14");
    expect(card.querySelector(".card-top .card-ref")!.textContent).toBe(`Ref ${id.slice(-6)}`);
    expect(card.querySelector("h3.target")!.textContent).toBe("Run: 2 env sets go into the environment of one command on build-1 (aqmas run).");
    expect(card.querySelector(".agent .reason")!.textContent).toBe("start the <stack>");
    expect(card.querySelector("img, b, script")).toBeNull();
    expect(card.querySelector(".env-group-unlisted")).not.toBeNull();
    const rows = [...card.querySelectorAll<HTMLElement>(".env-group-members li")];
    expect(rows.map((r) => r.querySelector("bdi")!.textContent)).toEqual([PRODUCTION, STAGING]);
    expect(rows[1]!.textContent).toContain("revision 7");
    expect(rows[1]!.textContent).toContain("APP_SECRET, DATABASE_URL, SMTP_PASSWORD, TLS_KEY");
    // Approve is ready on the card (decision 261210-140000-01); Deny keeps its review.
    expect([...card.querySelectorAll(".actions > button")].map((b) => (b.classList.contains("ready-tap") ? "ready" : b.textContent))).toEqual(["Deny…", "ready"]);
    // Untick production: prepared again, the tap approves staging only.
    const prod = rows[0]!.querySelector<HTMLInputElement>("input[type=checkbox]")!;
    prod.checked = false;
    prod.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
    const taps = auth.gets.length;
    const go = await prepared(card);
    expect(auth.gets.length).toBe(taps);
    const signed = card.querySelector(".ready-signed pre.signed-detail")!.textContent!;
    expect(signed).toContain("Approve · 1 of 2 sets · build-1");
    expect(signed).toContain(`${STAGING} revision 7`);
    expect(signed).not.toContain(`${PRODUCTION} revision`);
    expect(signed).not.toContain("BEYOND SOFT CAP");
    expect(signed).toContain("Requester explanation (unverified): start the <stack>");
    go.click();
    expect(auth.gets.length).toBe(taps + 1);
    await until(() => refreshed === 1);
    const g = vault.groups.find((x) => x.id === id)!;
    expect(g.status).toBe("approved");
    expect(g.releases.map((r) => r.path)).toEqual([STAGING]);
    panel.remove();
  });

  test("a file checkout: each member says what a file can carry (#6's lines on the shared card)", async () => {
    const id = vault.addGroup([STAGING], "file");
    const panel = await draw();
    const row = panel.querySelector<HTMLElement>(`[data-group="${id}"] .env-group-members li`)!;
    const lines = [...row.querySelectorAll(".env-file")].map((p) => p.textContent);
    expect(lines.some((t) => t!.includes("cannot deliver TLS_KEY"))).toBe(true);
    expect(lines.some((t) => t!.includes("single-quoted") && t!.includes("SMTP_PASSWORD"))).toBe(true);
    panel.remove();
    vault.groups.find((g) => g.id === id)!.status = "cancelled";
  });

  test("a duration past a set's soft cap is marked per set, as on one release's card", async () => {
    const { envGroupReview } = await import("../src/envsets");
    const id = vault.addGroup([STAGING], "process");
    const g = (await api.envState!()).groups!.find((x) => x.id === id)!;
    const r = await envGroupReview(api, seal, g, "approve", g.members.map((b) => b.set), g.members[0]!.soft_cap_seconds + 60, new URL(m.url).hostname);
    expect(r.detail).toContain(`${STAGING} revision 7: APP_SECRET, DATABASE_URL, SMTP_PASSWORD, TLS_KEY — BEYOND SOFT CAP`);
    vault.groups.find((x) => x.id === id)!.status = "cancelled";
  });

  test("Deny is one tap for the whole request; a request that matched nothing can only be denied", async () => {
    const id = vault.addGroup([], "process");
    const panel = await draw();
    const card = panel.querySelector<HTMLElement>(`[data-group="${id}"]`)!;
    expect(card.querySelector(".env-group-none")).not.toBeNull();
    expect([...card.querySelectorAll(".actions > button")].map((b) => b.textContent)).toEqual(["Deny…"]);
    click(card, "Deny…");
    await until(() => !!card.querySelector("[role=status] pre"));
    expect(card.querySelector("[role=status] pre")!.textContent).toContain("Nothing is released");
    // An optional reason for the agent, sent beside the signed denial.
    card.querySelector<HTMLTextAreaElement>("textarea[data-reason]")!.value = "Use the staging set only.";
    const seen = refreshed;
    click(card, "Deny with passkey");
    await until(() => refreshed === seen + 1);
    expect(vault.groups.find((x) => x.id === id)!.status).toBe("denied");
    expect(m.store.notes.at(-1)).toEqual({ path: "/api/ui/seal/env/group/finish", note: "Use the staging set only." });
    panel.remove();
  });

  test("an env release in a Batch must be exactly the text its own card signs", async () => {
    const a = vault.addRelease(STAGING, "process");
    const env = await api.envState!();
    const r = env.releases.find((x) => x.id === a)!;
    expect(envOrdinary(r)).toBe(true);
    expect(envOrdinary({ ...r, mode: "get" })).toBe(false);
    expect(envOrdinary({ ...r, ttl_seconds: -1 })).toBe(false);
    const { releaseMetadata } = await import("../src/envsets");
    const item = (o: Record<string, unknown>) => canonicalJSON({ v: 3, object: "env", action: "approve", id: r.id, installation: seal.installation, epoch: seal.epoch, issued_at: "2026-12-02T10:00:00Z", nonce: "eF7Z5L1MoLqoPME89_ZWb0B7oxVojEHlFqUgjiNAtzY", metadata: releaseMetadata(r), ttl_seconds: 300, ...o });
    expect(checkEnvItem(item({}), { release: r, action: "approve", ttl_seconds: 300 }, seal).head).toContain(`${STAGING} revision 7`);
    for (const bad of [{ ttl_seconds: 600 }, { standing_seconds: 3600 }, { metadata: releaseMetadata({ ...r, revision: 6 }) }, { action: "deny" }])
      expect(() => checkEnvItem(item(bad), { release: r, action: "approve", ttl_seconds: 300 }, seal)).toThrow();
    // Beyond what was asked: refused before anything is sent.
    expect(() => checkEnvItem(item({ ttl_seconds: 900 }), { release: r, action: "approve", ttl_seconds: 900 }, seal)).toThrow("own tap");
  });
});
