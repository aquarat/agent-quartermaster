// Automatic approvals of policies lapse (issue #23 follow-up) in happy-dom against the mock: the
// record a renewal signs and its strict parsing; the list on the Approvals page with a countdown
// or "Lapsed"; Renew… signs only a canonical text naming exactly the setting the row shows, for
// the view's time; Turn off needs no passkey and calls /off.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi, type Api } from "../src/api";
import { encode } from "../src/b64url";
import { CanonicalError, describe as describeAction, parseCanonical } from "../src/canonical";
import { autoApprovalParams, parseAutoApprovalParams, type AutoApproval } from "../src/autoapprovalplan";
import { autoApprovalList, prepareRenewal } from "../src/autoApprovals";
import type { KindDeps } from "../src/queueKinds";
import { startMock } from "../mock/server";
import { fakeAuth, jarFetch } from "./helpers";

const win = new Window({ url: "http://localhost/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "HTMLElement", "Node", "localStorage"];

async function until(cond: () => boolean, ms = 5000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

const button = (el: ParentNode, act: string) => el.querySelector<HTMLButtonElement>(`button[data-act="${act}"]`);
const ID_CF = "0123456789abcdef0123456789abcdef";
const ID_EXEC = "fedcba9876543210fedcba9876543210";
const item = (id: string, extra: Partial<AutoApproval> = {}): AutoApproval => ({
  id, kind: "cloudflare", key: "set-1/cf.read", org_id: "org-1", organisation: "client-a", what: "cf.read on client-a/cloudflare/main",
  armed_at: Date.now() - 3_600_000, armed_by: "upgrade", expires_at: Date.now() + 3 * 3_600_000, live: true, off: false, ...extra,
});

describe("renewal record", () => {
  const x = item(ID_CF);
  const params = autoApprovalParams(x, 86400);
  const text = (p: string, id = ID_CF) => JSON.stringify({ action: "renew", id, issued_at: "2026-12-17T10:00:00Z", nonce: encode(new Uint8Array(32).fill(7)), object: "auto_approval", params: p, v: 1 });

  test("encodes in Go's field order, parses back and describes the setting", () => {
    expect(params).toBe('{"kind":"cloudflare","key":"set-1/cf.read","org_id":"org-1","organisation":"client-a","what":"cf.read on client-a/cloudflare/main","seconds":86400}');
    expect(parseAutoApprovalParams(params, "renew", ID_CF)).toMatchObject({ what: x.what, seconds: 86400 });
    const d = describeAction(parseCanonical(text(params)));
    expect(d.headline).toBe("Keep approving without asking you: cf.read on client-a/cloudflare/main in client-a, for 24 hours from now.");
    expect(Object.fromEntries(d.fields)["Stays on for"]).toBe("24 hours");
  });

  test("anything but the one encoding of a known record is refused", () => {
    const o = JSON.parse(params) as Record<string, unknown>;
    const bad: Record<string, string> = {
      reordered: JSON.stringify(Object.fromEntries(Object.entries(o).reverse())),
      "extra key": JSON.stringify({ ...o, until: 1 }),
      "unknown kind": params.replace('"cloudflare"', '"github"'),
      "zero seconds": params.replace('"seconds":86400', '"seconds":0'),
      whitespace: params.replace(',"key"', ', "key"'),
    };
    for (const [what, p] of Object.entries(bad)) {
      expect(() => parseAutoApprovalParams(p, "renew", ID_CF), what).toThrow();
      expect(() => parseCanonical(text(p)), what).toThrow(CanonicalError);
    }
    expect(() => parseAutoApprovalParams(params, "off", ID_CF)).toThrow();
    expect(() => parseAutoApprovalParams(params, "renew", "not-an-id")).toThrow();
  });
});

describe("Approvals → Automatic approvals", () => {
  const m = startMock({ port: 0, distDir: null });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  let doc: Document;
  let changed = 0;
  const auth = fakeAuth(m.url);
  const deps = (a: Api = api): KindDeps => ({ api: a, auth, changed: () => void changed++, signedOut: () => {} });
  const draw = async (a: Api = api) => {
    const view = await api.autoApprovals!();
    const box = doc.createElement("div");
    box.append(...(autoApprovalList(view, deps(a)) as Node[]));
    doc.body.replaceChildren(box);
    return box;
  };
  const row = (box: HTMLElement, id: string) => box.querySelector<HTMLElement>(`[data-auto="${id}"]`)!;

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    doc = win.document as unknown as Document;
    await f(m.url + "/mock/login", { redirect: "manual" });
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("a new broker lists none, and says what a setting that approves without asking does", async () => {
    const box = await draw();
    expect(box.textContent).toContain("A setting in a policy that approves without asking you lapses after 24 hours unless you renew it; then its requests ask you again.");
    expect(box.textContent).toContain("No policy approves anything without asking you.");
  });

  test("each setting with its countdown, or lapsed", async () => {
    m.store.autoApprovals = {
      seconds: 86400,
      items: [item(ID_CF), item(ID_EXEC, { kind: "exec", key: "org-1/uptime", what: "exec template uptime", expires_at: Date.now() - 60_000, live: false })],
    };
    const box = await draw();
    const cf = row(box, ID_CF), ex = row(box, ID_EXEC);
    expect(cf.textContent).toContain("cf.read on client-a/cloudflare/main");
    expect(cf.textContent).toContain("client-a");
    expect(cf.textContent).toContain("On for another");
    const t = cf.querySelector<HTMLElement>("time.countdown")!;
    expect(Number(t.dataset["until"])).toBe(m.store.autoApprovals.items[0]!.expires_at);
    expect(t.textContent).toMatch(/hour/);
    expect(button(cf, "off")).not.toBeNull();
    expect(ex.textContent).toContain("exec template uptime");
    expect(ex.textContent).toContain("Lapsed");
    expect(ex.querySelector("time.countdown")).toBeNull();
    // A lapsed setting can be renewed, not turned off.
    expect(button(ex, "off")).toBeNull();
    expect(button(ex, "renew")).not.toBeNull();
  });

  test("Renew… signs exactly the setting shown, for the view's time", async () => {
    const box = await draw();
    const ex = row(box, ID_EXEC);
    const gets = auth.gets.length;
    button(ex, "renew")!.click();
    await until(() => !!button(ex, "confirm"));
    expect(ex.textContent).toContain("Keep approving without asking you: exec template uptime in client-a, for 24 hours from now.");
    const before = changed;
    button(ex, "confirm")!.click();
    await until(() => m.store.autoApprovals.items[1]!.live);
    expect(auth.gets.length).toBe(gets + 1);
    expect(m.store.autoApprovals.items[1]).toMatchObject({ live: true, armed_by: "renew" });
    const applied = m.store.applied.at(-1)!;
    expect(applied).toMatchObject({ object: "auto_approval", action: "renew" });
    expect(applied.canonical["params"]).toBe(autoApprovalParams(item(ID_EXEC, { kind: "exec", key: "org-1/uptime", what: "exec template uptime" }), 86400));
    await until(() => changed === before + 1);
  });

  test("a server whose record differs from the row is not signed for", async () => {
    const box = await draw();
    // The broker now says something else about the setting than the row shows.
    m.store.autoApprovals.items[0]!.what = "cf.admin on client-a/cloudflare/main";
    const gets = auth.gets.length;
    const cf = row(box, ID_CF);
    button(cf, "renew")!.click();
    await until(() => !!cf.querySelector(".auto-slot .error"));
    expect(cf.querySelector(".auto-slot .error")!.textContent).toContain("Not signing");
    expect(button(cf, "confirm")).toBeNull();
    expect(auth.gets.length).toBe(gets);
    // Nor a renewal for another time than the view's.
    m.store.autoApprovals.items[0]!.what = "cf.read on client-a/cloudflare/main";
    const shown = (await api.autoApprovals!()).items[0]!;
    m.store.autoApprovals.seconds = 720 * 3600;
    await expect(prepareRenewal(api, shown, 86400)).rejects.toThrow("Not signing");
    m.store.autoApprovals.seconds = 86400;
    expect((await prepareRenewal(api, shown, 86400)).description.headline).toContain("for 24 hours from now");
  });

  test("Turn off calls /off with the setting's ID, without a passkey", async () => {
    const box = await draw();
    const cf = row(box, ID_CF);
    const gets = auth.gets.length;
    button(cf, "off")!.click();
    expect(cf.textContent).toContain("Its requests ask you again.");
    const sent = f.log.length;
    button(cf, "confirm-off")!.click();
    await until(() => m.store.autoApprovals.items[0]!.off);
    const off = f.log.slice(sent).find((x) => x.url.endsWith("/api/ui/auto-approvals/off"))!;
    expect(off.method).toBe("POST");
    expect(off.body).toEqual({ id: ID_CF });
    expect(auth.gets.length).toBe(gets);
    expect(m.store.autoApprovals.items[0]!.live).toBe(false);
    await until(() => (cf.textContent ?? "").includes("Turned off."));
  });
});
