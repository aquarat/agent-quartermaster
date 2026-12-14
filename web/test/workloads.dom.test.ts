// Hosts → Workloads in happy-dom against the mock (docs/WORKLOADS.md): the grant card shows
// the binding, the reason, the limits and the expiry; approving signs exactly the card's record
// after showing it; a challenge for anything else is never signed; revoking needs no passkey.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createHash } from "node:crypto";
import { createApi, type Api } from "../src/api";
import { encode } from "../src/b64url";
import { parseCanonical, CanonicalError, describe as describeAction } from "../src/canonical";
import { grantParams, principalParams, parseWorkloadParams } from "../src/workloadplan";
import { WorkloadsPanel } from "../src/workloads";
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
const nonce = encode(new Uint8Array(32).fill(7));
const canonicalText = (action: string, id: string, params: string) =>
  JSON.stringify({ action, id, issued_at: "2026-12-14T10:00:00Z", nonce, object: "workload", params, v: 1 });

describe("workload canonical text", () => {
  const m = startMock({ port: 0, distDir: null });
  afterAll(() => m.stop());
  const g = m.store.workloads.view.grants[0]!;
  const l = m.store.workloads.view.principals[0]!;

  test("a grant record parses, describes the binding and limits, and nothing else is accepted", () => {
    const params = grantParams(g);
    const c = parseCanonical(canonicalText("grant-approve", g.id, params));
    const d = describeAction(c);
    expect(d.headline).toBe(`Allow workload ${g.workload.slice(-6)} of harness on worker-1 to chat model:small at model-gateway, at most 40 times, for 15 min from now.`);
    const rows = Object.fromEntries(d.fields);
    expect(rows["Organisation"]).toBe(`client-a (${"a".repeat(32)})`);
    expect(rows["Proof key"]).toBe(g.proof_key_fingerprint);
    expect(rows["Expires"]).toBe("15 min after approval");
    // The reason and the label are not signed.
    expect(params).not.toContain("summarise");
    expect(params).not.toContain("ticket-summary");
    // Another key, a reordered record, another id or another action shape are refused.
    const extra = JSON.stringify({ ...JSON.parse(params), reason: "x" });
    expect(() => parseCanonical(canonicalText("grant-approve", g.id, extra))).toThrow(CanonicalError);
    const reordered = JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(params)).reverse()));
    expect(() => parseCanonical(canonicalText("grant-approve", g.id, reordered))).toThrow(CanonicalError);
    expect(() => parseCanonical(canonicalText("grant-approve", l.id, params))).toThrow(CanonicalError);
    expect(() => parseCanonical(canonicalText("principal-approve", g.id, params))).toThrow(CanonicalError);
    expect(() => parseCanonical(canonicalText("grant-revoke", g.id, params))).toThrow(CanonicalError);
    const zero = JSON.stringify({ ...JSON.parse(params), max_uses: 0 });
    expect(() => parseWorkloadParams(zero, "grant-approve", g.id)).toThrow();
  });

  test("a launcher record shows its ceiling; a resource has an audience and no ceiling", () => {
    const d = describeAction(parseCanonical(canonicalText("principal-approve", l.id, principalParams(l))));
    expect(d.headline).toBe("Accept harness as a workload launcher on worker-1.");
    expect(Object.fromEntries(d.fields)["Resources"]).toBe("model:small");
    expect(d.warnings.join(" ")).toContain("keep each workload's proof key out of the job");
    const r = m.store.workloads.view.principals[1]!;
    const dr = describeAction(parseCanonical(canonicalText("principal-deny", r.id, principalParams(r))));
    expect(dr.headline).toBe("Refuse model-gw as a resource service on gateway-1.");
    // A ceiling whose lists are not sorted is not canonical.
    const unsorted = principalParams({ ...l, ceiling: { ...l.ceiling!, resources: ["model:small", "model:large"] } });
    expect(() => parseWorkloadParams(unsorted, "principal-approve", l.id)).toThrow("sorted");
  });
});

describe("Hosts → Workloads", () => {
  const m = startMock({ port: 0, distDir: null });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  let doc: Document;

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

  test("the grant card, then approval with a passkey after the review", async () => {
    const auth = fakeAuth(m.url);
    const p = new WorkloadsPanel(api, auth);
    doc.body.replaceChildren(p.el);
    await p.load();
    const card = p.el.querySelector<HTMLElement>(".workload-grant.pending")!;
    const text = card.textContent!;
    for (const want of ["worker-1", "harness", "chat", "model:small", "model-gateway", "client-a / tickets", "40", "15 min after approval", "ticket-summary #4821", "not verified", "summarise the client's open tickets"]) {
      expect(text).toContain(want);
    }
    expect(p.el.querySelector(".workload-principals")!.textContent).toContain("model-gw");
    expect(p.el.querySelector(".workload-list")!.textContent).toContain("ticket-summary #4821");
    button(card, "approve")!.click();
    await until(() => !!p.el.querySelector(".workload-review"));
    expect(p.el.querySelector(".workload-review h3")!.textContent).toContain("Allow workload");
    expect(auth.gets.length).toBe(0);
    button(p.el, "confirm")!.click();
    await until(() => !p.el.querySelector(".workload-grant.pending"));
    expect(auth.gets.length).toBe(1);
    expect(m.store.applied.at(-1)!.object).toBe("workload");
    expect(p.el.querySelector(".workload-live")!.textContent).toContain("0/40 used");
    // Revoking needs no passkey.
    button(p.el.querySelector(".workload-live")!, "revoke-grant")!.click();
    await until(() => !p.el.querySelector(".workload-live"));
    expect(auth.gets.length).toBe(1);
  });

  test("a challenge for anything but the card's record is not signed", async () => {
    const real = api;
    const view = await real.workloads!();
    const p0 = view.principals[0]!;
    // The server offers to sign a launcher with a wider ceiling than the card shows.
    const wider = principalParams({ ...p0, status: "pending", ceiling: { ...p0.ceiling!, organisations: ["client-a", "client-b"] } });
    m.store.workloads.view.principals[0]!.status = "pending";
    const other = canonicalText("principal-approve", p0.id, wider);
    const challenge = encode(createHash("sha256").update(other).digest());
    const sneaky = {
      workloads: () => real.workloads!(),
      workloadsPost: async (path: string, body: unknown) =>
        path === "challenge" ? { challenge_id: "c1", canonical: other, public_key: { publicKey: { challenge, timeout: 60000, userVerification: "required" } } } : real.workloadsPost!(path as "revoke", body),
    } as unknown as Api;
    const auth = fakeAuth(m.url);
    const p = new WorkloadsPanel(sneaky, auth);
    doc.body.replaceChildren(p.el);
    await p.load();
    button(p.el.querySelector(".workload-principal.pending")!, "approve")!.click();
    await until(() => p.el.querySelector(".workloads-status")!.textContent !== "");
    expect(p.el.querySelector(".workloads-status")!.textContent).toContain("Not signing");
    expect(p.el.querySelector(".workload-review")).toBeNull();
    expect(auth.gets.length).toBe(0);
  });
});
