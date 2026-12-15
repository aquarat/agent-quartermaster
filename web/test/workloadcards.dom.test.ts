// Workload proposals and grant requests on the Approvals page (issue #17) in happy-dom against
// the mock: in the one list with every other request, counted on the tab, decided on the card
// with the Workloads panel's ceremony (the broker's challenge checked against the card, shown,
// then one passkey tap), and drawn card by card: a card mid-review holds only itself, and a
// decided card goes.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { QUEUE_KINDS, kindBusy, kindWaiting, loadKinds } from "../src/queueKinds";
import type { WorkloadPrincipal } from "../src/workloadplan";
import { startMock } from "../mock/server";
import { ulid } from "../mock/ulid";
import { jarFetch, prfAuth } from "./helpers";

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator", "CSS"];

async function until(cond: () => boolean, ms = 5000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("Approvals: workload cards", () => {
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const me = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, me.id);
  m.store.buckets.enableAll(me.id);
  const w = m.store.workloads;
  let root: HTMLElement;
  const poke = () => void (win.document as unknown as Document).dispatchEvent(new win.Event("visibilitychange") as unknown as Event);
  const polled = async (n = 5) => {
    for (let i = 0; i < n; i++) {
      poke();
      await new Promise((r) => setTimeout(r, 60));
    }
  };
  const waitingIds = () => [...root.querySelectorAll<HTMLElement>("#sec-pending .list > [data-queue]")].map((e) => e.dataset["id"] ?? "");
  const cardOf = (id: string) => root.querySelector<HTMLElement>(`#sec-pending [data-queue="workload"][data-id="${id}"]`);
  const act = (el: ParentNode, a: string) => el.querySelector<HTMLButtonElement>(`button[data-act="${a}"]`)!;
  const tabCount = () => root.querySelector('.tab[data-tab="approvals"] .tab-count')!.textContent;
  const pendingPrincipal = (): WorkloadPrincipal => {
    const id = ulid();
    return {
      id, ref: id.slice(-6), role: "resource", name: "search-gw", host: "gateway-2", enrollment: ulid(), address: "192.0.2.23", key_fingerprint: "SHA256:" + "k".repeat(43),
      ceiling: null, audience: "search-gateway", reason: "the search gateway checks each call", status: "pending", created: Date.now(), expires: Date.now() + 3_600_000,
    };
  };

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    if (!(G["CSS"] as { escape?: unknown } | undefined)?.escape) G["CSS"] = { escape: (s: string) => s.replace(/[^A-Za-z0-9_-]/g, (c) => "\\" + c) };
    const doc = win.document as unknown as Document;
    doc.body.innerHTML = '<div id="app"></div>';
    root = doc.getElementById("app")!;
    const { App } = await import("../src/app");
    new App(root, api, me).start();
    await until(() => !!root.querySelector("button.primary"));
    await until(() => f.log.some((x: { url: string }) => x.url.endsWith("/api/ui/login/begin")));
    await new Promise((r) => setTimeout(r, 50));
    root.querySelector<HTMLButtonElement>("button.primary")!.click();
    await until(() => !!root.querySelector('#sec-pending [data-queue="workload"]'));
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("the kind is registered generically: loaded from its route, counted, with its own busy check", async () => {
    expect(QUEUE_KINDS.some((k) => k.q === "workload")).toBe(true);
    expect(kindBusy("workload")).toContain(".workload-review");
    const views = await loadKinds(api, { catalogue_enabled: true } as never);
    const deps = { api, auth: me, changed: () => {}, signedOut: () => {} };
    expect(kindWaiting(views, deps)).toBe(w.view.grants.filter((g) => g.status === "pending").length + w.view.principals.filter((p) => p.status === "pending").length);
    // Before organisations there is nothing to load.
    expect((await loadKinds(api, { catalogue_enabled: false } as never)).has("workload")).toBe(false);
  });

  test("a grant request: one card in the list, counted on the tab, with what the panel shows", async () => {
    const g = w.view.grants.find((x) => x.status === "pending")!;
    const card = cardOf(g.id)!;
    expect(card).not.toBeNull();
    expect(card.dataset["workloadGrant"]).toBe(g.id);
    const text = card.textContent!;
    for (const want of ["Workload grant", "worker-1", "Ref " + g.ref, "chat", "model:small", "model-gateway", "harness", "client-a / tickets", "40", "15 min after approval", "ticket-summary #4821", "not verified", "summarise the client's open tickets", "Expires in"]) {
      expect(text).toContain(want);
    }
    expect(root.querySelector("#sec-pending .count")!.textContent).toBe(tabCount());
    // Never in the batch panel.
    expect(root.querySelector(`#sec-seal [data-id="${g.id}"]`)).toBeNull();
  });

  test("a proposal appears with the next poll, oldest first among the others", async () => {
    const p = pendingPrincipal();
    w.view.principals.push(p);
    await polled();
    await until(() => !!cardOf(p.id));
    const card = cardOf(p.id)!;
    expect(card.textContent).toContain("Workload resource");
    expect(card.textContent).toContain("search-gateway");
    expect(card.textContent).toContain("gateway-2");
    // Asked now: after the grant asked when the mock started.
    const g = w.view.grants.find((x) => x.status === "pending")!;
    expect(waitingIds().indexOf(g.id)).toBeLessThan(waitingIds().indexOf(p.id));
    expect(root.querySelector("#sec-pending .count")!.textContent).toBe(tabCount());
  });

  test("approve: the review shows what is signed and holds only its card; the tap decides; the card goes", async () => {
    const g = w.view.grants.find((x) => x.status === "pending")!;
    const card = cardOf(g.id)!;
    const gets = me.gets.length;
    act(card, "approve").click();
    await until(() => !!card.querySelector(".workload-review > .actions"));
    expect(card.querySelector(".workload-review")!.textContent).toContain("Allow workload");
    expect(card.querySelector(".workload-review")!.textContent).toContain("Exactly what the passkey signs");
    expect(me.gets.length).toBe(gets);
    // Mid-review: a new request still shows, and this card stays as it is.
    const other = m.store.spawnRequest({});
    await polled();
    await until(() => waitingIds().includes(other.id));
    expect(card.isConnected).toBe(true);
    expect(cardOf(g.id)).toBe(card);
    act(card, "confirm").click();
    await until(() => !card.isConnected);
    expect(me.gets.length).toBe(gets + 1);
    const applied = m.store.applied.at(-1)!;
    expect(applied.object).toBe("workload");
    expect(applied.action).toBe("grant-approve");
    expect(w.view.grants.find((x) => x.id === g.id)!.status).toBe("approved");
    expect(cardOf(g.id)).toBeNull();
  });

  test("deny: the reason goes with the signed refusal; the card goes", async () => {
    const p = w.view.principals.find((x) => x.status === "pending")!;
    const card = cardOf(p.id)!;
    act(card, "deny").click();
    await until(() => !!card.querySelector(".workload-review > .actions"));
    expect(card.querySelector(".workload-review")!.textContent).toContain("Refuse search-gw");
    const box = card.querySelector<HTMLTextAreaElement>(".workload-review textarea[data-reason]")!;
    box.value = "not this gateway";
    act(card, "confirm").click();
    await until(() => !card.isConnected);
    expect(m.store.applied.at(-1)!.action).toBe("principal-deny");
    const decide = f.log.filter((x) => x.url.endsWith("/api/ui/workloads/decide")).at(-1)!;
    expect((decide.body as { note?: string }).note).toBe("not this gateway");
    expect(w.view.principals.some((x) => x.id === p.id)).toBe(false);
  });

  test("a challenge for anything but the card's record is not signed, and the error holds nothing", async () => {
    const p = pendingPrincipal();
    w.view.principals.push(p);
    await polled();
    await until(() => !!cardOf(p.id));
    const card = cardOf(p.id)!;
    // The broker's record changes under the card (as a server that offers something else).
    p.audience = "another-gateway";
    const gets = me.gets.length;
    act(card, "approve").click();
    await until(() => !!card.querySelector(".workload-review > p.error"));
    expect(card.querySelector(".workload-review")!.textContent).toContain("Not signing");
    expect(card.querySelector(".workload-review > .actions")).toBeNull();
    expect(me.gets.length).toBe(gets);
    // Not held: drawn again with what the broker now says.
    await polled();
    await until(() => !card.isConnected && !!cardOf(p.id));
    expect(cardOf(p.id)!.textContent).toContain("another-gateway");
  });

  test("decided elsewhere (the Hosts page, another browser): the card goes, review or not", async () => {
    const p = w.view.principals.find((x) => x.status === "pending")!;
    const card = cardOf(p.id)!;
    act(card, "approve").click();
    await until(() => !!card.querySelector(".workload-review > .actions"));
    w.view.principals = w.view.principals.filter((x) => x.id !== p.id);
    await polled();
    await until(() => !card.isConnected);
    expect(cardOf(p.id)).toBeNull();
    expect(root.querySelector("#sec-pending .count")!.textContent).toBe(tabCount());
  });

  test("a notification's link (#r=ID) finds the card on Approvals", async () => {
    const p = pendingPrincipal();
    w.view.principals.push(p);
    await polled();
    await until(() => !!cardOf(p.id));
    win.location.hash = `#r=${p.id}`;
    await until(() => cardOf(p.id)?.classList.contains("focus") === true);
  });
});
