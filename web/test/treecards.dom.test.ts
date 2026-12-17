// Agents reading and changing aqmas (docs/TREE.md) on the Approvals page (issue #17) in
// happy-dom against the mock: in the one list with every other request, counted on the tab,
// decided on the card with the Hosts panel's ceremony (the broker's challenge checked against
// the card, shown, then one passkey tap). A read card keeps the owner's grant length and "don't
// ask again" across redraws; a write card shows each old → new and what applying it does.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { QUEUE_KINDS, kindBusy, kindWaiting, loadKinds } from "../src/queueKinds";
import type { TreeRequest } from "../src/treeplan";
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

function readRequest(): TreeRequest {
  const id = ulid();
  return {
    id, ref: id.slice(-6), kind: "read", status: "pending", host: "builder-3", enrollment: ulid(), address: "192.0.2.31", reason: "find out why the macOS hosts do not upgrade",
    created: Date.now(), expires: Date.now() + 600_000, path: "fleet/hosts", ttl_seconds: 1800,
  };
}

function writeRequest(): TreeRequest {
  const id = ulid();
  return {
    id, ref: id.slice(-6), kind: "write", status: "pending", host: "builder-3", enrollment: ulid(), address: "192.0.2.31", reason: "stop upgrades while the fleet is investigated",
    created: Date.now(), expires: Date.now() + 600_000,
    writes: [
      { action: "fleet:off", new: "off", old: "follow", path: "fleet/autoupgrade", revision: 3 },
      { action: "org_policy:replace", new: 600, old: 3600, path: "catalogue/client-a/policy/default_seconds", revision: 2 },
    ],
  };
}

describe("Approvals: tree cards", () => {
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const me = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, me.id);
  m.store.buckets.enableAll(me.id);
  const t = m.store.tree;
  const first = readRequest();
  t.view.pending.push(first);
  let root: HTMLElement;
  const poke = () => void (win.document as unknown as Document).dispatchEvent(new win.Event("visibilitychange") as unknown as Event);
  const polled = async (n = 5) => {
    for (let i = 0; i < n; i++) {
      poke();
      await new Promise((r) => setTimeout(r, 60));
    }
  };
  const waitingIds = () => [...root.querySelectorAll<HTMLElement>("#sec-pending .list > [data-queue]")].map((e) => e.dataset["id"] ?? "");
  const cardOf = (id: string) => root.querySelector<HTMLElement>(`#sec-pending [data-queue="tree"][data-id="${id}"]`);
  const act = (el: ParentNode, a: string) => el.querySelector<HTMLButtonElement>(`button[data-act="${a}"]`)!;
  const tabCount = () => root.querySelector('.tab[data-tab="approvals"] .tab-count')!.textContent;
  const choose = (card: HTMLElement, which: "ttl" | "standing", value: number) => {
    const sel = card.querySelector<HTMLSelectElement>(`select[data-choice="${which}"]`)!;
    sel.value = String(value);
    sel.dispatchEvent(new win.Event("change") as unknown as Event);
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
    await until(() => !!root.querySelector('#sec-pending [data-queue="tree"]'));
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("the kind is registered generically: loaded from its route, counted, with its own busy check", async () => {
    expect(QUEUE_KINDS.some((k) => k.q === "tree")).toBe(true);
    expect(kindBusy("tree")).toContain(".tree-card-review");
    const views = await loadKinds(api, { catalogue_enabled: true } as never);
    const deps = { api, auth: me, changed: () => {}, signedOut: () => {} };
    const workloads = m.store.workloads.view;
    const wl = workloads.grants.filter((g) => g.status === "pending").length + workloads.principals.filter((p) => p.status === "pending").length;
    expect(kindWaiting(views, deps)).toBe(wl + t.view.pending.length);
  });

  test("a read request: one card in the list, counted on the tab, with the panel's facts and choices", async () => {
    const card = cardOf(first.id)!;
    expect(card).not.toBeNull();
    expect(card.dataset["treeRead"]).toBe(first.id);
    const text = card.textContent!;
    for (const want of ["Read aqmas data", "builder-3", "Ref " + first.ref, "fleet/hosts", "everything below it", "never secrets", "30 min", "unverified", "find out why", "Expires in"]) {
      expect(text).toContain(want);
    }
    expect([...card.querySelectorAll<HTMLOptionElement>('select[data-choice="ttl"] option')].map((o) => o.value)).toEqual(["1800", "900", "300"]);
    expect([...card.querySelectorAll<HTMLOptionElement>('select[data-choice="standing"] option')].map((o) => o.value)).toEqual(["0", "3600", "14400", "28800", "86400"]);
    expect(root.querySelector("#sec-pending .count")!.textContent).toBe(tabCount());
    // Never in the batch panel.
    expect(root.querySelector(`#sec-seal [data-id="${first.id}"]`)).toBeNull();
  });

  test("the owner's choice survives a redraw and is exactly what the passkey signs", async () => {
    let card = cardOf(first.id)!;
    choose(card, "ttl", 900);
    choose(card, "standing", 3600);
    // The record changes under the card (the broker's view moved): the card is drawn again.
    first.reason = "find out why the macOS hosts do not upgrade (again)";
    await polled();
    await until(() => !card.isConnected && !!cardOf(first.id));
    card = cardOf(first.id)!;
    expect(card.textContent).toContain("(again)");
    expect(card.querySelector<HTMLSelectElement>('select[data-choice="ttl"]')!.value).toBe("900");
    expect(card.querySelector<HTMLSelectElement>('select[data-choice="standing"]')!.value).toBe("3600");
    const gets = me.gets.length;
    act(card, "approve").click();
    await until(() => !!card.querySelector(".tree-card-review > .actions"));
    expect(card.querySelector(".tree-card-review")!.textContent).toContain("Exactly what the passkey signs");
    expect(me.gets.length).toBe(gets);
    const challenge = f.log.filter((x: { url: string }) => x.url.endsWith("/api/ui/tree/challenge")).at(-1)!;
    expect(challenge.body).toEqual({ action: "read-approve", id: first.id, ttl_seconds: 900, standing_seconds: 3600 });
    // Mid-review: a new request still shows, and this card stays as it is.
    const other = m.store.spawnRequest({});
    await polled();
    await until(() => waitingIds().includes(other.id));
    expect(card.isConnected).toBe(true);
    expect(cardOf(first.id)).toBe(card);
    act(card, "confirm").click();
    await until(() => !card.isConnected);
    expect(me.gets.length).toBe(gets + 1);
    const applied = m.store.applied.at(-1)!;
    expect(applied.object).toBe("tree");
    expect(applied.action).toBe("read-approve");
    expect(JSON.parse(String(applied.canonical["params"]))).toMatchObject({ ttl_seconds: 900, standing_seconds: 3600 });
    const live = t.view.live.find((x) => x.id === first.id)!;
    expect(live.grant_seconds).toBe(900);
    expect(cardOf(first.id)).toBeNull();
  });

  test("a shorter grant drops a rule that would end first; a refusal signs no rule", async () => {
    const r = readRequest();
    r.ttl_seconds = 7200;
    t.view.pending.push(r);
    await polled();
    await until(() => !!cardOf(r.id));
    let card = cardOf(r.id)!;
    choose(card, "standing", 14400);
    choose(card, "ttl", 3600);
    expect(card.querySelector<HTMLSelectElement>('select[data-choice="standing"]')!.value).toBe("14400");
    choose(card, "standing", 3600);
    choose(card, "ttl", 7200);
    expect(card.querySelector<HTMLSelectElement>('select[data-choice="standing"]')!.value).toBe("0");
    card = cardOf(r.id)!;
    act(card, "deny").click();
    await until(() => !!card.querySelector(".tree-card-review > .actions"));
    const box = card.querySelector<HTMLTextAreaElement>(".tree-card-review textarea[data-reason]")!;
    box.value = "not now";
    act(card, "confirm").click();
    await until(() => !card.isConnected);
    expect(m.store.applied.at(-1)!.action).toBe("read-deny");
    expect(JSON.parse(String(m.store.applied.at(-1)!.canonical["params"]))).toMatchObject({ ttl_seconds: 7200, standing_seconds: 0 });
    const decide = f.log.filter((x: { url: string }) => x.url.endsWith("/api/ui/tree/decide")).at(-1)!;
    expect((decide.body as { note?: string }).note).toBe("not now");
  });

  test("a write batch: old → new for every change and what applying it does; one tap applies it", async () => {
    const w = writeRequest();
    t.view.pending.push(w);
    await polled();
    await until(() => !!cardOf(w.id));
    const card = cardOf(w.id)!;
    expect(card.dataset["treeWrite"]).toBe(w.id);
    expect(card.classList.contains("high")).toBe(true);
    const rows = Object.fromEntries([...card.querySelectorAll<HTMLElement>("tr[data-path]")].map((tr) => [tr.dataset["path"], [...tr.querySelectorAll("td")].slice(1).map((td) => td.textContent)]));
    expect(rows["fleet/autoupgrade"]).toEqual(['"follow"', '"off"']);
    expect(rows["catalogue/client-a/policy/default_seconds"]).toEqual(["3600", "600"]);
    expect(card.textContent).toContain("Turns automatic fleet CLI upgrades off");
    expect(card.textContent).toContain("ENDS ITS LIVE GRANTS");
    expect(card.querySelector("select")).toBeNull();
    expect(root.querySelector("#sec-pending .count")!.textContent).toBe(tabCount());
    act(card, "approve").click();
    await until(() => !!card.querySelector(".tree-card-review > .actions"));
    expect(card.querySelector(".tree-card-review")!.textContent).toContain("all or none");
    expect(act(card.querySelector(".tree-card-review")!, "confirm").textContent).toBe("Apply with passkey");
    act(card, "confirm").click();
    await until(() => !card.isConnected);
    expect(m.store.applied.at(-1)!.action).toBe("write-approve");
    expect(t.view.pending.some((x) => x.id === w.id)).toBe(false);
  });

  test("the rest of Stage 1: revocations, limits, bounds, windows, Close all and creations, each with what it does", async () => {
    const w = writeRequest();
    w.writes = [
      { action: "grant:revoke", new: true, old: false, path: "approvals/grants/01JDDDDDDDDDDDDDDDDDDDDDDD/revoked", revision: 0 },
      { action: "vault:standing-cap", new: 600, old: 3600, path: "catalogue/client-a/services/paas/staging/standing_cap_seconds", revision: 4 },
      { action: "vault:github-bounds", new: false, old: true, path: "catalogue/client-a/services/paas/gh/bounds/caps/admin", revision: 1 },
      { action: "window-policy:replace", new: false, old: true, path: "catalogue/client-a/windows/enabled", revision: 2 },
      { action: "seal-control:close-all", new: true, old: false, path: "seal/buckets/close-all", revision: 0 },
      { action: "credential_set:create", new: "invoices", old: null, path: "catalogue/client-a/services/billing/invoices/title", revision: 1 },
    ];
    t.view.pending.push(w);
    await polled();
    await until(() => !!cardOf(w.id));
    const card = cardOf(w.id)!;
    const rows = Object.fromEntries([...card.querySelectorAll<HTMLElement>("tr[data-path]")].map((tr) => [tr.dataset["path"], [...tr.querySelectorAll("td")].slice(1).map((td) => td.textContent)]));
    expect(rows["catalogue/client-a/services/billing/invoices/title"]).toEqual(["nothing yet", '"invoices"']);
    expect(rows["seal/buckets/close-all"]).toEqual(["false", "true"]);
    for (const words of ["Revokes the host's grant now", "Lowers the item's longest", "ENDS THE ITEM'S GRANTS", "approval window settings", "CLOSES EVERY OPEN BUCKET", "Creates an empty env set"]) {
      expect(card.textContent).toContain(words);
    }
    act(card, "approve").click();
    await until(() => !!card.querySelector(".tree-card-review > .actions"));
    expect(card.querySelector(".tree-card-review")!.textContent).toContain("null → \"invoices\" (revision 1, credential_set:create)");
    act(card, "confirm").click();
    await until(() => !card.isConnected);
    expect(m.store.applied.at(-1)!.action).toBe("write-approve");
  });

  test("a challenge for anything but the card's record is not signed, and the error holds nothing", async () => {
    const w = writeRequest();
    t.view.pending.push(w);
    await polled();
    await until(() => !!cardOf(w.id));
    const card = cardOf(w.id)!;
    // The broker's record changes under the card (as a server that offers something else).
    w.writes![0]!.new = "follow";
    const gets = me.gets.length;
    act(card, "approve").click();
    await until(() => !!card.querySelector(".tree-card-review > p.error"));
    expect(card.querySelector(".tree-card-review")!.textContent).toContain("Not signing");
    expect(card.querySelector(".tree-card-review > .actions")).toBeNull();
    expect(me.gets.length).toBe(gets);
    // Not held: drawn again with what the broker now says.
    await polled();
    await until(() => !card.isConnected && !!cardOf(w.id));
    t.view.pending = t.view.pending.filter((x) => x.id !== w.id);
  });

  test("decided elsewhere (the Hosts page, another browser): the card goes, review or not", async () => {
    const r = readRequest();
    t.view.pending.push(r);
    await polled();
    await until(() => !!cardOf(r.id));
    const card = cardOf(r.id)!;
    act(card, "approve").click();
    await until(() => !!card.querySelector(".tree-card-review > .actions"));
    t.view.pending = t.view.pending.filter((x) => x.id !== r.id);
    await polled();
    await until(() => !card.isConnected);
    expect(cardOf(r.id)).toBeNull();
    expect(root.querySelector("#sec-pending .count")!.textContent).toBe(tabCount());
  });

  test("a notification's link (#r=ID) finds the card on Approvals", async () => {
    const r = readRequest();
    t.view.pending.push(r);
    await polled();
    await until(() => !!cardOf(r.id));
    win.location.hash = `#r=${r.id}`;
    await until(() => cardOf(r.id)?.classList.contains("focus") === true);
  });
});
