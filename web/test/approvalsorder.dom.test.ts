// The Approvals page's order (docs/decisions/261210-121203-01-approvals-order.md) in happy-dom
// against the mock: every waiting card in one list, oldest first, whatever its kind; drawn card
// by card, so a card in the middle of something holds only itself.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { ulidTime } from "../src/queue";
import { startMock } from "../mock/server";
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

describe("Approvals: one list, oldest first", () => {
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const me = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, me.id);
  m.store.buckets.enableAll(me.id);
  let root: HTMLElement;
  const poke = () => void (win.document as unknown as Document).dispatchEvent(new win.Event("visibilitychange") as unknown as Event);
  const polled = async (n = 5) => {
    for (let i = 0; i < n; i++) {
      poke();
      await new Promise((r) => setTimeout(r, 60));
    }
  };
  const waitingIds = () => [...root.querySelectorAll<HTMLElement>("#sec-pending .list > [data-queue]")].map((e) => e.dataset["id"] ?? "");
  const tabCount = () => root.querySelector('.tab[data-tab="approvals"] .tab-count')!.textContent;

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
    await until(() => !!root.querySelector("#sec-pending article") && !!root.querySelector("[data-target-proposal]"));
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("kinds mixed, oldest first; the list counts what the tab counts", async () => {
    // An access request, then an env release, then another access request.
    const a = m.store.spawnRequest({});
    await new Promise((r) => setTimeout(r, 5));
    const env = m.store.vault.addRelease("client-a/paas/staging", "process");
    await new Promise((r) => setTimeout(r, 5));
    const b = m.store.spawnRequest({});
    await polled();
    await until(() => [a.id, env, b.id].every((id) => waitingIds().includes(id)));
    const ids = waitingIds();
    expect(ids.indexOf(a.id)).toBeLessThan(ids.indexOf(env));
    expect(ids.indexOf(env)).toBeLessThan(ids.indexOf(b.id));
    const times = ids.map(ulidTime);
    const known = times.filter((t) => !Number.isNaN(t));
    expect(known).toEqual([...known].sort((x, y) => x - y));
    // Fixtures with fixed IDs that are not ULIDs and no other date (the mock's signing requests)
    // sort as newest: last.
    const last = ids.slice(ids.findIndex((id) => id.startsWith("01MOCKSIGNREQ")));
    expect(last.every((id) => id.startsWith("01MOCKSIGNREQ"))).toBe(true);
    expect(root.querySelector("#sec-pending .count")!.textContent).toBe(tabCount());
  });

  test("a new card leaves the others as they are (no redraw of cards that did not change)", async () => {
    const first = root.querySelector<HTMLElement>("#sec-pending .list > [data-queue]")!;
    const c = m.store.spawnRequest({});
    await polled();
    await until(() => waitingIds().includes(c.id));
    expect(root.querySelector<HTMLElement>("#sec-pending .list > [data-queue]")).toBe(first);
    expect(first.isConnected).toBe(true);
  });

  test("descriptions changed while a card is busy: the others are drawn again once, not at every poll", async () => {
    const all = () => [...root.querySelectorAll<HTMLElement>("#sec-pending .list > [data-queue]")];
    await until(() => all().length > 2);
    // One card is busy: its "what your passkey signs" is open (or any other busy state).
    const busy = all().find((c) => c.querySelector("details.ready-signed"))!;
    busy.querySelector<HTMLDetailsElement>("details.ready-signed")!.open = true;
    // A description changes: drawn on the cards, so they are built again.
    const set = m.store.vault.sets.find((x) => x.set_slug === "staging")!;
    m.store.vault.describes.set(set.set_id, { text: "changed", url: "", facts: [], revision: 99, host: "", edited: false, accepted_at: Date.now() });
    const before = all().filter((c) => c !== busy);
    await polled();
    const once = all().filter((c) => c !== busy);
    expect(once.some((c, i) => c !== before[i])).toBe(true);
    // Later polls leave them alone while the busy card stays busy.
    await polled();
    const later = all().filter((c) => c !== busy);
    expect(later.every((c, i) => c === once[i])).toBe(true);
    expect(busy.isConnected).toBe(true);
    // Free again: the busy card is drawn once more, with the new descriptions.
    busy.querySelector<HTMLDetailsElement>("details.ready-signed")!.open = false;
    await polled();
    await until(() => !busy.isConnected);
  });

  test("the sheet's choices are a group of their own: opening it never unchecks the card's", async () => {
    const mod = await import("../src/app");
    const p = (await api.state()).pending!.find((x) => x.kind === "ssh" && mod.oneClick(x))!;
    const onCard = mod.approveChoices(p, "card"), inSheet = mod.approveChoices(p, "sheet");
    const names = (el: HTMLElement | null) => new Set([...(el?.querySelectorAll("input") ?? [])].map((i) => (i as HTMLInputElement).name));
    for (const n of names(onCard.el)) expect(names(inSheet.el).has(n)).toBe(false);
  });

  test("a card mid-review holds only itself: new requests still show, and it goes once decided", async () => {
    const card = root.querySelector<HTMLElement>("[data-target-proposal]")!.closest<HTMLElement>("[data-queue]")!;
    [...card.querySelectorAll("button")].find((b) => /Deny/.test(b.textContent ?? ""))!.click();
    await until(() => !!card.querySelector(".target-review > .actions"));
    const item = m.store.spawnRequest({});
    await polled();
    await until(() => waitingIds().includes(item.id));
    expect(card.isConnected).toBe(true);
    expect(root.querySelector("#sec-pending .count")!.textContent).toBe(tabCount());
    // Cancel closes the preview; the card is then drawn afresh when its proposal changes.
    [...card.querySelectorAll<HTMLButtonElement>(".target-review button")].find((b) => b.textContent === "Cancel")!.click();
    expect(card.querySelector(".target-review")!.children.length).toBe(0);
    const prop = m.store.targets.proposals[0]!;
    m.store.targets.proposals = [{ ...prop, reason: "a changed reason" }];
    await polled();
    await until(() => !card.isConnected && !!root.querySelector(`[data-target-proposal="${prop.id}"]`));
    m.store.targets.proposals = [prop];
    await polled();
    const again = root.querySelector<HTMLElement>(`[data-target-proposal="${prop.id}"]`)!.closest<HTMLElement>("[data-queue]")!;
    [...again.querySelectorAll("button")].find((b) => /Deny/.test(b.textContent ?? ""))!.click();
    await until(() => !!again.querySelector(".target-review > .actions"));
    // Decided elsewhere (gone from the broker's list): the card goes, review or not.
    m.store.targets.proposals = [];
    await polled();
    await until(() => !again.isConnected);
  });
});
