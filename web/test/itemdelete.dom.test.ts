// A host's request to delete a whole item, in happy-dom against the mock: the red card (the
// item, what ends, who used it lately, the agent's unverified reason), approval moving the item
// to the bin with the exact item signed, a denial with a reason that changes nothing, and a
// request about an item that changed since, which cannot be approved.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth } from "./helpers";
import type { VaultHost } from "../src/vaultPage";
import type { VaultState } from "../src/vault";
import type { SealView } from "../src/sealPanel";

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out: " + [...(win.document as unknown as Document).querySelectorAll(".error, [role=status]")].map((e) => e.textContent).join(" | "));
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("deletion requests in a DOM", () => {
  const api = createApi({ base: m.url, fetch: jarFetch() });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  let state: VaultState;
  let seal: SealView;
  let host: VaultHost;
  let loads = 0;
  let asked = 0;
  const settled = () => until(() => loads === asked);
  const reload = async () => {
    state = await api.vaultState!();
    seal = await api.sealStatus!();
    loads++;
  };
  const refresh = () => (asked++, reload());
  const body = () => win.document.body as unknown as HTMLElement;
  const click = (root: ParentNode, text: string) => {
    const b = [...root.querySelectorAll("button")].find((x) => x.textContent === text);
    if (!b) throw new Error("no button " + text + " among " + [...root.querySelectorAll("button")].map((x) => x.textContent).join(" | "));
    b.click();
  };
  const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
  /** The deletion cards of the state as it is now, in a box of their own. */
  const cards = async () => {
    const { itemDeleteItems } = await import("../src/itemDelete");
    const box = win.document.createElement("div") as unknown as HTMLElement;
    body().append(box);
    box.append(...itemDeleteItems(host, seal, state).map((x) => x.card()));
    return box;
  };

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    await completeLogin(api, auth, await prepareLogin(api));
    host = { api, auth, changed: () => void refresh(), propose: () => {} };
    await refresh();
  });
  afterAll(async () => {
    await settled();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("the card: the item, what ends, who used it, the reason; approved, the item goes to the bin", async () => {
    const path = "client-a/paas/production";
    const until1 = Date.now() + 3_600_000;
    const id = m.store.vault.dels.add(path, { reason: "a duplicate of client-a/paas/staging", uses: [{ what: "env", kind: "rule", host: "build-1", until: until1 }], recent: [{ host: "build-1", at: Date.now() - 60_000 }], pending: 1 });
    await refresh();
    await settled();
    const req = state.item_deletions!.find((x) => x.id === id)!;
    const set = state.sets.find((s) => s.set_id === req.set_id)!;
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(card.classList.contains("high")).toBe(true);
    expect(card.querySelector(".card-top .kind")!.textContent).toBe("Delete item");
    expect(card.querySelector(".card-top .risk")!.textContent).toBe("Deletes an item");
    expect(card.querySelector(".card-top .card-from")!.textContent).toContain("build-1");
    expect(card.querySelector(".item-delete-what")!.textContent).toBe(`Delete the env set ${path}. Nothing has changed yet.`);
    for (const w of ["Production env", set.set_id, "Revision"]) expect(card.querySelector(".facts")!.textContent).toContain(w);
    expect(card.querySelector(".item-delete-uses")!.textContent).toContain("build-1: env values “don't ask again” rule");
    expect(card.querySelector(".item-delete-uses")!.textContent).toContain("1 request(s) about it that wait for you expire");
    expect(card.querySelector(".item-delete-recent")!.textContent).toContain("build-1");
    expect(card.querySelector(".agent")!.textContent).toContain("unverified");
    expect(card.querySelector(".agent .reason")!.textContent).toBe("a duplicate of client-a/paas/staging");
    expect(card.querySelector(".error")).toBeNull();

    const taps = auth.gets.length;
    click(card, "Delete…");
    await until(() => !!card.querySelector(".vault-confirm .confirm"));
    const confirm = card.querySelector<HTMLElement>(".vault-confirm")!;
    expect(confirm.textContent).toContain(`DELETE the env set ${path} (“Production env”, revision ${set.revision}), as build-1`);
    const signed = confirm.querySelector("details.signed pre")!.textContent!;
    for (const w of ['"action":"item-delete-approve"', `\\"set_id\\":\\"${set.set_id}\\"`, `\\"revision\\":${set.revision}`, `\\"request_id\\":\\"${id}\\"`, '\\"bin_seconds\\":604800']) expect(signed).toContain(w);
    confirm.querySelector<HTMLButtonElement>(".confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && (card.querySelector(".item-delete-result")?.textContent ?? "").startsWith("Deleted"));
    expect(card.querySelector(".item-delete-result")!.textContent).toContain(`Deleted ${path}: ended 0 grant(s)`);
    expect(card.querySelector(".item-delete-result")!.textContent).toContain("Restorable from Vault → Deleted until");
    await settled();
    expect(state.sets.some((s) => pathOf(s) === path)).toBe(false);
    expect((state.deleted ?? []).some((d) => d.set_id === set.set_id)).toBe(true);
    expect((state.item_deletions ?? []).some((x) => x.id === id)).toBe(false);
    expect(m.store.vault.dels.requests.find((x) => x.id === id)!.status).toBe("deleted");
    box.remove();
  });

  test("denied with a reason: nothing changes", async () => {
    const path = "club/website/deploy";
    const id = m.store.vault.dels.add(path);
    await refresh();
    await settled();
    const before = state.sets.find((s) => pathOf(s) === path)!;
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    const taps = auth.gets.length;
    click(card, "Deny…");
    await until(() => !!card.querySelector(".vault-confirm textarea[data-reason]"));
    expect(card.querySelector(".vault-confirm")!.textContent).toContain(`Deny build-1`);
    expect(card.querySelector(".vault-confirm details.signed pre")!.textContent).toContain('"action":"item-delete-deny"');
    card.querySelector<HTMLTextAreaElement>(".vault-confirm textarea[data-reason]")!.value = "The site still uses it.";
    card.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && (card.querySelector(".item-delete-result")?.textContent ?? "").includes("nothing was deleted"));
    await settled();
    expect(m.store.vault.dels.requests.find((x) => x.id === id)).toMatchObject({ status: "denied", owner_note: "The site still uses it." });
    expect(state.sets.find((s) => pathOf(s) === path)).toMatchObject({ set_id: before.set_id, revision: before.revision });
    box.remove();
  });

  test("the owner's own Delete ends a waiting request about the item: no card is left", async () => {
    const path = "club/website/deploy";
    const id = m.store.vault.dels.add(path);
    await refresh();
    await settled();
    expect(state.item_deletions!.some((x) => x.id === id)).toBe(true);
    const { vaultDelete } = await import("../src/vault");
    const s = state.sets.find((x) => pathOf(x) === path)!;
    await (await vaultDelete(api, seal, s, location.hostname)).tap(auth);
    await refresh();
    await settled();
    expect(m.store.vault.dels.requests.find((x) => x.id === id)!.status).toBe("expired");
    expect((state.item_deletions ?? []).some((x) => x.id === id)).toBe(false);
  });

  test("an item that changed since the host asked: shown, and approval refused before a tap", async () => {
    const path = "client-a/paas/staging";
    const id = m.store.vault.dels.add(path);
    m.store.vault.sets.find((s) => pathOf(s) === path)!.revision++;
    await refresh();
    await settled();
    const req = state.item_deletions!.find((x) => x.id === id)!;
    expect(req.stale).toBeTruthy();
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(card.querySelector(".error")!.textContent).toContain("Not as asked");
    const del = [...card.querySelectorAll("button")].find((b) => b.textContent === "Delete…")!;
    expect(del.disabled).toBe(true);
    const { itemDeleteRecord } = await import("../src/itemDelete");
    const set = state.sets.find((s) => pathOf(s) === path)!;
    expect(() => itemDeleteRecord(set, req, "item-delete-approve")).toThrow(/Not as asked/);
    expect(() => itemDeleteRecord(set, { ...req, stale: undefined }, "item-delete-approve")).toThrow(/revision/);
    box.remove();
  });
});
