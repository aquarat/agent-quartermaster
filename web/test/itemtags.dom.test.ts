// Project tags on Vault items in a DOM against the mock (decision 261215-160000-01): the item's
// Projects card adds and removes a tag with the session alone (no passkey), refuses a bad name
// before asking, and the Vault's search finds items by tag.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth, type Sent } from "./helpers";
import type { VaultHost } from "../src/vaultPage";
import type { VaultView as Page } from "../src/vaultView";
import type { Catalogue } from "../src/catalogue";
import type { VaultState } from "../src/vault";
import type { SealView } from "../src/sealPanel";

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
// Reloads the page starts after a change; teardown waits for them before the mock stops.
const bg: Promise<unknown>[] = [];
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("Project tags in a DOM", () => {
  const log: Sent[] = [];
  const api = createApi({ base: m.url, fetch: jarFetch(log) });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  let page: Page;
  let state: VaultState;
  let seal: SealView;
  let catalogue: Catalogue | null = null;
  let sel: string | undefined;
  let gets = 0;
  const reload = async () => {
    state = await api.vaultState!();
    seal = await api.sealStatus!();
    catalogue = (await api.catalogue!()) ?? null;
    page.update(state, seal, catalogue, sel);
  };

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    await completeLogin(api, auth, await prepareLogin(api));
    const real = auth.get.bind(auth);
    auth.get = (o) => (gets++, real(o));
    const host: VaultHost = { api, auth, changed: () => void bg.push(reload()) };
    page = new (await import("../src/vaultView")).VaultView(host);
    (win.document.body as unknown as HTMLElement).append(page.el);
    await reload();
  });
  afterAll(async () => {
    await Promise.allSettled(bg);
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("add and remove a project with the session only; a bad name is refused before asking", async () => {
    const item = state.descriptions!.find((d) => d.path === "personal/firmware/release-key")!;
    sel = item.set_id;
    page.update(state, seal, catalogue, sel);
    const card = () => page.el.querySelector<HTMLElement>(".item-tags")!;
    expect(card().textContent).toContain("No projects.");
    const input = card().querySelector<HTMLInputElement>("input.item-tag-input")!;
    const sent = log.length;
    input.value = "-bad";
    card().querySelector<HTMLButtonElement>('button[data-act="add-tag"]')!.click();
    expect(card().querySelector(".item-tags-status")!.textContent).toContain("starts with a letter or digit");
    expect(log.length).toBe(sent);
    input.value = "client-tickets";
    card().querySelector<HTMLButtonElement>('button[data-act="add-tag"]')!.click();
    await until(() => !!page.el.querySelector('.item-tags li[data-tag="client-tickets"]'));
    expect(state.tags![item.set_id]).toEqual(["client-tickets"]);
    const post = log.find((x) => x.url.endsWith("/api/ui/seal/vault/tags"));
    expect(post).toBeDefined();
    expect(post!.body).toEqual({ set_id: item.set_id, add: "client-tickets" });
    page.el.querySelector<HTMLButtonElement>('.item-tags li[data-tag="client-tickets"] button[data-act="remove-tag"]')!.click();
    await until(() => !page.el.querySelector(".item-tags li"));
    expect(state.tags![item.set_id]).toBeUndefined();
    expect(gets).toBe(0);
  });

  test("the search matches tags", async () => {
    const { buildItems, matchesQuery } = await import("../src/vaultItems");
    const item = state.descriptions!.find((d) => d.path === "personal/firmware/release-key")!;
    const items = buildItems({ ...state, tags: { [item.set_id]: ["harness-jobs"] } }, catalogue, seal);
    const it = items.find((x) => x.id === item.set_id)!;
    expect(matchesQuery(it, "harness-jobs")).toBe(true);
    expect(matchesQuery(items.find((x) => x.id !== item.set_id && x.type !== "ssh-ca")!, "harness-jobs")).toBe(false);
  });
});
