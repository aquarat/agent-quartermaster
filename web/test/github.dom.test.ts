// GitHub items in happy-dom against the mock: Add item → GitHub (paste, check, bounds, tap),
// the item's page, and the approval cards (high risk, the write warning, narrowing, "don't ask
// again" only where allowed, revoke).
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth } from "./helpers";
import type { VaultHost } from "../src/vaultPage";
import type { VaultView as Page } from "../src/vaultView";
import type { Catalogue } from "../src/catalogue";
import type { VaultState } from "../src/vault";
import type { SealView } from "../src/sealPanel";

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];
const PATH = "client-a/paas/github";

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out: " + [...(win.document as unknown as Document).querySelectorAll(".error, [role=status]")].map((e) => e.textContent).join(" | "));
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("GitHub in a DOM", () => {
  const api = createApi({ base: m.url, fetch: jarFetch() });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  let page: Page;
  let state: VaultState;
  let seal: SealView;
  let host: VaultHost;
  let catalogue: Catalogue | null = null;
  let sel: string | undefined;
  let loads = 0;
  let asked = 0;
  const settled = () => until(() => loads === asked);
  const refresh = () => (asked++, reload());
  const body = () => win.document.body as unknown as HTMLElement;
  const click = (root: ParentNode, text: string) => {
    const b = [...root.querySelectorAll("button")].find((x) => x.textContent === text);
    if (!b) throw new Error("no button " + text + " among " + [...root.querySelectorAll("button")].map((x) => x.textContent).join(" | "));
    b.click();
  };
  const fire = (el: Element, ev: string) => el.dispatchEvent(new win.Event(ev) as unknown as Event);
  const reload = async () => {
    state = await api.vaultState!();
    seal = await api.sealStatus!();
    catalogue = (await api.catalogue!()) ?? null;
    page.update(state, seal, catalogue, sel);
    loads++;
  };
  const setOf = (path: string) => state.sets.find((s) => `${s.org_slug}/${s.service_slug}/${s.set_slug}` === path);
  const select = (path: string | undefined) => {
    sel = path === undefined || path === "new" ? path : setOf(path)!.set_id;
    page.update(state, seal, catalogue, sel);
  };
  const setIn = (root: ParentNode, id: string, value: string, ev = "input") => {
    const el = root.querySelector<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(id)!;
    el.value = value;
    fire(el, ev);
  };

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    await completeLogin(api, auth, await prepareLogin(api));
    host = { api, auth, changed: () => void refresh(), propose: () => {} };
    page = new (await import("../src/vaultView")).VaultView(host);
    body().append(page.el);
    seal = await api.sealStatus!();
    await refresh();
  });
  afterAll(async () => {
    await settled();
    page.clearSecrets();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("Add item → GitHub: paste, check with GitHub, bounds, one tap", async () => {
    select("new");
    const form = page.el.querySelector<HTMLElement>(".vault-add-form")!;
    const org = form.querySelector<HTMLSelectElement>("#add-org")!;
    org.value = state.organisations.find((o) => o.slug === "client-a")!.id;
    fire(org, "change");
    const radio = form.querySelector<HTMLInputElement>("#add-type-github")!;
    radio.checked = true;
    fire(radio, "change");
    const f = form.querySelector<HTMLElement>(".vault-new-github")!;
    expect(f.textContent).toContain("New GitHub item in Client A › PaaS");
    expect(f.textContent).toContain("not workflow");
    expect(f.querySelector<HTMLInputElement>("#gh-main")!.type).toBe("password");
    setIn(f, "#gh-title", "GitHub");
    expect(f.querySelector<HTMLInputElement>("#gh-slug")!.value).toBe("github");
    setIn(f, "#gh-main", "ghp_domMainToken1234");
    click(f, "Check with GitHub");
    await until(() => !!f.querySelector(".gh-bounds"));
    // The token is out of the field as soon as it was sealed.
    expect(f.querySelector<HTMLInputElement>("#gh-main")!.value).toBe("");
    expect(f.querySelector(".gh-checked")!.textContent).toContain("octo-owner");
    // Without a workflow-capable token, workflows cannot be offered.
    expect(f.querySelector<HTMLInputElement>("#ghn-cap-workflows")!.disabled).toBe(true);
    expect(f.querySelector<HTMLInputElement>("#ghn-cap-approve")!.checked).toBe(true);
    expect(f.querySelector<HTMLTextAreaElement>("#ghn-repos")!.value).toBe("*/*");
    setIn(f, "#ghn-standing", "21600", "change");
    const taps = auth.gets.length;
    click(f, "Review…");
    await until(() => !!f.querySelector(".vault-confirm .confirm"));
    expect(f.querySelector(".vault-confirm")!.textContent).toContain("acts as octo-owner");
    f.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && !!setOf(PATH));
    await settled();
    expect(setOf(PATH)!.bounds!.standing_cap_seconds).toBe(21600);
  });

  test("the item's page: who it acts as, the tokens, the bounds; no reveal", async () => {
    select(PATH);
    const main = page.el.querySelector<HTMLElement>(".vault-github")!;
    expect(main.textContent).toContain("Acts as");
    expect(main.textContent).toContain("octo-owner");
    expect(main.textContent).toContain(setOf(PATH)!.main!.digest);
    expect(main.textContent).toContain("repositories */*");
    expect(main.textContent).not.toContain("Reveal");
    expect(page.el.querySelector(".vault-delete")).not.toBeNull();
  });

  test("a high-risk request: red card, no don't ask again; narrowing removes the risk", async () => {
    const id = m.store.vault.addGithubRequest(PATH, { repositories: ["acme-dev/docs", "acme-dev/web"], level: "write", caps: ["approve", "gists"] });
    await refresh();
    const { githubCards } = await import("../src/githubPage");
    const box = win.document.createElement("div") as unknown as HTMLElement;
    body().append(box);
    box.append(...githubCards(host, seal, state));
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(card.classList.contains("high")).toBe(true);
    expect(card.querySelector(".root-band")!.textContent).toBe("HIGH RISK");
    expect(card.textContent).toContain("Pushes start workflows");
    expect(card.textContent).toContain("acts as you".replace("acts", "Acts"));
    expect([...card.querySelectorAll(".gh-repo")].map((x) => x.textContent)).toEqual(["acme-dev/docs", "acme-dev/web"]);
    expect(card.querySelector(".gh-cap.high")!.textContent).toContain("approve pull requests as you");
    const st = card.querySelector<HTMLSelectElement>(`#ghq-s-${id}`)!;
    expect(st.disabled).toBe(true);
    expect(st.value).toBe("0");
    // Untick approve and docs, lower to read: no longer high risk, don't ask again offered up to the limit.
    const box2 = (sel2: string) => card.querySelector<HTMLInputElement>(sel2)!;
    box2(`[id="ghq-c-${id}-approve"]`).checked = false;
    fire(box2(`[id="ghq-c-${id}-approve"]`), "change");
    box2(`[id="ghq-r-${id}-acme-dev/docs"]`).checked = false;
    fire(box2(`[id="ghq-r-${id}-acme-dev/docs"]`), "change");
    setIn(card, `#ghq-l-${id}`, "read", "change");
    expect(st.disabled).toBe(false);
    expect([...st.options].map((o) => o.value)).toEqual(["0", "3600", "21600"]);
    expect(st.value).toBe("0"); // nothing preselected
    setIn(card, `#ghq-s-${id}`, "3600", "change");
    const taps = auth.gets.length;
    click(card, "Approve…");
    await until(() => !!card.querySelector(".vault-confirm .confirm"));
    const text = card.querySelector(".vault-confirm")!.textContent!;
    expect(text).toContain("acme-dev/web");
    expect(text).not.toContain("acme-dev/docs");
    expect(text).toContain("1 h");
    card.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1);
    await settled();
    await refresh();
    await settled();
    const r = state.github!.find((x) => x.id === id)!;
    expect(r).toMatchObject({ status: "approved", grant_repositories: ["acme-dev/web"], grant_level: "read", grant_caps: ["gists"] });
    // The live grant: counts, revoke and "stop don't ask again".
    box.replaceChildren(...githubCards(host, seal, state));
    const live = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(live.textContent).toContain("0 calls, 0 writes");
    expect([...live.querySelectorAll("button")].map((b) => b.textContent)).toEqual(["Revoke…", "Stop don't ask again…"]);
    box.remove();
  });
});
