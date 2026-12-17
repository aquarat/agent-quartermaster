// Linear in happy-dom against the mock: Vault → Add item → Linear (what it is, how to make the
// key, Linear's answer: who, the workspace, the teams; bounds; one tap), the item's page, and
// the Approvals cards: a grant request approved narrower, a high-risk request in red without
// "don't ask again", and a request denied with a reason.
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
const PATH = "client-a/paas/linear";

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out: " + [...(win.document as unknown as Document).querySelectorAll(".error, [role=status]")].map((e) => e.textContent).join(" | "));
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("Linear in a DOM", () => {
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
  const buttonOf = (root: ParentNode, text: string) => {
    const b = [...root.querySelectorAll("button")].find((x) => x.textContent === text);
    if (!b) throw new Error("no button " + text + " among " + [...root.querySelectorAll("button")].map((x) => x.textContent).join(" | "));
    return b;
  };
  const click = (root: ParentNode, text: string) => buttonOf(root, text).click();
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
    sel = path === undefined || path === "new" || path === "new-linear" ? path : setOf(path)!.set_id;
    page.update(state, seal, catalogue, sel);
  };
  const setIn = (root: ParentNode, id: string, value: string, ev = "input") => {
    const el = root.querySelector<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(id)!;
    el.value = value;
    fire(el, ev);
  };
  const shown = (f: HTMLElement) => [...f.querySelectorAll<HTMLElement>(".gh-step")].map((s) => !s.hidden);
  const cards = async () => {
    const { linearCards } = await import("../src/linearPage");
    const box = win.document.createElement("div") as unknown as HTMLElement;
    body().append(box);
    box.append(...linearCards(host, seal, state));
    return box;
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

  test("Add item → Linear: what it is, how to make the key, Linear's answer, bounds, one tap", async () => {
    select("new");
    const form = page.el.querySelector<HTMLElement>(".vault-add-form")!;
    const org = form.querySelector<HTMLSelectElement>("#add-org")!;
    org.value = state.organisations.find((o) => o.slug === "client-a")!.id;
    fire(org, "change");
    const radio = form.querySelector<HTMLInputElement>("#add-type-linear")!;
    expect(radio.closest("label")!.textContent).toContain("Linear");
    radio.checked = true;
    fire(radio, "change");
    const f = form.querySelector<HTMLElement>(".vault-new-linear")!;
    expect(f.textContent).toContain("Set up Linear in Client A › PaaS");
    expect(shown(f)).toEqual([true, false, false, false]);
    expect(f.textContent).toContain("Everything agents do acts as you");
    click(f, "Start");
    expect(shown(f)).toEqual([false, true, false, false]);
    expect(f.textContent).toContain("Settings → Account → Security & access");
    expect(f.textContent).toContain("never Admin");
    const check = buttonOf(f, "Check with Linear");
    expect(check.disabled).toBe(true);
    expect(f.querySelector<HTMLInputElement>("#lin-key")!.type).toBe("password");
    setIn(f, "#lin-key", "lin_oauth_0123456789");
    expect(check.disabled).toBe(true);
    expect(f.textContent).toContain("OAuth access token");
    setIn(f, "#lin-key", "lin_api_domKey123456");
    expect(check.disabled).toBe(false);
    check.click();
    await until(() => !!f.querySelector(".lin-bounds"));
    expect(shown(f)).toEqual([false, false, true, false]);
    // The key is out of the field as soon as it was sealed.
    expect(f.querySelector<HTMLInputElement>("#lin-key")!.value).toBe("");
    const report = f.querySelector(".lin-checked")!.textContent!;
    for (const w of ["Owner Example", "Example Co", "ENG", "Engineering", "OPS", "Operations", "Linear accepts the key"]) expect(report).toContain(w);
    click(f, "Continue: name and limits");
    expect(shown(f)).toEqual([false, false, false, true]);
    expect(f.querySelector<HTMLSelectElement>("#linn-levels")!.value).toBe("3");
    expect(f.querySelector<HTMLInputElement>("#linn-cap-delete")!.checked).toBe(true);
    expect(f.querySelector<HTMLInputElement>("#linn-cap-delete")!.closest("label")!.classList.contains("bad")).toBe(true);
    expect(f.querySelector<HTMLSelectElement>("#linn-standing")!.value).toBe("0");
    expect([...f.querySelector<HTMLSelectElement>("#linn-standing")!.options].map((o) => o.value)).toEqual(["0", "3600", "21600", "86400"]);
    expect(f.querySelector<HTMLInputElement>("#lin-title")!.value).toBe("Linear");
    expect(f.querySelector<HTMLInputElement>("#lin-slug")!.value).toBe("linear");
    setIn(f, "#linn-standing", "86400", "change");
    const taps = auth.gets.length;
    click(f, "Review…");
    await until(() => !!f.querySelector(".vault-confirm .confirm"));
    expect(f.querySelector(".vault-confirm")!.textContent).toContain("acts as you (Owner Example)");
    f.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && !!setOf(PATH));
    await settled();
    expect(setOf(PATH)!.linear).toMatchObject({ viewer_name: "Owner Example", workspace: "Example Co" });
    expect(setOf(PATH)!.linear!.bounds.standing_cap_seconds).toBe(86400);
  });

  test("the item's page: who, workspace, teams, Check again without a tap, team changes named, bounds", async () => {
    select(PATH);
    const view = () => page.el.querySelector<HTMLElement>(".vault-linear")!;
    const s = setOf(PATH)!;
    for (const w of ["Owner Example", "Example Co", "ENG", "Operations", s.linear!.digest, "aqmas linear --item " + PATH]) expect(view().textContent).toContain(w);
    expect(view().textContent).not.toContain("Reveal");
    const taps = auth.gets.length;
    click(view(), "Check again");
    await until(() => (view().querySelector(".lin-recheck")?.textContent ?? "").includes("Linear confirms"));
    await settled();
    expect(auth.gets.length).toBe(taps);
    // The key reaches other teams now: said, and Replace is offered to record them.
    m.store.vault.lin.recheck = { answer: { teams: [{ id: "t-eng", key: "ENG", name: "Engineering" }], problems: ["the teams the key reaches changed in Linear; no longer OPS"] } };
    click(view(), "Check again");
    await until(() => (view().querySelector(".lin-recheck")?.textContent ?? "").includes("other teams now"));
    await settled();
    expect([...view().querySelectorAll(".lin-recheck button")].map((b) => b.textContent)).toEqual(["Record the teams (Replace key)…"]);
    m.store.vault.lin.recheck = {};
    // Edit the bounds: read and comment only, one tap, the revision moves.
    const edit = view().querySelector<HTMLElement>(".lin-edit")!;
    setIn(edit, `#linb-${s.set_id}-levels`, "2", "change");
    const taps2 = auth.gets.length;
    click(edit, "Review bounds…");
    await until(() => !!view().querySelector(".vault-confirm .confirm"));
    expect(view().querySelector(".vault-confirm")!.textContent).toContain("levels read, comment;");
    view().querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps2 + 1 && setOf(PATH)!.revision === s.revision + 1);
    await settled();
    expect(setOf(PATH)!.linear!.bounds.levels).toEqual(["read", "comment"]);
    select(undefined);
  });

  test("a high-risk request: red, no don't-ask-again; approved narrower (no longer high risk), then revocable", async () => {
    const id = m.store.vault.lin.addRequest(PATH, { level: "comment", caps: ["delete", "files"] });
    await refresh();
    await settled();
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(card.classList.contains("high")).toBe(true);
    expect(card.querySelector(".card-top .kind")!.textContent).toBe("Linear request");
    expect(card.querySelector(".card-top .risk")!.textContent).toBe("High risk");
    expect(card.querySelector(".lin-acts")!.textContent).toContain("Calls act as you (Owner Example) in the Linear workspace Example Co");
    expect(card.querySelector(".lin-teams")!.textContent).toContain("ENG");
    expect(card.querySelector(".lin-level")!.textContent).toContain("write comments and reactions");
    expect(card.querySelector(".lin-mention-warn")!.textContent).toContain("a mention notifies its user");
    expect(card.querySelector(".lin-cap.high")!.textContent).toContain("archive, delete and restore");
    expect(card.querySelector(".lin-cap.high")!.classList.contains("bad")).toBe(true);
    expect(card.querySelector(".agent")!.textContent).toContain("unverified");
    const st = card.querySelector<HTMLSelectElement>(`#linq-s-${id}`)!;
    expect(st.disabled).toBe(true);
    // Untick delete and lower to read: no longer high risk; "don't ask again" up to the item's limit.
    const x = card.querySelector<HTMLInputElement>(`[id="linq-c-${id}-delete"]`)!;
    x.checked = false;
    fire(x, "change");
    setIn(card, `#linq-l-${id}`, "read", "change");
    expect(st.disabled).toBe(false);
    expect([...st.options].map((o) => o.value)).toEqual(["0", "3600", "21600", "86400"]);
    setIn(card, `#linq-s-${id}`, "3600", "change");
    const taps = auth.gets.length;
    click(card, "Approve…");
    await until(() => !!card.querySelector(".vault-confirm .confirm"));
    const text = card.querySelector(".vault-confirm")!.textContent!;
    expect(text).toContain("AS YOU (Owner Example)");
    expect(text).toContain("with files");
    expect(text).not.toContain("DELETE");
    expect(text).toContain("1 h");
    card.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1);
    await settled();
    await refresh();
    await settled();
    expect(state.linear!.find((r) => r.id === id)).toMatchObject({ status: "approved", grant_level: "read", grant_caps: ["files"] });
    box.replaceChildren(...(await cards()).children);
    const live = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(live.querySelector(".card-top .kind")!.textContent).toBe("Linear grant · don't ask again");
    expect(live.querySelector(".lin-host-usage")!.textContent).toBe("build-1 made 0 of at most 1,000 Linear calls (0 of 1,500,000 estimated points) in the last hour, all its grants together.");
    expect([...live.querySelectorAll("button")].map((b) => b.textContent)).toEqual(["Revoke…", "Stop don't ask again…"]);
    box.remove();
  });

  test("a request denied with a reason: the agent gets the reason, nothing is granted", async () => {
    const id = m.store.vault.lin.addRequest(PATH, { level: "read" });
    await refresh();
    await settled();
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(card.classList.contains("high")).toBe(false);
    expect(card.querySelector(".lin-mention-warn")).toBeNull();
    const taps = auth.gets.length;
    click(card, "Deny…");
    await until(() => !!card.querySelector(".vault-confirm textarea[data-reason]"));
    expect(card.querySelector(".vault-confirm")!.textContent).toContain("Deny build-1");
    card.querySelector<HTMLTextAreaElement>(".vault-confirm textarea[data-reason]")!.value = "Not on Linear today.";
    card.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && m.store.notes.at(-1)?.note === "Not on Linear today.");
    await settled();
    expect(m.store.vault.lin.requests.find((x) => x.id === id)).toMatchObject({ status: "denied", owner_note: "Not on Linear today." });
    box.remove();
  });

  test("a host at its hourly Linear cap asks again: the card says how much it called, in amber", async () => {
    const id = m.store.vault.lin.addRequest(PATH, { level: "read" });
    const r = m.store.vault.lin.requests.find((x) => x.id === id)!;
    r.host_usage = { calls: 1000, points: 42_000, calls_cap: 1000, points_cap: 1_500_000 };
    await refresh();
    await settled();
    const box = await cards();
    const line = box.querySelector<HTMLElement>(`[data-id="${id}"] .lin-host-usage`)!;
    expect(line.classList.contains("warn")).toBe(true);
    expect(line.textContent).toBe(
      "build-1 made 1,000 of at most 1,000 Linear calls (42,000 of 1,500,000 estimated points) in the last hour, all its grants together. It is at its hourly cap: its calls are refused until part of the hour has passed.",
    );
    r.status = "denied";
    box.remove();
  });

  test("a host within one call's largest estimate of its points cap is shown in amber", async () => {
    const id = m.store.vault.lin.addRequest(PATH, { level: "read" });
    const r = m.store.vault.lin.requests.find((x) => x.id === id)!;
    r.host_usage = { calls: 200, points: 1_495_000, calls_cap: 1000, points_cap: 1_500_000 };
    await refresh();
    await settled();
    const box = await cards();
    const line = box.querySelector<HTMLElement>(`[data-id="${id}"] .lin-host-usage`)!;
    expect(line.classList.contains("warn")).toBe(true);
    expect(line.textContent).toBe(
      "build-1 made 200 of at most 1,000 Linear calls (1,495,000 of 1,500,000 estimated points) in the last hour, all its grants together. It is near its hourly cap of points: calls that would pass it are refused until part of the hour has passed.",
    );
    r.status = "denied";
    box.remove();
  });
});
