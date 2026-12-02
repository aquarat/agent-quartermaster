// GitHub items in happy-dom against the mock: the guided setup (why, GitHub's prefilled page,
// paste, GitHub's answer in plain words, bounds, tap), the item's status panel and "Check
// again", the guided Replace with its reminder, the pointers to the setup, and the approval
// cards (high risk, the write warning, narrowing, "don't ask again" only where allowed, revoke).
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { RECOMMENDED_SCOPES } from "../src/ghscopes";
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
    sel = path === undefined || path === "new" || path === "new-github" ? path : setOf(path)!.set_id;
    page.update(state, seal, catalogue, sel);
  };
  const setIn = (root: ParentNode, id: string, value: string, ev = "input") => {
    const el = root.querySelector<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(id)!;
    el.value = value;
    fire(el, ev);
  };
  const shown = (f: HTMLElement) => [...f.querySelectorAll<HTMLElement>(".gh-step")].map((s) => !s.hidden);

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

  test("no GitHub item yet: the Vault points to the guided setup, which #/vault/new-github opens", async () => {
    select(undefined);
    const pointer = page.el.querySelector<HTMLElement>(".gh-setup-pointer a")!;
    expect(pointer.getAttribute("href")).toBe("#/vault/new-github");
    select("new-github");
    expect(page.el.querySelector(".vault-title h3")!.textContent).toBe("Set up GitHub");
    expect(page.el.querySelector<HTMLInputElement>("#add-type-github")!.checked).toBe(true);
    expect(page.el.querySelector(".vault-new-github")).not.toBeNull();
    select(undefined);
  });

  test("the guided setup: why, GitHub's prefilled page, paste, GitHub's answer in plain words, bounds, one tap", async () => {
    select("new");
    const form = page.el.querySelector<HTMLElement>(".vault-add-form")!;
    const org = form.querySelector<HTMLSelectElement>("#add-org")!;
    org.value = state.organisations.find((o) => o.slug === "client-a")!.id;
    fire(org, "change");
    const radio = form.querySelector<HTMLInputElement>("#add-type-github")!;
    radio.checked = true;
    fire(radio, "change");
    const f = form.querySelector<HTMLElement>(".vault-new-github")!;
    expect(f.textContent).toContain("Set up GitHub in Client A › PaaS");
    expect(shown(f)).toEqual([true, false, false, false, false]);
    expect(f.textContent).toContain("Why a classic token");
    click(f, "Start");
    expect(shown(f)).toEqual([false, true, false, false, false]);
    // GitHub's new-token page with the recommended scopes (never workflow) and a note naming the place.
    const [mainLink, wfLink] = [...f.querySelectorAll<HTMLAnchorElement>("a.gh-link")];
    const u = new URL(mainLink!.href);
    expect(u.origin + u.pathname).toBe("https://github.com/settings/tokens/new");
    expect(u.searchParams.get("scopes")!.split(",")).toEqual([...RECOMMENDED_SCOPES]);
    expect(u.searchParams.get("description")).toStartWith("aqmas main token (client-a/paas), ");
    expect(mainLink!.target).toBe("_blank");
    expect(mainLink!.rel).toContain("noopener");
    expect(new URL(wfLink!.href).searchParams.get("scopes")!.split(",")).toEqual([...RECOMMENDED_SCOPES, "workflow"]);
    expect(f.textContent).toContain("Do not tick workflow.");
    expect(f.textContent).toContain("Expiration: 90 days.");
    expect(f.querySelector<HTMLInputElement>("#gh-main")!.type).toBe("password");
    // A fine-grained token is refused before anything is sent.
    const next = buttonOf(f, "Next: workflow token");
    expect(next.disabled).toBe(true);
    setIn(f, "#gh-main", "github_pat_11ABCDEFG0123456789");
    expect(next.disabled).toBe(true);
    expect(f.querySelector(".gh-shape")!.textContent).toContain("fine-grained");
    setIn(f, "#gh-main", "ghp_domMainToken1234");
    expect(next.disabled).toBe(false);
    next.click();
    expect(shown(f)).toEqual([false, false, true, false, false]);
    expect(f.textContent).toContain("aqmas cannot see which files a push changes");
    click(f, "Check with GitHub");
    await until(() => !!f.querySelector(".gh-bounds"));
    expect(shown(f)).toEqual([false, false, false, true, false]);
    // The token is out of the field as soon as it was sealed.
    expect(f.querySelector<HTMLInputElement>("#gh-main")!.value).toBe("");
    const report = f.querySelector(".gh-checked")!.textContent!;
    expect(report).toContain("octo-owner");
    expect(report).toContain("Has every recommended scope.");
    expect(report).toContain("No expiry");
    expect(report).toContain("No workflow token");
    expect(f.querySelectorAll(".gh-checked .gh-scopes li.has").length).toBe(RECOMMENDED_SCOPES.length);
    click(f, "Continue: name and limits");
    expect(shown(f)).toEqual([false, false, false, false, true]);
    // Without a workflow-capable token, workflows cannot be offered.
    expect(f.querySelector<HTMLInputElement>("#ghn-cap-workflows")!.disabled).toBe(true);
    expect(f.querySelector<HTMLInputElement>("#ghn-cap-approve")!.checked).toBe(true);
    expect(f.querySelector<HTMLTextAreaElement>("#ghn-repos")!.value).toBe("*/*");
    expect(f.querySelector<HTMLInputElement>("#gh-title")!.value).toBe("GitHub");
    expect(f.querySelector<HTMLInputElement>("#gh-slug")!.value).toBe("github");
    setIn(f, "#ghn-standing", "21600", "change");
    const taps = auth.gets.length;
    click(f, "Review…");
    await until(() => !!f.querySelector(".vault-confirm .confirm"));
    expect(f.querySelector(".vault-confirm")!.textContent).toContain("acts as octo-owner");
    f.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && !!setOf(PATH));
    await settled();
    expect(setOf(PATH)!.bounds!.standing_cap_seconds).toBe(21600);
    select(undefined);
    expect(page.el.querySelector(".gh-setup-pointer")).toBeNull();
  });

  test("the setup refuses what would go wrong: workflow on the main token needs consent, two accounts are refused", async () => {
    select("new-github");
    const f = page.el.querySelector<HTMLElement>(".vault-new-github")!;
    click(f, "Start");
    setIn(f, "#gh-main", "ghp_wfMainToken12345");
    click(f, "Next: workflow token");
    click(f, "Check with GitHub");
    await until(() => !!f.querySelector(".gh-report"));
    expect(f.querySelector(".gh-report")!.textContent).toContain("The main token has the workflow scope");
    const go = buttonOf(f, "Continue: name and limits");
    expect(go.disabled).toBe(true);
    const ack = f.querySelector<HTMLInputElement>("#gh-ack-new")!;
    ack.checked = true;
    fire(ack, "change");
    expect(go.disabled).toBe(false);
    // Another account's workflow token: the broker refuses, nothing is kept.
    click(f, "Paste other tokens");
    expect(shown(f)).toEqual([false, true, false, false, false]);
    setIn(f, "#gh-main", "ghp_domMainToken5678");
    click(f, "Next: workflow token");
    setIn(f, "#gh-workflow", "ghp_otherWorkflow123");
    click(f, "Check with GitHub");
    await until(() => !!f.querySelector(".gh-checked .error"));
    expect(f.querySelector(".gh-checked")!.textContent).toContain("different GitHub users");
    expect(f.querySelector<HTMLInputElement>("#gh-workflow")!.value).toBe("");
    expect(buttonOf(f, "Continue: name and limits").disabled).toBe(true);
    // An expired token, and a workflow token without the workflow scope: said, and the setup stops.
    for (const [mainTok, wfTok, words] of [
      ["ghp_expdMainToken123", "", "expired on"],
      ["ghp_domMainToken9012", "ghp_noflowToken1234", "The workflow token has no workflow scope"],
    ] as const) {
      click(f, "Paste other tokens");
      setIn(f, "#gh-main", mainTok);
      click(f, "Next: workflow token");
      if (wfTok) setIn(f, "#gh-workflow", wfTok);
      click(f, "Check with GitHub");
      await until(() => !!f.querySelector(".gh-report"));
      expect(f.querySelector(".gh-report")!.textContent).toContain(words);
      expect(f.querySelector(".gh-report .error")!.textContent).toContain("Not usable as it is");
      expect(buttonOf(f, "Continue: name and limits").disabled).toBe(true);
    }
    // A double click checks once: the button is off while GitHub is being asked.
    click(f, "Paste other tokens");
    setIn(f, "#gh-main", "ghp_domMainToken3456");
    click(f, "Next: workflow token");
    const calls: string[] = [];
    const orig = api.githubPost!;
    api.githubPost = (async (p: "check" | "recheck", b: unknown) => (calls.push(p), orig(p, b))) as typeof orig;
    const checkBtn = buttonOf(f, "Check with GitHub");
    checkBtn.click();
    expect(checkBtn.disabled).toBe(true);
    checkBtn.click();
    await until(() => !!f.querySelector(".gh-report"));
    api.githubPost = orig;
    expect(calls).toEqual(["check"]);
    expect(checkBtn.disabled).toBe(false);
    select(undefined);
  });

  test("the item's status: who it acts as, scopes against the recommended ones, expiry, Check again", async () => {
    select(PATH);
    const view = () => page.el.querySelector<HTMLElement>(".vault-github")!;
    const main = view();
    expect(main.textContent).toContain("Acts as");
    expect(main.textContent).toContain("octo-owner");
    expect(main.textContent).toContain(setOf(PATH)!.main!.digest);
    expect(main.textContent).toContain(`All ${RECOMMENDED_SCOPES.length} recommended scopes.`);
    expect(main.textContent).toContain("No expiry");
    expect(main.textContent).toContain("Last checked");
    expect(main.textContent).toContain("repositories */*");
    expect(main.textContent).not.toContain("Reveal");
    expect(page.el.querySelector(".vault-delete")).not.toBeNull();
    // Check again: no tap, GitHub's word in plain words.
    const taps = auth.gets.length;
    click(view(), "Check again");
    await until(() => (view().querySelector(".gh-recheck")?.textContent ?? "").includes("GitHub confirms"));
    await settled();
    expect(auth.gets.length).toBe(taps);
    // A closed bucket is said as such, not as a broken token.
    m.store.vault.ghRecheck = { closed: true };
    click(view(), "Check again");
    await until(() => (view().querySelector(".gh-recheck")?.textContent ?? "").includes("bucket is closed"));
    await settled();
    // GitHub rate limiting says nothing about the token: a warning, no Replace.
    m.store.vault.ghRecheck = { answer: { ok: false, main_status: "rate_limited", main: { digest: setOf(PATH)!.main!.digest, expires_at: "", scopes: [] }, problems: ["GitHub is rate limiting the main token (HTTP 429); nothing is known about it yet: try again later"] } };
    click(view(), "Check again");
    await until(() => (view().querySelector(".gh-recheck")?.textContent ?? "").includes("rate limiting"));
    await settled();
    expect(view().querySelector(".gh-recheck .gh-f-warn")).not.toBeNull();
    expect(view().querySelector(".gh-recheck .gh-f-bad")).toBeNull();
    expect(view().querySelectorAll(".gh-recheck button").length).toBe(0);
    // GitHub refuses the token (deleted or regenerated on GitHub): Replace is offered.
    const s = setOf(PATH)!;
    m.store.vault.ghRecheck = { answer: { ok: false, main_status: "refused", main: { digest: s.main!.digest, expires_at: "", scopes: [] }, problems: ["GitHub refuses the main token (HTTP 401): it was deleted, regenerated or has expired on GitHub; make a new one and Replace"] } };
    click(view(), "Check again");
    await until(() => (view().querySelector(".gh-recheck")?.textContent ?? "").includes("GitHub refuses the main token"));
    await settled();
    expect([...view().querySelectorAll(".gh-recheck button")].map((b) => b.textContent)).toEqual(["Replace the tokens…"]);
    m.store.vault.ghRecheck = {};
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
    // The same high-risk marking as every card: red, and the words on the top line.
    expect(card.querySelector(".card-top .risk")!.textContent).toBe("High risk");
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

  test("a token about to expire: the status says so and offers Replace now…", async () => {
    const at = new Date(Date.now() + 4 * 86_400_000).toISOString().replace(/\.\d+Z$/, "Z");
    m.store.vault.addGithubItem("client-a/paas/gh-soon", "GitHub soon", { expiresAt: at });
    await refresh();
    await settled();
    select("client-a/paas/gh-soon");
    const view = page.el.querySelector<HTMLElement>(".vault-github")!;
    expect(view.querySelector(".gh-expiry")!.textContent).toContain("(in 4 days)");
    expect(view.querySelector(".gh-expiry")!.classList.contains("warn")).toBe(true);
    expect(view.querySelector(".gh-status .gh-findings")!.textContent).toContain("make a new one and Replace before then");
    click(view, "Replace now…");
    expect(view.querySelector<HTMLDetailsElement>(".gh-replace-box")!.open).toBe(true);
    select(undefined);
  });

  test("guided Replace: the same tokens are refused, new ones are checked, one tap, then a reminder to delete the old", async () => {
    select(PATH);
    const view = () => page.el.querySelector<HTMLElement>(".vault-github")!;
    const box = () => view().querySelector<HTMLDetailsElement>(".gh-replace-box")!;
    const before = setOf(PATH)!;
    const oldDigest = before.main!.digest;
    // The last Check again (GitHub refused the token) is still shown: it is about these tokens.
    expect(view().querySelector(".gh-recheck")!.textContent).toContain("GitHub refuses the main token");
    // "Replace (rotate)…" opens the flow.
    click(view(), "Replace (rotate)…");
    expect(box().open).toBe(true);
    expect(new URL(box().querySelector<HTMLAnchorElement>("a.gh-link")!.href).searchParams.get("scopes")).not.toContain("workflow");
    const check = buttonOf(box(), "Check with GitHub");
    expect(check.disabled).toBe(true);
    // The token the item holds already: nothing new to replace with.
    setIn(box(), `#ghr-main-${before.set_id}`, "ghp_domMainToken1234");
    expect(check.disabled).toBe(false);
    check.click();
    await until(() => (box().querySelector(".gh-checked")?.textContent ?? "").includes("holds already"));
    expect(buttonOf(box(), "Replace with passkey…").disabled).toBe(true);
    // Another account cannot take over the item.
    setIn(box(), `#ghr-main-${before.set_id}`, "ghp_otherMainToken99");
    buttonOf(box(), "Check with GitHub").click();
    await until(() => (box().querySelector(".gh-checked")?.textContent ?? "").includes("Replace keeps the account"));
    expect(buttonOf(box(), "Replace with passkey…").disabled).toBe(true);
    // A new token of the same account.
    setIn(box(), `#ghr-main-${before.set_id}`, "ghp_rotatedMain12345");
    buttonOf(box(), "Check with GitHub").click();
    await until(() => (box().querySelector(".gh-checked")?.textContent ?? "").includes("The same scopes as the old main token"));
    expect(box().querySelector<HTMLInputElement>(`#ghr-main-${before.set_id}`)!.value).toBe("");
    const go = buttonOf(box(), "Replace with passkey…");
    expect(go.disabled).toBe(false);
    const taps = auth.gets.length;
    go.click();
    await until(() => !!view().querySelector(".vault-confirm .confirm"));
    view().querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && setOf(PATH)!.revision === before.revision + 1);
    await settled();
    expect(setOf(PATH)!.main!.digest).not.toBe(oldDigest);
    // The rebuilt item reminds the owner to delete the old token on GitHub.
    const reminder = view().querySelector<HTMLElement>(".gh-rotated")!;
    expect(reminder.textContent).toContain("Now delete the old token on GitHub");
    expect(reminder.textContent).toContain(oldDigest);
    expect(reminder.querySelector<HTMLAnchorElement>("a.gh-link")!.href).toBe("https://github.com/settings/tokens");
    // The refused answer was about the old token: gone, with its Replace button.
    expect(view().querySelector(".gh-recheck")!.textContent).toBe("");
    expect(view().textContent).not.toContain("GitHub refuses the main token");
    click(reminder, "Done: deleted");
    expect(view().querySelector(".gh-rotated")).toBeNull();
    select(undefined); // no late redraw of the item (its history loads asynchronously)
  });
});
