// Forgejo in happy-dom against the mock: Vault → Add item → Forgejo bot (the commands with the
// bot's name, the address and token, Forgejo's answer, bounds, one tap), the item's page, and
// the Approvals cards: a grant request approved narrower, a grant denied with a reason, an issue
// shown exactly as plain text and filed (Filed #N), and an issue denied with a reason.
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
const PATH = "client-a/paas/forgejo";

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out: " + [...(win.document as unknown as Document).querySelectorAll(".error, [role=status]")].map((e) => e.textContent).join(" | "));
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("Forgejo in a DOM", () => {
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
    sel = path === undefined || path === "new" || path === "new-forgejo" ? path : setOf(path)!.set_id;
    page.update(state, seal, catalogue, sel);
  };
  const setIn = (root: ParentNode, id: string, value: string, ev = "input") => {
    const el = root.querySelector<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(id)!;
    el.value = value;
    fire(el, ev);
  };
  const shown = (f: HTMLElement) => [...f.querySelectorAll<HTMLElement>(".gh-step")].map((s) => !s.hidden);
  /** The Forgejo cards of the state as it is now, in a box of their own. */
  const cards = async () => {
    const { forgejoCards } = await import("../src/forgejoPage");
    const box = win.document.createElement("div") as unknown as HTMLElement;
    body().append(box);
    box.append(...forgejoCards(host, seal, state));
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

  test("Add item → Forgejo bot: why, the commands with the bot's name, address and token, Forgejo's answer, bounds, one tap", async () => {
    select("new");
    const form = page.el.querySelector<HTMLElement>(".vault-add-form")!;
    const org = form.querySelector<HTMLSelectElement>("#add-org")!;
    org.value = state.organisations.find((o) => o.slug === "client-a")!.id;
    fire(org, "change");
    const radio = form.querySelector<HTMLInputElement>("#add-type-forgejo")!;
    expect(radio.closest("label")!.textContent).toContain("Forgejo bot");
    radio.checked = true;
    fire(radio, "change");
    const f = form.querySelector<HTMLElement>(".vault-new-forgejo")!;
    expect(f.textContent).toContain("Set up a Forgejo bot in Client A › PaaS");
    expect(shown(f)).toEqual([true, false, false, false, false]);
    expect(f.textContent).toContain("never your own account's");
    click(f, "Start");
    expect(shown(f)).toEqual([false, true, false, false, false]);
    // The commands of docs/FORGEJO.md §1, with the bot's name filled in as it is typed.
    const cmds = () => f.querySelector<HTMLElement>(".gh-step[data-step='1'] pre")!.textContent!;
    expect(cmds()).toContain("forgejo admin user create --username aqmas-agent --email aqmas-agent@localhost --random-password");
    setIn(f, "#fj-bot", "ci-bot");
    expect(cmds()).toContain("forgejo admin user create --username ci-bot --email ci-bot@localhost --random-password");
    expect(cmds()).toContain("forgejo admin user generate-access-token --username ci-bot --token-name aqmas");
    expect(cmds()).toContain("--scopes write:issue,write:repository,read:user,read:organization,write:notification --raw");
    expect(f.querySelector(".fj-bot-name")!.textContent).toBe("ci-bot");
    const next = buttonOf(f, "Next: address and token");
    setIn(f, "#fj-bot", "Not a name");
    expect(next.disabled).toBe(true);
    setIn(f, "#fj-bot", "aqmas-agent");
    expect(next.disabled).toBe(false);
    next.click();
    expect(shown(f)).toEqual([false, false, true, false, false]);
    const check = buttonOf(f, "Check with Forgejo");
    expect(check.disabled).toBe(true);
    expect(f.querySelector<HTMLInputElement>("#fj-token")!.type).toBe("password");
    setIn(f, "#fj-base", "http://forgejo.example.com");
    setIn(f, "#fj-token", "domBotToken1234");
    expect(check.disabled).toBe(true);
    expect(f.textContent).toContain("https://HOST");
    setIn(f, "#fj-base", "https://forgejo.example.com/");
    expect(check.disabled).toBe(false);
    check.click();
    await until(() => !!f.querySelector(".fj-bounds"));
    expect(shown(f)).toEqual([false, false, false, true, false]);
    // The token is out of the field as soon as it was sealed.
    expect(f.querySelector<HTMLInputElement>("#fj-token")!.value).toBe("");
    const report = f.querySelector(".fj-checked")!.textContent!;
    for (const w of ["https://forgejo.example.com", "11.0.1", "aqmas-agent", "user 7", "forgejo.example.com, ssh.forgejo.example.com", "not a site administrator"]) expect(report).toContain(w);
    click(f, "Continue: name and limits");
    expect(shown(f)).toEqual([false, false, false, false, true]);
    expect(f.querySelector<HTMLTextAreaElement>("#fjn-repos")!.value).toBe("*/*");
    expect(f.querySelector<HTMLInputElement>("#fjn-issues")!.checked).toBe(true);
    expect(f.querySelector<HTMLInputElement>("#fjn-cap-approve")!.checked).toBe(true);
    expect(f.querySelector<HTMLInputElement>("#fjn-cap-approve")!.closest("label")!.classList.contains("bad")).toBe(true);
    expect(f.querySelector<HTMLInputElement>("#fj-title")!.value).toBe("Forgejo");
    expect(f.querySelector<HTMLInputElement>("#fj-slug")!.value).toBe("forgejo");
    setIn(f, "#fjn-standing", "21600", "change");
    const taps = auth.gets.length;
    click(f, "Review…");
    await until(() => !!f.querySelector(".vault-confirm .confirm"));
    expect(f.querySelector(".vault-confirm")!.textContent).toContain("acts as the bot aqmas-agent");
    f.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && !!setOf(PATH));
    await settled();
    expect(setOf(PATH)!.forgejo).toMatchObject({ base_url: "https://forgejo.example.com", login: "aqmas-agent", user_id: 7 });
    expect(setOf(PATH)!.forgejo!.bounds).toMatchObject({ issues: true, standing_cap_seconds: 21600 });
  });

  test("the item's page: address, bot, token, bounds, Check again without a tap, Replace token, Edit bounds", async () => {
    select(PATH);
    const view = () => page.el.querySelector<HTMLElement>(".vault-forgejo")!;
    const s = setOf(PATH)!;
    for (const w of ["https://forgejo.example.com", "Acts as the bot", "aqmas-agent", s.forgejo!.digest, "issues on", "aqmas fj issue create --item " + PATH]) expect(view().textContent).toContain(w);
    expect(view().textContent).not.toContain("Reveal");
    const taps = auth.gets.length;
    click(view(), "Check again");
    await until(() => (view().querySelector(".fj-recheck")?.textContent ?? "").includes("Forgejo confirms"));
    await settled();
    expect(auth.gets.length).toBe(taps);
    // Forgejo refuses the token: said as such, and Replace is offered.
    m.store.vault.fj.recheck = { answer: { ok: false, status: "refused", problems: ["Forgejo did not accept the token (it needs the read:user scope): 401 Unauthorized"] } };
    click(view(), "Check again");
    await until(() => (view().querySelector(".fj-recheck")?.textContent ?? "").includes("did not accept"));
    await settled();
    expect(view().querySelector(".fj-recheck .gh-f-bad")).not.toBeNull();
    expect([...view().querySelectorAll(".fj-recheck button")].map((b) => b.textContent)).toEqual(["Replace the token…"]);
    m.store.vault.fj.recheck = {};
    expect(view().querySelector(".fj-replace-box summary")!.textContent).toBe("Replace the token");
    // Replace token: another account is refused; a new token of the bot, one tap, the revision moves.
    const box = () => view().querySelector<HTMLDetailsElement>(".fj-replace-box")!;
    click(view(), "Replace token…");
    expect(box().open).toBe(true);
    expect(box().querySelector("pre")!.textContent).toContain("generate-access-token --username aqmas-agent");
    setIn(box(), `#fjr-token-${s.set_id}`, "otherDomToken1234");
    buttonOf(box(), "Check with Forgejo").click();
    await until(() => (box().querySelector(".fj-checked")?.textContent ?? "").includes("keeps the account"));
    expect(buttonOf(box(), "Replace with passkey…").disabled).toBe(true);
    setIn(box(), `#fjr-token-${s.set_id}`, "rotatedDomToken1234");
    buttonOf(box(), "Check with Forgejo").click();
    await until(() => (box().querySelector(".fj-checked")?.textContent ?? "").includes("not a site administrator"));
    expect(box().querySelector<HTMLInputElement>(`#fjr-token-${s.set_id}`)!.value).toBe("");
    let taps2 = auth.gets.length;
    buttonOf(box(), "Replace with passkey…").click();
    await until(() => !!view().querySelector(".vault-confirm .confirm"));
    expect(view().querySelector(".vault-confirm")!.textContent).toContain(`${s.forgejo!.digest} →`);
    view().querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps2 + 1 && setOf(PATH)!.revision === s.revision + 1);
    await settled();
    expect(setOf(PATH)!.forgejo!.digest).not.toBe(s.forgejo!.digest);
    // Edit the bounds: issues off, one tap, the revision moves again.
    const edit = view().querySelector<HTMLElement>(".fj-edit")!;
    const issues = edit.querySelector<HTMLInputElement>(`#fjb-${s.set_id}-issues`)!;
    issues.checked = false;
    taps2 = auth.gets.length;
    click(edit, "Review bounds…");
    await until(() => !!view().querySelector(".vault-confirm .confirm"));
    expect(view().querySelector(".vault-confirm")!.textContent).toContain("issues off");
    view().querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps2 + 1 && setOf(PATH)!.revision === s.revision + 2);
    await settled();
    expect(setOf(PATH)!.forgejo!.bounds.issues).toBe(false);
    select(undefined);
  });

  test("a grant request: calls act as the bot, high risk in red; approved narrower, then revocable", async () => {
    const id = m.store.vault.fj.addRequest(PATH, { repositories: ["aquarat/docs", "aquarat/web"], level: "write", caps: ["account", "approve"] });
    await refresh();
    await settled();
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(card.classList.contains("high")).toBe(true);
    expect(card.querySelector(".card-top .kind")!.textContent).toBe("Forgejo request");
    expect(card.querySelector(".card-top .risk")!.textContent).toBe("High risk");
    expect(card.querySelector(".fj-acts")!.textContent).toContain("Calls act as the bot aqmas-agent on Forgejo (https://forgejo.example.com), not as you");
    expect([...card.querySelectorAll(".fj-repo")].map((x) => x.textContent)).toEqual(["aquarat/docs", "aquarat/web"]);
    expect(card.querySelector(".fj-cap.high")!.textContent).toContain("approve pull requests as the bot");
    expect(card.querySelector(".fj-cap.high")!.classList.contains("bad")).toBe(true);
    expect(card.querySelector(".fj-cap:not(.high)")!.textContent).toContain("account");
    expect(card.querySelector(".agent")!.textContent).toContain("unverified");
    const st = card.querySelector<HTMLSelectElement>(`#fjq-s-${id}`)!;
    expect(st.disabled).toBe(true);
    // Untick approve and docs, lower to read: no longer high risk; "don't ask again" up to the item's limit.
    const tick = (sel2: string) => {
      const x = card.querySelector<HTMLInputElement>(sel2)!;
      x.checked = false;
      fire(x, "change");
    };
    tick(`[id="fjq-c-${id}-approve"]`);
    tick(`[id="fjq-r-${id}-aquarat/docs"]`);
    setIn(card, `#fjq-l-${id}`, "read", "change");
    expect(st.disabled).toBe(false);
    expect([...st.options].map((o) => o.value)).toEqual(["0", "3600", "21600"]);
    expect(st.value).toBe("0");
    setIn(card, `#fjq-s-${id}`, "3600", "change");
    const taps = auth.gets.length;
    click(card, "Approve…");
    await until(() => !!card.querySelector(".vault-confirm .confirm"));
    const text = card.querySelector(".vault-confirm")!.textContent!;
    expect(text).toContain("AS THE BOT aqmas-agent");
    expect(text).toContain("aquarat/web");
    expect(text).not.toContain("aquarat/docs");
    expect(text).toContain("1 h");
    card.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1);
    await settled();
    await refresh();
    await settled();
    expect(state.forgejo!.find((x) => x.id === id)).toMatchObject({ status: "approved", grant_repositories: ["aquarat/web"], grant_level: "read", grant_caps: ["account"] });
    box.replaceChildren(...(await cards()).children);
    const live = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(live.querySelector(".card-top .kind")!.textContent).toBe("Forgejo grant · don't ask again");
    expect([...live.querySelectorAll("button")].map((b) => b.textContent)).toEqual(["Revoke…", "Stop don't ask again…"]);
    box.remove();
  });

  test("a registry request: the owners are listed and can be narrowed; the signed grant names them", async () => {
    const id = m.store.vault.fj.addRequest(PATH, { repositories: ["aquarat/web"], level: "write", caps: ["approve", "registry"], registry: ["acme", "widgets"] });
    await refresh();
    await settled();
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect([...card.querySelectorAll(".fj-registry li")].map((x) => x.textContent)).toEqual(["acme", "widgets"]);
    expect(card.textContent).toContain("Container registry of");
    expect(card.textContent).toContain("Pushes images to these owners' registry as the bot");
    const tick = (sel2: string) => {
      const x = card.querySelector<HTMLInputElement>(sel2)!;
      x.checked = false;
      fire(x, "change");
    };
    tick(`[id="fjq-c-${id}-approve"]`);
    tick(`[id="fjq-o-${id}-acme"]`);
    const taps = auth.gets.length;
    click(card, "Approve…");
    await until(() => !!card.querySelector(".vault-confirm .confirm"));
    const text = card.querySelector(".vault-confirm")!.textContent!;
    expect(text).toContain("the CONTAINER REGISTRY of widgets (push and pull)");
    expect(text).not.toContain("acme");
    card.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1);
    await settled();
    await refresh();
    expect(state.forgejo!.find((x) => x.id === id)).toMatchObject({ status: "approved", grant_registry: ["widgets"], grant_caps: ["registry"], grant_repositories: ["aquarat/web"] });
    box.remove();
  });

  test("a grant request denied with a reason: the agent gets the reason, nothing is granted", async () => {
    const id = m.store.vault.fj.addRequest(PATH, { repositories: ["aquarat/web"], level: "read" });
    await refresh();
    await settled();
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(card.classList.contains("high")).toBe(false);
    const taps = auth.gets.length;
    click(card, "Deny…");
    await until(() => !!card.querySelector(".vault-confirm textarea[data-reason]"));
    expect(card.querySelector(".vault-confirm")!.textContent).toContain("Deny build-1");
    card.querySelector<HTMLTextAreaElement>(".vault-confirm textarea[data-reason]")!.value = "Only aquarat/docs today.";
    card.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && m.store.notes.at(-1)?.note === "Only aquarat/docs today.");
    await settled();
    expect(m.store.notes.at(-1)!.path).toBe("/api/ui/seal/vault/finish");
    expect(m.store.vault.fj.requests.find((x) => x.id === id)).toMatchObject({ status: "denied", owner_note: "Only aquarat/docs today." });
    box.remove();
  });

  test("an issue: the body exactly as plain text, the labels, host and reason; approved and filed as #N", async () => {
    // (The mock files issues whatever the item's bounds say; the broker checks them before a card.)
    const text = "It fails one run in ten.\n\n**not bold** <b>not html</b> [link](https://example.com)\n\tindented line";
    const id = m.store.vault.fj.addIssue(PATH, { repository: "aquarat/web", title: "Nightly build is flaky", body: text, labels: ["ci", "bug"] });
    await refresh();
    await settled();
    const issue = state.forgejo_issues!.find((x) => x.id === id)!;
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(card.querySelector(".card-top .kind")!.textContent).toBe("Forgejo issue");
    expect(card.querySelector(".card-top .card-from")!.textContent).toContain("build-1");
    expect(card.querySelector(".card-top .card-from")!.textContent).toContain("192.0.2.");
    expect(card.querySelector(".fj-issue-what")!.textContent).toContain("File an issue in aquarat/web as the bot aqmas-agent");
    expect(card.querySelector(".fj-issue-title")!.textContent).toBe("Nightly build is flaky");
    expect([...card.querySelectorAll(".fj-labels li")].map((x) => x.textContent)).toEqual(["bug", "ci"]);
    // The body: plain preformatted text, byte for byte, never rendered.
    const pre = card.querySelector<HTMLElement>("pre.fj-issue-body")!;
    expect(pre.textContent).toBe(issue.body);
    expect(issue.body.startsWith(text)).toBe(true);
    expect(issue.body).toContain(`_Filed through aqmas by an agent on build-1 (Ref ${issue.ref})._`);
    expect(pre.children.length).toBe(0);
    expect(card.querySelector(".fj-issue-body b, .fj-issue-body a, .fj-issue-body strong")).toBeNull();
    expect(card.querySelector(".agent")!.textContent).toContain("unverified");
    expect(card.querySelector(".agent .reason")!.textContent).toContain("one run in ten");
    expect(card.textContent).toContain("cannot be changed here");
    const taps = auth.gets.length;
    click(card, "Approve and file…");
    await until(() => !!card.querySelector(".vault-confirm .confirm"));
    const confirm = card.querySelector<HTMLElement>(".vault-confirm")!;
    expect(confirm.textContent).toContain("File the issue “Nightly build is flaky” in aquarat/web as the bot aqmas-agent");
    // Exactly what the passkey signs: the hash of the body shown.
    const signed = confirm.querySelector<HTMLDetailsElement>("details.signed")!;
    expect(signed.querySelector("summary")!.textContent).toBe("Exactly what your passkey signs");
    expect(signed.querySelector("pre")!.textContent).toContain(issue.body_sha256);
    expect(signed.querySelector("pre")!.textContent).toContain('"action":"forgejo-issue-approve"');
    confirm.querySelector<HTMLButtonElement>(".confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && !!card.querySelector(".fj-filed"));
    const filed = card.querySelector<HTMLElement>(".fj-filed")!;
    expect(filed.textContent).toBe("Filed #12 in aquarat/web.");
    expect(filed.querySelector("a")!.getAttribute("href")).toBe("https://forgejo.example.com/aquarat/web/issues/12");
    expect(filed.querySelector("a")!.getAttribute("rel")).toContain("noopener");
    await settled();
    // The result stays in sight once the issue is no longer waiting.
    expect(state.forgejo_issues!.some((x) => x.id === id)).toBe(false);
    const again = await cards();
    expect(again.querySelector(`[data-id="${id}"] .fj-filed`)!.textContent).toBe("Filed #12 in aquarat/web.");
    again.remove();
    box.remove();
  });

  test("an issue that hides a character: shown as a marker, approval refused", async () => {
    const id = m.store.vault.fj.addIssue(PATH, { repository: "aquarat/web", title: "Harmless", body: "rm -rf /tmp/x \u202Egnp.txt" });
    await refresh();
    await settled();
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    expect(card.querySelector("pre.fj-issue-body")!.textContent).toContain("⟨U+202E⟩");
    await until(() => buttonOf(card, "Approve and file…").disabled);
    expect(card.querySelector(".fj-issue-problem")!.textContent).toContain("control character");
    box.remove();
  });

  test("hidden and blank characters in a request's names are marked wherever the card draws them", async () => {
    const id = m.store.vault.fj.addRequest(PATH, { repositories: ["aquarat/web"], level: "read" });
    await refresh();
    await settled();
    const { forgejoCards } = await import("../src/forgejoPage");
    const odd: VaultState = JSON.parse(JSON.stringify(state));
    const req = odd.forgejo!.find((x) => x.id === id)!;
    req.login = "aqmas\u200b-agent"; // a zero-width space: not the item's bot
    req.host = "build\u00a0-1"; // a no-break space
    const box = win.document.createElement("div") as unknown as HTMLElement;
    box.append(...forgejoCards(host, seal, odd));
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    // A sentence built as one string, and the summary line set as text: neither called visibleText.
    expect(card.querySelector("p.error")!.textContent).toBe("This request names the bot aqmas⟨U+200B⟩-agent, but the item acts as aqmas-agent. Reload; do not approve.");
    expect(card.textContent).toContain("build⟨U+00A0⟩-1 may act as the bot aqmas⟨U+200B⟩-agent on aquarat/web at read");
    expect(card.textContent).not.toContain("\u200b");
    expect(card.textContent).not.toContain("\u00a0");
    for (const x of m.store.vault.fj.requests) if (x.id === id) x.status = "denied";
  });

  test("an issue whose body is longer than its box says how many lines there are, under the box", async () => {
    const id = m.store.vault.fj.addIssue(PATH, { repository: "aquarat/web", title: "Long", body: Array.from({ length: 60 }, (_, i) => `harmless line ${i + 1}`).join("\n") });
    await refresh();
    await settled();
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    const lines = state.forgejo_issues!.find((x) => x.id === id)!.body.replace(/\n$/, "").split("\n").length;
    expect(lines).toBeGreaterThanOrEqual(60);
    expect(card.querySelector("pre.fj-issue-body + .more-below")!.textContent).toBe(`${lines} lines: more than this box shows at once. Scroll inside it to the end before you approve.`);
    // A body that fits has no such line.
    const short = m.store.vault.fj.addIssue(PATH, { repository: "aquarat/web", title: "Short", body: "Two lines.\nNo more." });
    await refresh();
    await settled();
    const again = await cards();
    expect(again.querySelector(`[data-id="${short}"] pre.fj-issue-body`)).not.toBeNull();
    expect(again.querySelector(`[data-id="${short}"] .more-below`)).toBeNull();
    for (const x of m.store.vault.fj.issues) if (x.id === id || x.id === short) x.status = "denied";
    again.remove();
    box.remove();
  });

  test("an issue denied with a reason: nothing is filed, the agent gets the reason", async () => {
    const id = m.store.vault.fj.addIssue(PATH, { repository: "aquarat/web", title: "Duplicate of #3", body: "Same as before." });
    await refresh();
    await settled();
    const box = await cards();
    const card = box.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
    const taps = auth.gets.length;
    click(card, "Deny…");
    await until(() => !!card.querySelector(".vault-confirm textarea[data-reason]"));
    expect(card.querySelector(".vault-confirm")!.textContent).toContain("Deny build-1");
    expect(card.querySelector(".vault-confirm details.signed pre")!.textContent).toContain('"action":"forgejo-issue-deny"');
    card.querySelector<HTMLTextAreaElement>(".vault-confirm textarea[data-reason]")!.value = "Comment on #3 instead.";
    card.querySelector<HTMLButtonElement>(".vault-confirm .confirm")!.click();
    await until(() => auth.gets.length === taps + 1 && m.store.notes.at(-1)?.note === "Comment on #3 instead.");
    await until(() => (card.querySelector(".fj-issue-result")?.textContent ?? "").includes("nothing was filed"));
    await settled();
    expect(m.store.vault.fj.issues.find((x) => x.id === id)).toMatchObject({ status: "denied", owner_note: "Comment on #3 instead." });
    expect(state.forgejo_issues!.some((x) => x.id === id)).toBe(false);
    box.remove();
  });

  test("the Approvals list: waiting requests and issues first, oldest first; the filed result and live grants after", async () => {
    const { forgejoItems } = await import("../src/forgejoPage");
    const { arrange } = await import("../src/queue");
    const a = m.store.vault.fj.addRequest(PATH, { repositories: ["aquarat/web"], level: "read" });
    await new Promise((r) => setTimeout(r, 5));
    const b = m.store.vault.fj.addIssue(PATH, { repository: "aquarat/web", title: "Later", body: "x" });
    await refresh();
    await settled();
    const { waiting, decided } = arrange(forgejoItems(host, seal, state));
    // The issue with a hidden character is still waiting (never decided above): older, so first.
    expect(waiting.map((x) => x.id).slice(-2)).toEqual([a, b]);
    expect(waiting.map((x) => x.at)).toEqual([...waiting.map((x) => x.at)].sort((x, y) => x - y));
    expect(waiting.every((x) => x.waiting)).toBe(true);
    expect(decided.length).toBeGreaterThanOrEqual(2); // the filed issue and the live grant
  });
});
