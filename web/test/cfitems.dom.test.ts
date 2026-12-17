// Cloudflare items in any organisation, in happy-dom against the mock (decision
// 261205-093808-01, docs/API.md 5.9): the Vault lists every item and routes each to its page;
// Add item → Cloudflare API token end to end in a non-personal organisation with a new service;
// a shared account's guard rails read-only at setup; an item's page (the account's other items,
// Configure of the shared rails listing every item whose grants end, Replace of the same account
// only, Look up, Confirm and Confirm all, Remove); the verifier refusing a text that differs from
// the card, and a preview that lies about what the owner chose.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { CF_ACME, CF_FRESH } from "../mock/cfitems";
import { jarFetch, prfAuth } from "./helpers";
import type { VaultHost } from "../src/vaultPage";
import type { VaultView as Page } from "../src/vaultView";
import type { Catalogue } from "../src/catalogue";
import { newSetId, type VaultState } from "../src/vault";
import type { SealView } from "../src/sealPanel";
import { bucketItemId, buildItems, filterItems, NO_FILTER, type VaultCF } from "../src/vaultItems";
import { ITEM_ENDS_ACCOUNT, ITEM_ENDS_CONFIRM, cfItemCheck, itemChange, type CFItemChange, type CFItemPreview } from "../src/cfitems";
import { emptyConfig } from "../src/cfweb";

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
// Reloads the page starts after a change; teardown waits for them before the mock stops.
const bg: Promise<unknown>[] = [];
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator", "URL"];
const FRESH = "cf-fresh-token-0123456789abcdef";
const cfm = m.store.vault.cfItems;

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out: " + [...(win.document as unknown as Document).querySelectorAll(".error, [role=status], [role=alert]")].map((e) => e.textContent).join(" | "));
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("Cloudflare items in a DOM", () => {
  const api = createApi({ base: m.url, fetch: jarFetch() });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  let page: Page;
  let state: VaultState;
  let seal: SealView;
  let catalogue: Catalogue | null = null;
  let cf: VaultCF = {};
  let sel: string | undefined;
  const buttonOf = (root: ParentNode, text: string) => {
    const b = [...root.querySelectorAll("button")].find((x) => x.textContent === text && !x.hidden);
    if (!b) throw new Error("no button " + text + " among " + [...root.querySelectorAll("button")].map((x) => x.textContent).join(" | "));
    return b;
  };
  const hasButton = (root: ParentNode, text: string) => [...root.querySelectorAll("button")].some((x) => x.textContent === text && !x.hidden);
  const fire = (el: Element, ev: string) => el.dispatchEvent(new win.Event(ev) as unknown as Event);
  const setIn = (root: ParentNode, id: string, value: string, ev = "input") => {
    const el = root.querySelector<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(id)!;
    el.value = value;
    fire(el, ev);
  };
  const reload = async () => {
    state = await api.vaultState!();
    seal = await api.sealStatus!();
    catalogue = (await api.catalogue!()) ?? null;
    cf = { items: await api.cloudflareItems!(), personal: await api.cloudflare!() };
    page.update(state, seal, catalogue, sel, cf);
  };
  const select = (id: string | undefined) => {
    sel = id;
    page.update(state, seal, catalogue, sel, cf);
  };
  const setOf = (path: string) => cfm.items.find((x) => cfm.pathOf(x) === path)!;
  const itemPage = () => page.el.querySelector<HTMLElement>(".cf-item-page")!;
  const openItem = async (path: string) => {
    await reload();
    select(undefined);
    select(setOf(path).set_id);
    await until(() => !!page.el.querySelector(".cf-item-page .cf-item-facts"));
    return itemPage();
  };
  const orgId = (slug: string) => catalogue!.organisations.find((o) => o.slug === slug)!.id;

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    await completeLogin(api, auth, await prepareLogin(api));
    const host: VaultHost = { api, auth, changed: () => void bg.push(reload()), propose: () => {} };
    page = new (await import("../src/vaultView")).VaultView(host);
    (win.document.body as unknown as HTMLElement).append(page.el);
    await reload();
  });
  afterAll(async () => {
    await Promise.allSettled(bg);
    page.clearSecrets();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("the Vault lists every Cloudflare item, the personal one too, and routes each to its own page", async () => {
    const listed = [...page.el.querySelectorAll<HTMLElement>(".vault-item[data-type=cloudflare]")].map((a) => a.dataset["item"]);
    for (const p of ["client-a/cloudflare/main", "personal/cloudflare/acme-dns", "client-a/cloudflare/staging"]) expect(listed).toContain(setOf(p).set_id);
    const personal = bucketItemId(seal.buckets!.find((b) => b.kind === "cf-proxy")!.id);
    expect(listed).toContain(personal);
    // The held item says so in the list; the shared account too.
    const staging = page.el.querySelector<HTMLElement>(`.vault-item[data-item="${setOf("client-a/cloudflare/staging").set_id}"]`)!;
    expect(staging.textContent).toContain("Held");
    expect(page.el.querySelector(`.vault-item[data-item="${setOf("client-a/cloudflare/main").set_id}"]`)!.textContent).toContain("Acme · 1 zone · shared account");
    // The search finds items by zone and tunnel names.
    const search = page.el.querySelector<HTMLInputElement>(".vault-search")!;
    search.value = "acme.example";
    fire(search, "input");
    expect([...page.el.querySelectorAll<HTMLElement>(".vault-item")].map((a) => a.dataset["item"]).sort()).toEqual([setOf("client-a/cloudflare/main").set_id, setOf("personal/cloudflare/acme-dns").set_id].sort());
    search.value = "edge";
    fire(search, "input");
    expect([...page.el.querySelectorAll<HTMLElement>(".vault-item")].map((a) => a.dataset["item"])).toEqual([setOf("client-a/cloudflare/main").set_id]);
    search.value = "";
    fire(search, "input");
    // An item opens its own page; the personal item its existing one.
    let p = await openItem("client-a/cloudflare/main");
    expect(p.textContent).toContain("client-a/cloudflare/main");
    select(personal);
    await until(() => !!page.el.querySelector(".cf-item:not(.cf-item-page) .cf-config"));
    expect(page.el.querySelector(".cf-item")!.textContent).toContain("The personal Cloudflare item belongs to the personal organisation");
    p = await openItem("client-a/cloudflare/staging");
    expect(p.querySelector(".cf-held")).not.toBeNull();
  });

  test("the search finds an item by its account's name", () => {
    const items = buildItems(state, catalogue, seal, { items: { ...cf.items!, items: cf.items!.items.map((x) => (x.path === "client-a/cloudflare/main" ? { ...x, account_name: "Zebra Holdings" } : x)) } });
    expect(filterItems(items, { ...NO_FILTER, q: "zebra holdings" }).map((i) => i.path)).toEqual(["client-a/cloudflare/main"]);
  });

  test("Add item → Cloudflare API token, in another organisation with a new service, end to end", async () => {
    select("new-cloudflare");
    const form = page.el.querySelector<HTMLElement>(".vault-add-form")!;
    expect(page.el.querySelector(".vault-title h3")!.textContent).toBe("Add a Cloudflare API token");
    expect(form.querySelector<HTMLInputElement>("#add-type-cloudflare")!.checked).toBe(true);
    setIn(form, "#add-org", orgId("client-a"), "change");
    setIn(form, "#add-service", "new", "change");
    setIn(form, "#add-svc-new-title", "DNS");
    await until(() => !!form.querySelector(".cf-item-new .gh-step"));
    const w = form.querySelector<HTMLElement>(".cf-item-new")!;
    // The name: a path under the chosen place.
    setIn(w, "#cf-item-title", "Fresh DNS");
    expect(w.querySelector(".cf-item-path")!.textContent).toContain("client-a/dns/fresh-dns");
    buttonOf(w, "Start").click();
    // Account-owned recommended; the links name the chosen account.
    let links = [...w.querySelectorAll<HTMLAnchorElement>(".cf-links a.gh-link")];
    expect(links[0]!.href).toContain("to=/:account/api-tokens");
    expect(links[1]!.href).toContain("accountId=*");
    setIn(w, "#cf-item-acct", CF_ACME, "change");
    links = [...w.querySelectorAll<HTMLAnchorElement>(".cf-links a.gh-link")];
    expect(links[0]!.href).toContain(`to=/${CF_ACME}/api-tokens`);
    expect(links[1]!.href).toContain(`accountId=${CF_ACME}`);
    expect(links[1]!.href).not.toContain("accountId=*");
    // A token reaching two accounts is refused.
    setIn(w, "#cf-item-token", "cf-multi-token-0123456789");
    buttonOf(w, "Check with Cloudflare").click();
    await until(() => !!w.querySelector(".cf-checked .error"));
    expect(w.querySelector(".cf-checked")!.textContent).toContain("2 Cloudflare accounts");
    // A fresh account's token: the rails are this item's to set.
    setIn(w, "#cf-item-token", FRESH);
    buttonOf(w, "Check with Cloudflare").click();
    expect(w.querySelector<HTMLInputElement>("#cf-item-token")!.value).toBe("");
    await until(() => !!w.querySelector(".cf-accounts p") && !buttonOf(w, "Look in this account").disabled);
    expect(w.querySelector(".cf-accounts")!.textContent).toContain("No other item uses this account");
    buttonOf(w, "Look in this account").click();
    await until(() => !!w.querySelector(".cf-object-table input[aria-label$='name']"));
    expect(w.querySelector<HTMLTextAreaElement>("#cf-pah")!.readOnly).toBe(false);
    // Everything the token reaches, ticked by default.
    expect([...w.querySelectorAll<HTMLInputElement>("#cf-zones input[aria-label='zone name']")].map((x) => x.value)).toEqual(["fresh.example", "fresh.dev"]);
    expect(w.querySelector("#cf-tunnels .cf-count")!.textContent).toBe("1 of 1 ticked");
    // The owner may untick any: the .dev zone.
    const dev = [...w.querySelectorAll<HTMLTableRowElement>("#cf-zones tbody tr")].find((r) => r.querySelector<HTMLInputElement>("input[aria-label='zone name']")!.value === "fresh.dev")!;
    dev.querySelector<HTMLInputElement>("input[type=checkbox]")!.click();
    expect(w.querySelector("#cf-zones .cf-count")!.textContent).toBe("1 of 2 ticked");
    setIn(w, "#cf-pah", "id.fresh.example");
    buttonOf(w, "Next").click();
    // cf.read and cf.cache.purge without a tap, ticked; the admitted hosts get them at once.
    expect(w.querySelector<HTMLInputElement>("#cf-item-auto-cf-read")!.checked).toBe(true);
    expect(w.querySelector<HTMLInputElement>("#cf-item-auto-cf-cache-purge")!.checked).toBe(true);
    expect(w.textContent).toContain("build-1");
    buttonOf(w, "Review…").click();
    await until(() => hasButton(w, "Create with passkey"));
    const review = w.querySelector<HTMLElement>(".vault-confirm")!.textContent!;
    expect(review).toContain("client-a/dns/fresh-dns");
    expect(review).toContain("New service");
    expect(review).toContain("cf.cache.purge, cf.read");
    expect(review).toContain("build-1");
    expect(review).toContain("Ends nothing: the item is new");
    buttonOf(w, "Create with passkey").click();
    await until(() => cfm.items.some((x) => cfm.pathOf(x) === "client-a/dns/fresh-dns"));
    const x = setOf("client-a/dns/fresh-dns");
    expect(x.account_id).toBe(CF_FRESH);
    expect(x.auto).toEqual(["cf.cache.purge", "cf.read"]);
    expect(x.config.zones).toEqual([{ name: "fresh.example", id: CF_FRESH }]);
    expect(x.config.tunnels.map((t) => t.name)).toEqual(["fresh-edge"]);
    expect(x.config.d1_databases.map((t) => t.name)).toEqual(["fresh-db"]);
    expect(m.store.vault.services.some((v) => v.slug === "dns" && v.title === "DNS")).toBe(true);
    await until(() => location.hash === `#/vault/${x.set_id}`);
    expect((win.document.body as unknown as HTMLElement).innerHTML).not.toContain(FRESH);
  });

  test("a shared account: its guard rails are shown read-only at setup, with the items on it named", async () => {
    await reload();
    select(undefined);
    select("new-cloudflare");
    const form = page.el.querySelector<HTMLElement>(".vault-add-form")!;
    setIn(form, "#add-org", orgId("personal"), "change");
    setIn(form, "#add-service", catalogue!.organisations.find((o) => o.slug === "personal")!.services.find((v) => v.slug === "cloudflare")!.id, "change");
    await until(() => !!form.querySelector(".cf-item-new .gh-step"));
    const w = form.querySelector<HTMLElement>(".cf-item-new")!;
    setIn(w, "#cf-item-title", "Acme two");
    buttonOf(w, "Start").click();
    setIn(w, "#cf-item-token", "cf-acme-token-0123456789");
    buttonOf(w, "Check with Cloudflare").click();
    await until(() => !!w.querySelector(".cf-accounts .cf-shared-note"));
    const note = w.querySelector(".cf-accounts .cf-shared-note")!.textContent!;
    expect(note).toContain("client-a/cloudflare/main");
    expect(note).toContain("Client A");
    expect(note).toContain("personal/cloudflare/acme-dns");
    buttonOf(w, "Look in this account").click();
    await until(() => !!w.querySelector("#cf-pah"));
    for (const id of ["#cf-pah", "#cf-pdn", "#cf-origin", "#cf-plain", "#cf-email"]) expect(w.querySelector<HTMLInputElement>(id)!.readOnly).toBe(true);
    expect(w.querySelector<HTMLTextAreaElement>("#cf-pah")!.value).toBe("id.acme.example");
    expect(w.querySelector(".cf-rails-locked")!.textContent).toContain("read-only");
    buttonOf(w, "Next").click();
    buttonOf(w, "Review…").click();
    await until(() => hasButton(w, "Create with passkey"));
    expect(w.querySelector(".vault-confirm .cf-shared-note")!.textContent).toContain("client-a/cloudflare/main");
    buttonOf(w, "Create with passkey").click();
    await until(() => cfm.items.some((x) => cfm.pathOf(x) === "personal/cloudflare/acme-two"));
    expect(setOf("personal/cloudflare/acme-two").config.protected_dns_names).toEqual(["acme.example"]);
  });

  test("an item's page: the account's other items in red; changing the shared rails lists every item whose grants end", async () => {
    const p = await openItem("client-a/cloudflare/main");
    const acct = p.querySelector<HTMLElement>(".cf-account.shared")!;
    expect(acct.textContent).toContain("personal/cloudflare/acme-dns");
    expect(acct.textContent).toContain("Personal");
    expect(acct.querySelector(".bad")).not.toBeNull();
    for (const b of ["Look up (one tap)", "Configure…", "Replace the token…", "Remove…"]) expect(hasButton(p, b)).toBe(true);
    buttonOf(p, "Configure…").click();
    expect(p.querySelector(".cf-rails-note")!.textContent).toContain("personal/cloudflare/acme-dns");
    setIn(p, "#cf-pdn", "acme.example\nwww.acme.example");
    buttonOf(p, "Review…").click();
    await until(() => hasButton(p, "Change with passkey"));
    const shared = p.querySelector(".vault-confirm .cf-shared-note")!.textContent!;
    for (const path of ["personal/cloudflare/acme-dns", "personal/cloudflare/acme-two"]) expect(shared).toContain(path);
    expect(p.querySelector(".vault-confirm .cf-ends")!.textContent).toContain(ITEM_ENDS_ACCOUNT);
    expect(p.querySelector(".vault-confirm .cf-ends")!.textContent).toContain("3 grants");
    expect(p.querySelector(".vault-confirm .cf-diff")!.textContent).toContain("www.acme.example");
    buttonOf(p, "Change with passkey").click();
    await until(() => setOf("personal/cloudflare/acme-dns").config.protected_dns_names.length === 2);
    expect(setOf("client-a/cloudflare/main").config.protected_dns_names).toEqual(["acme.example", "www.acme.example"]);
    expect(setOf("client-a/cloudflare/main").counts.grants).toBe(0);
  });

  test("Replace takes a token of the same account only; Look up lists the account", async () => {
    let p = await openItem("client-a/cloudflare/main");
    const before = setOf("client-a/cloudflare/main").token.digest;
    buttonOf(p, "Replace the token…").click();
    setIn(p, "#cf-item-token-new", "cf-other-token-0123456789");
    buttonOf(p, "Check with Cloudflare").click();
    await until(() => !!p.querySelector(".cf-replace .error"));
    expect(p.querySelector(".cf-replace .error")!.textContent).toContain("a Replace keeps the account");
    setIn(p, "#cf-item-token-new", "cf-acme-second-0123456789");
    buttonOf(p, "Check with Cloudflare").click();
    await until(() => hasButton(p, "Review…"));
    buttonOf(p, "Review…").click();
    await until(() => hasButton(p, "Replace with passkey"));
    expect(p.querySelector(".vault-confirm .cf-ends")!.textContent).toContain("grants continue");
    buttonOf(p, "Replace with passkey").click();
    await until(() => setOf("client-a/cloudflare/main").token.digest !== before);
    expect(setOf("client-a/cloudflare/main").revision).toBe(2);
    p = await openItem("client-a/cloudflare/main");
    buttonOf(p, "Look up (one tap)").click();
    await until(() => hasButton(p, "Look up with passkey"));
    buttonOf(p, "Look up with passkey").click();
    await until(() => (p.textContent ?? "").includes("Cloudflare lists 2 zones"));
  });

  test("a zone the token gains later: Look up shows it, Configure offers it unticked, Add them… ticks it for one tap", async () => {
    const x = setOf("client-a/cloudflare/main");
    const z = "9".repeat(32);
    cfm.gained[x.account_id] = [{ name: "Late.Example", id: z }];
    try {
      const p = await openItem("client-a/cloudflare/main");
      buttonOf(p, "Look up (one tap)").click();
      await until(() => hasButton(p, "Look up with passkey"));
      buttonOf(p, "Look up with passkey").click();
      await until(() => !!p.querySelector(".cf-lookup .cf-new"));
      expect(p.querySelector(".cf-lookup .cf-new")!.textContent).toContain("late.example");
      const row = () => [...p.querySelectorAll<HTMLTableRowElement>("#cf-zones tbody tr")].find((r) => r.querySelector<HTMLInputElement>("input[aria-label='zone ID']")!.value === z)!;
      // A plain Configure shows it unticked: it is not added by itself.
      buttonOf(p, "Configure…").click();
      expect(row().querySelector<HTMLInputElement>("input[type=checkbox]")!.checked).toBe(false);
      expect(row().textContent).toContain("new: Cloudflare lists it");
      buttonOf(p, "Cancel").click();
      // Add them…: ticked, and one tap adds it.
      buttonOf(p, "Add them…").click();
      expect(row().querySelector<HTMLInputElement>("input[type=checkbox]")!.checked).toBe(true);
      buttonOf(p, "Review…").click();
      await until(() => hasButton(p, "Change with passkey"));
      expect(p.querySelector(".vault-confirm .cf-diff")!.textContent).toContain("late.example");
      buttonOf(p, "Change with passkey").click();
      await until(() => setOf("client-a/cloudflare/main").config.zones.some((q) => q.id === z && q.name === "late.example"));
    } finally {
      delete cfm.gained[x.account_id];
    }
  });

  test("the page refuses a text that differs from the card, before the tap", async () => {
    const p = await openItem("client-a/cloudflare/main");
    cfm.tamper = (f) => {
      f.account_id = CF_FRESH;
    };
    try {
      buttonOf(p, "Look up (one tap)").click();
      await until(() => !!p.querySelector(".vault-slot .error"));
      expect(hasButton(p, "Look up with passkey")).toBe(false);
      cfm.tamper = (f) => {
        f.path = "personal/cloudflare/acme-dns";
      };
      buttonOf(p, "Remove…").click();
      await until(() => !!p.querySelector(".vault-slot .error"));
      expect(hasButton(p, "Remove with passkey")).toBe(false);
      expect(cfm.items.some((x) => cfm.pathOf(x) === "client-a/cloudflare/main")).toBe(true);
    } finally {
      cfm.tamper = undefined;
    }
  });

  test("a preview that lies about what the owner chose is refused", async () => {
    await reload();
    const setId = newSetId();
    const pasted = await cfItemCheck(api, seal, setId, "cf-lie-token-0123456789");
    const ch: CFItemChange = { action: "setup", set_id: setId, chain_sha256: "", token_revision: 0, attempt_id: pasted.attempt_id, account_id: CF_FRESH, acknowledged: [], config: { ...emptyConfig(CF_FRESH), protected_access_hostnames: ["id.fresh.example"] }, org_id: orgId("client-a"), service: "paas", name: "lie", title: "Lie", auto: ["cf.read"] };
    const svc = catalogue!.organisations.find((o) => o.slug === "client-a")!.services.find((v) => v.slug === "paas")!.id;
    const ex = { path: "client-a/paas/lie", serviceId: svc, view: cf.items!, personal: cf.personal?.config ?? null };
    const lies: [string, (p: CFItemPreview) => void][] = [
      ["path", (p) => (p.path = "personal/paas/lie")],
      ["organisation", (p) => (p.org_id = orgId("personal"))],
      ["set", (p) => (p.set_id = "0".repeat(32))],
      ["service", (p) => (p.service_id = "1".repeat(32))],
      ["title", (p) => (p.title = "Other")],
      ["new service", (p) => ((p.new_service = true), (p.service_title = "PaaS"))],
      ["auto", (p) => (p.auto = ["cf.cache.purge", "cf.read"])],
      ["shared with", (p) => (p.shared_with = ["client-a/cloudflare/main"])],
    ];
    try {
      for (const [what, lie] of lies) {
        cfm.lie = lie;
        let err = "";
        await itemChange(api, seal, undefined, ch, pasted, new URL(m.url).hostname, ex).catch((e: Error) => (err = e.message));
        expect([what, err]).toEqual([what, expect.stringContaining("The server described")]);
      }
      cfm.lie = undefined;
      const ok = await itemChange(api, seal, undefined, ch, pasted, new URL(m.url).hostname, ex);
      expect(ok.preview.path).toBe("client-a/paas/lie");
      // Hosts are the broker's to know, but there are none for scopes that need a tap.
      cfm.lie = (p) => (p.hosts = ["intruder"]);
      let hostsErr = "";
      await itemChange(api, seal, undefined, { ...ch, auto: [] }, pasted, new URL(m.url).hostname, ex).catch((e: Error) => (hostsErr = e.message));
      expect(hostsErr).toContain("hosts for scopes that need a tap");
      // A confirm whose preview names another item than the one chosen.
      const held = setOf("client-a/cloudflare/staging");
      const main = setOf("client-a/cloudflare/main");
      cfm.lie = (p) => p.items.push({ set_id: main.set_id, path: "client-a/cloudflare/main", chain_n: main.chain.n, chain_sha256: main.chain.sha, config_sha256: "" });
      let err = "";
      await itemChange(api, seal, undefined, { action: "confirm", set_id: held.set_id, chain_sha256: "", token_revision: 0 }, undefined, new URL(m.url).hostname, ex).catch((e: Error) => (err = e.message));
      expect(err).toContain("other items than the ones you chose");
      // Configure: the shared list is the page's own (every other item on the account when the
      // owner's edit changes the rails, none otherwise), and so is shared_with.
      const fresh = cfm.itemView(setOf("client-a/dns/fresh-dns"));
      const view = cfm.itemView(main);
      const railsEdit: CFItemChange = { action: "configure", set_id: view.set_id, chain_sha256: view.chain_sha256, token_revision: view.token_revision, config: { ...view.config!, protected_dns_names: ["acme.example"] } };
      const zonesEdit: CFItemChange = { ...railsEdit, config: { ...view.config!, zones: [] } };
      const configureLies: [string, CFItemChange, (p: CFItemPreview) => void, string][] = [
        ["an item of another account", railsEdit, (p) => p.shared.push({ set_id: fresh.set_id, path: fresh.path, chain_n: fresh.chain_n, chain_sha256: fresh.chain_sha256, config_sha256: "" }), "guard rails change"],
        ["the list cut short", railsEdit, (p) => (p.shared = p.shared.slice(1)), "guard rails change"],
        ["another hash for a shared item", railsEdit, (p) => (p.shared[0]!.config_sha256 = "0".repeat(64)), "guard rails change"],
        ["shared items when the rails stay", zonesEdit, (p) => p.shared.push({ set_id: fresh.set_id, path: fresh.path, chain_n: fresh.chain_n, chain_sha256: fresh.chain_sha256, config_sha256: "" }), "guard rails change"],
        ["shared_with", railsEdit, (p) => (p.shared_with = []), "shared with"],
      ];
      for (const [what, change, lie, words] of configureLies) {
        cfm.lie = lie;
        err = "";
        await itemChange(api, seal, view, change, undefined, new URL(m.url).hostname, ex).catch((e: Error) => (err = e.message));
        expect([what, err]).toEqual([what, expect.stringContaining(words)]);
      }
      cfm.lie = undefined;
      const fine = await itemChange(api, seal, view, railsEdit, undefined, new URL(m.url).hostname, ex);
      expect(fine.preview.shared.map((r) => r.path)).toEqual(["personal/cloudflare/acme-dns", "personal/cloudflare/acme-two"]);
    } finally {
      cfm.lie = undefined;
    }
  });

  test("holds: the item says why; Confirm, and Confirm all where several are held; then Remove", async () => {
    // A second held item, so that "Confirm all" is offered.
    Object.assign(setOf("personal/cloudflare/acme-dns"), { held_kind: "anchor", held: "restored backup" });
    let p = await openItem("client-a/cloudflare/staging");
    expect(p.querySelector(".cf-held")!.textContent).toContain("behind the record kept outside it");
    expect(hasButton(p, "Configure…")).toBe(false);
    expect(hasButton(p, "Replace the token…")).toBe(false);
    buttonOf(p, "Confirm all 2 held items…").click();
    await until(() => hasButton(p, "Confirm all with passkey"));
    const r = p.querySelector(".vault-confirm")!.textContent!;
    expect(r).toContain("client-a/cloudflare/staging");
    expect(r).toContain("personal/cloudflare/acme-dns");
    expect(p.querySelector(".vault-confirm .cf-ends")!.textContent).toContain(ITEM_ENDS_CONFIRM);
    buttonOf(p, "Confirm all with passkey").click();
    await until(() => !setOf("client-a/cloudflare/staging").held_kind && !setOf("personal/cloudflare/acme-dns").held_kind);
    // One held item: Confirm alone.
    Object.assign(setOf("client-a/cloudflare/staging"), { held_kind: "anchor", held: "restored backup" });
    p = await openItem("client-a/cloudflare/staging");
    expect(hasButton(p, "Confirm all 1 held items…")).toBe(false);
    buttonOf(p, "Confirm…").click();
    await until(() => hasButton(p, "Confirm with passkey"));
    buttonOf(p, "Confirm with passkey").click();
    await until(() => !setOf("client-a/cloudflare/staging").held_kind);
    p = await openItem("client-a/cloudflare/staging");
    buttonOf(p, "Remove…").click();
    await until(() => hasButton(p, "Remove with passkey"));
    expect(p.querySelector(".vault-confirm")!.textContent).toContain("stays valid at Cloudflare");
    buttonOf(p, "Remove with passkey").click();
    await until(() => !cfm.items.some((x) => cfm.pathOf(x) === "client-a/cloudflare/staging"));
    expect(m.store.vault.sets.some((s) => s.set_slug === "staging" && s.kind === "cloudflare-proxy")).toBe(false);
  });

  test("holds on the personal item's account and holds that cannot be confirmed", async () => {
    // An item on the personal item's account whose rails differ: held "rails"; confirming takes
    // the personal item's rails, whose hash the page computes itself.
    const home = cfm.add("client-a", "cloudflare", "Cloudflare", "home", "Home", "0123456789abcdef0123456789abcdef", { protected_access_hostnames: ["stale.example"] }, { held_kind: "rails", held: "its guard rails are not the account's" });
    Object.assign(setOf("personal/cloudflare/acme-two"), { held_kind: "chain", held: "row 2 does not verify" });
    let p = await openItem("client-a/cloudflare/home");
    expect(hasButton(p, "Configure…")).toBe(false);
    expect(hasButton(p, "Confirm…")).toBe(true);
    // The chain-held item is not among "Confirm all" (only this one can be confirmed).
    expect([...p.querySelectorAll("button")].some((b) => (b.textContent ?? "").startsWith("Confirm all"))).toBe(false);
    // A preview naming another hash for the rails row is refused.
    const ex = { view: cf.items!, personal: cf.personal?.config ?? null };
    const x = cf.items!.items.find((i) => i.set_id === home.set_id)!;
    cfm.lie = (pv) => (pv.items[0]!.config_sha256 = "0".repeat(64));
    let err = "";
    await itemChange(api, seal, x, { action: "confirm", set_id: x.set_id, chain_sha256: x.chain_sha256, token_revision: x.token_revision }, undefined, new URL(m.url).hostname, ex).catch((e: Error) => (err = e.message));
    cfm.lie = undefined;
    expect(err).toContain("items to confirm otherwise");
    buttonOf(p, "Confirm…").click();
    await until(() => hasButton(p, "Confirm with passkey"));
    expect(p.querySelector(".vault-confirm")!.textContent).toContain("takes the account's guard rails");
    buttonOf(p, "Confirm with passkey").click();
    await until(() => !home.held_kind);
    expect(home.config.protected_access_hostnames).toEqual(["id.example.com"]);
    // Not held now: Configure shows the personal item's rails, read-only.
    p = await openItem("client-a/cloudflare/home");
    buttonOf(p, "Configure…").click();
    expect(p.querySelector<HTMLTextAreaElement>("#cf-pah")!.readOnly).toBe(true);
    expect(p.querySelector<HTMLTextAreaElement>("#cf-pah")!.value).toBe("id.example.com");
    // A chain that does not verify: no Confirm, the way out in words.
    p = await openItem("personal/cloudflare/acme-two");
    expect(hasButton(p, "Confirm…")).toBe(false);
    expect(p.querySelector(".cf-held")!.textContent).toContain("remove the item and make it again");
    Object.assign(setOf("personal/cloudflare/acme-two"), { held_kind: "", held: "" });
  });

  test("Replace says what must be ticked before the review", async () => {
    const p = await openItem("client-a/cloudflare/main");
    buttonOf(p, "Replace the token…").click();
    setIn(p, "#cf-item-token-new", "cf-acme-admin-third-0123456789");
    buttonOf(p, "Check with Cloudflare").click();
    await until(() => hasButton(p, "Review…"));
    buttonOf(p, "Review…").click();
    expect(p.querySelector(".cf-replace .error")!.textContent).toContain("Tick each red finding");
    expect(hasButton(p, "Replace with passkey")).toBe(false);
  });
});
