// Cloudflare from the web in happy-dom against the mock: the guided setup (the token's
// permissions and Cloudflare's prefilled form, paste, what Cloudflare says, the account,
// discovery, the editor, one tap), then the item: Configure (the card says what ends), Replace,
// Look up, Remove; and a file-configured broker shown read-only.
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
import { bucketItemId } from "../src/vaultItems";
import { ENDS_ALL } from "../src/cfweb";

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
// Reloads the page starts after a change; teardown waits for them before the mock stops.
const bg: Promise<unknown>[] = [];
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator", "URL"];
const TOKEN = "cf-sentinel-admin-0123456789abcdef";
const TOKEN2 = "cf-sentinel-second-0123456789abcdef";

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out: " + [...(win.document as unknown as Document).querySelectorAll(".error, [role=status]")].map((e) => e.textContent).join(" | "));
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("Cloudflare from the web in a DOM", () => {
  const api = createApi({ base: m.url, fetch: jarFetch() });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  let page: Page;
  let state: VaultState;
  let seal: SealView;
  let catalogue: Catalogue | null = null;
  let sel: string | undefined;
  const body = () => win.document.body as unknown as HTMLElement;
  const buttonOf = (root: ParentNode, text: string) => {
    const b = [...root.querySelectorAll("button")].find((x) => x.textContent === text);
    if (!b) throw new Error("no button " + text + " among " + [...root.querySelectorAll("button")].map((x) => x.textContent).join(" | "));
    return b;
  };
  const hasButton = (root: ParentNode, text: string) => [...root.querySelectorAll("button")].some((x) => x.textContent === text && !x.hidden);
  const fire = (el: Element, ev: string) => el.dispatchEvent(new win.Event(ev) as unknown as Event);
  const reload = async () => {
    state = await api.vaultState!();
    seal = await api.sealStatus!();
    catalogue = (await api.catalogue!()) ?? null;
    page.update(state, seal, catalogue, sel);
  };
  const select = (id: string | undefined) => {
    sel = id;
    page.update(state, seal, catalogue, sel);
  };
  const cfItem = () => bucketItemId(seal.buckets!.find((b) => b.kind === "cf-proxy")!.id);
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
    const host: VaultHost = { api, auth, changed: () => void bg.push(reload()), propose: () => {} };
    page = new (await import("../src/vaultView")).VaultView(host);
    body().append(page.el);
    await reload();
  });
  afterAll(async () => {
    await Promise.allSettled(bg);
    page.clearSecrets();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("a file-configured broker: the item shows its configuration read-only; only Replace and Look up", async () => {
    select(cfItem());
    await until(() => !!page.el.querySelector(".cf-item .cf-config"));
    const item = page.el.querySelector<HTMLElement>(".cf-item")!;
    expect(item.textContent).toContain("set in its configuration file");
    expect(item.textContent).toContain("The personal Cloudflare item belongs to the personal organisation");
    expect(hasButton(item, "Configure…")).toBe(false);
    expect(hasButton(item, "Remove Cloudflare…")).toBe(false);
    expect(hasButton(item, "Replace the token…")).toBe(true);
    expect(item.textContent).toContain("Sealed at seal-import: no details yet");
  });

  test("Add item offers Cloudflare; the guided setup: permissions, paste, what Cloudflare says, the account, discovery, one tap", async () => {
    m.store.vault.cf.mode = "off";
    select("new");
    // Add item offers a Cloudflare API token in any organisation (cfitems.dom.test.ts); while
    // the personal item is not set up, its own setup is pointed to.
    expect(page.el.querySelector<HTMLInputElement>("input#add-type-cloudflare")!.type).toBe("radio");
    const personal = await api.cloudflare!();
    page.update(state, seal, catalogue, undefined, { personal });
    page.update(state, seal, catalogue, "new", { personal });
    expect(page.el.querySelector<HTMLAnchorElement>(".cf-personal-pointer a")!.getAttribute("href")).toBe("#/vault/new-cloudflare-personal");
    select("new-cloudflare-personal");
    await until(() => !!page.el.querySelector(".cf-wizard .gh-step"));
    const w = page.el.querySelector<HTMLElement>(".cf-wizard")!;
    expect(page.el.querySelector(".vault-title h3")!.textContent).toBe("Set up the personal Cloudflare item");
    expect(w.textContent).toContain("The personal Cloudflare item belongs to the personal organisation");
    buttonOf(w, "Start").click();
    // Cloudflare's prefilled form, the checklist and what to leave out.
    const links = [...w.querySelectorAll<HTMLAnchorElement>("a.gh-link")];
    expect(new URL(links[0]!.href).pathname).toBe("/profile/api-tokens");
    expect(JSON.parse(new URL(links[0]!.href).searchParams.get("permissionGroupKeys")!).length).toBeGreaterThan(5);
    expect(links[0]!.target).toBe("_blank");
    expect(w.textContent).toContain("Client IP address filtering");
    expect(w.textContent).toContain("tick by hand");
    expect(w.textContent).toContain("Leave out: API Tokens");
    const tok = w.querySelector<HTMLInputElement>("#cf-token")!;
    expect(tok.type).toBe("password");
    // A token Cloudflare does not accept.
    setIn(w, "#cf-token", "not-a-cloudflare-token");
    buttonOf(w, "Check with Cloudflare").click();
    await until(() => !!w.querySelector(".cf-checked .error"));
    expect(w.querySelector(".cf-checked")!.textContent).toContain("Nothing was stored");
    // The real one: the field is cleared at the click; a red finding must be acknowledged.
    setIn(w, "#cf-token", TOKEN);
    buttonOf(w, "Check with Cloudflare").click();
    expect(tok.value).toBe("");
    await until(() => !!w.querySelector("#cf-ack-api-tokens"));
    const look = buttonOf(w, "Look in this account");
    expect(look.disabled).toBe(true);
    const ack = w.querySelector<HTMLInputElement>("#cf-ack-api-tokens")!;
    ack.checked = true;
    fire(ack, "change");
    expect(look.disabled).toBe(false);
    expect(w.textContent).toContain("Example account");
    look.click();
    await until(() => !!w.querySelector(".cf-object-table input[aria-label$='name']"));
    expect(w.querySelector(".cf-probes")!.textContent).toContain("Zone: Zone Read");
    // Everything the token reaches is offered, ticked, under the names the broker proposes.
    const names = [...w.querySelectorAll<HTMLInputElement>(".cf-object-table input[aria-label$='name']")].map((x) => x.value);
    expect(names).toEqual(["example.com", "example.org", "home-tunnel", "app-db"]);
    expect([...w.querySelectorAll<HTMLInputElement>(".cf-object-table input[type=checkbox]")].every((b) => b.checked)).toBe(true);
    expect(w.querySelector("#cf-zones .cf-count")!.textContent).toBe("2 of 2 ticked");
    // Unticking one leaves it out.
    const org = [...w.querySelectorAll<HTMLTableRowElement>("#cf-zones tbody tr")].find((r) => r.querySelector<HTMLInputElement>("input[aria-label='zone ID']")!.value === "b".repeat(32))!;
    const box = org.querySelector<HTMLInputElement>("input[type=checkbox]")!;
    box.checked = false;
    fire(box, "change");
    expect(w.querySelector("#cf-zones .cf-count")!.textContent).toBe("1 of 2 ticked");
    // The approval page's own hostname is proposed as a protected hostname.
    expect(w.querySelector<HTMLTextAreaElement>("#cf-pah")!.value).toBe(new URL(m.url).hostname);
    setIn(w, "#cf-pah", "id.example.com");
    buttonOf(w, "Review…").click();
    await until(() => hasButton(w, "Set up with passkey"));
    expect(w.querySelector(".cf-ends")!.textContent).toContain("Ends nothing: Cloudflare was not set up");
    buttonOf(w, "Set up with passkey").click();
    await until(() => m.store.vault.cf.mode === "web");
    const cf = m.store.vault.cf;
    expect(cf.config!.zones).toEqual([{ name: "example.com", id: "a".repeat(32) }]);
    expect(cf.config!.tunnels[0]!.name).toBe("home-tunnel");
    expect(cf.config!.d1_databases).toEqual([{ name: "app-db", id: "99999999-8888-7777-6666-555555555555" }]);
    expect(cf.config!.protected_access_hostnames).toEqual(["id.example.com"]);
    expect(cf.token!.status).toBe("active");
    expect(body().innerHTML).not.toContain(TOKEN);
  });

  test("the item: Configure says what ends before the tap; Replace keeps grants; Look up lists the account; Remove", async () => {
    await reload();
    select(cfItem());
    await until(() => !!page.el.querySelector(".cf-item .cf-config") && hasButton(page.el, "Configure…"));
    let item = page.el.querySelector<HTMLElement>(".cf-item")!;
    expect(item.textContent).toContain("example.com");
    m.store.vault.cf.grants = 1; // an agent holds a grant
    buttonOf(item, "Configure…").click();
    setIn(item, "#cf-pdn", "id.example.com");
    buttonOf(item, "Review…").click();
    await until(() => hasButton(item, "Change with passkey"));
    const ends = item.querySelector(".cf-ends")!.textContent!;
    expect(ends).toContain(ENDS_ALL);
    expect(ends).toContain("1 grant");
    buttonOf(item, "Change with passkey").click();
    await until(() => m.store.vault.cf.config!.protected_dns_names.length === 1);

    // Replace with a new token of the same account.
    await until(() => !!page.el.querySelector(".cf-item .cf-config") && hasButton(page.el, "Replace the token…"));
    item = page.el.querySelector<HTMLElement>(".cf-item")!;
    const before = m.store.vault.cf.token!.digest;
    buttonOf(item, "Replace the token…").click();
    setIn(item, "#cf-token-new", TOKEN2);
    buttonOf(item, "Check with Cloudflare").click();
    await until(() => hasButton(item, "Review…"));
    buttonOf(item, "Review…").click();
    await until(() => hasButton(item, "Replace with passkey"));
    expect(item.querySelector(".cf-ends")!.textContent).toContain("grants continue");
    buttonOf(item, "Replace with passkey").click();
    await until(() => m.store.vault.cf.token!.digest !== before);
    expect(m.store.vault.cf.revision).toBe(2);

    // Look up: one tap, the lists.
    await until(() => !!page.el.querySelector(".cf-item .cf-config") && hasButton(page.el, "Look up in Cloudflare (one tap)"));
    item = page.el.querySelector<HTMLElement>(".cf-item")!;
    buttonOf(item, "Look up in Cloudflare (one tap)").click();
    await until(() => hasButton(item, "Look up with passkey"));
    buttonOf(item, "Look up with passkey").click();
    await until(() => (item.textContent ?? "").includes("Cloudflare lists 2 zones"));
    // The zone left out at setup is listed as not named, with the step that adds it.
    expect(item.querySelector(".cf-lookup .cf-new")!.textContent).toContain("example.org");
    expect(hasButton(item, "Add them…")).toBe(true);

    // Remove.
    buttonOf(item, "Remove Cloudflare…").click();
    await until(() => hasButton(item, "Remove with passkey"));
    expect(item.querySelector(".cf-ends")!.textContent).toContain(ENDS_ALL);
    buttonOf(item, "Remove with passkey").click();
    await until(() => m.store.vault.cf.mode === "off");
    expect(body().innerHTML).not.toContain(TOKEN2);
  });

  test("a pin found behind its anchor: Cloudflare held, the item says why, one tap confirms", async () => {
    const cf = m.store.vault.cf;
    Object.assign(cf, { mode: "web", config: { account_id: "0123456789abcdef0123456789abcdef", zones: [{ name: "example.com", id: "a".repeat(32) }], tunnels: [], d1_databases: [], worker_bindings: [], protected_access_hostnames: ["id.example.com"], protected_dns_names: [], traefik_origin: "", traefik_plain_origins: [], email_forward_allow: [], scopes: {} }, token: { kind: "user", token_id: "tok1", digest: "00112233aabbccdd", status: "active", not_before: "", expires_on: "", account_id: "0123456789abcdef0123456789abcdef", checked_at: Date.now() }, grants: 2 });
    cf.rollback = { anchor_repins: 3, anchor_sha256: "f".repeat(64), repins: 2, pinned_sha256: cf.pinned, reason: "the database holds 2 reviewed configuration changes, the broker had applied 3" };
    await reload();
    select(undefined);
    select(cfItem());
    await until(() => !!page.el.querySelector(".cf-item .cf-rollback"));
    const item = page.el.querySelector<HTMLElement>(".cf-item")!;
    expect(item.querySelector(".cf-rollback")!.textContent).toContain("the broker had applied 3");
    // The confirmation is the only change offered while held.
    expect(hasButton(item, "Configure…")).toBe(false);
    expect(hasButton(item, "Replace the token…")).toBe(false);
    expect(hasButton(item, "Remove Cloudflare…")).toBe(false);
    buttonOf(item, "Confirm this configuration…").click();
    await until(() => hasButton(item, "Confirm with passkey"));
    expect(item.querySelector(".cf-ends")!.textContent).toContain(ENDS_ALL);
    buttonOf(item, "Confirm with passkey").click();
    await until(() => cf.rollback === undefined);
  });

  test("a Look up's note: nothing new or gone says so only when every list was answered in full", async () => {
    const { lookupNote } = await import("../src/cloudflarePage");
    const none = { zones: [], tunnels: [], d1_databases: [] };
    const d = { account_id: "a".repeat(32), zones: [{ name: "example.com", id: "a".repeat(32) }], tunnels: [], d1_databases: [], scripts: [], pages_projects: [], r2_buckets: [], kv_namespaces: [], probes: [], notes: [], new: none, gone: none, partial: [] as string[] };
    expect(lookupNote(d).textContent).toContain("Everything Cloudflare lists is named here");
    const part = lookupNote({ ...d, partial: ["tunnels"] }).textContent!;
    expect(part).not.toContain("Everything Cloudflare lists is named here");
    expect(part).toContain("did not list the tunnels in full");
    const fresh = lookupNote({ ...d, new: { ...none, zones: [{ name: "example.org", id: "b".repeat(32) }] } }, () => {});
    expect(fresh.textContent).toContain("example.org");
    expect([...fresh.querySelectorAll("button")].map((b) => b.textContent)).toEqual(["Add them…"]);
  });
});
