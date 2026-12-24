// Cloudflare cards in a DOM (happy-dom) against the mock: plain words from the page's own
// scope table, cf.admin loud, the standing offer only where allowed, revoke of a Cloudflare grant.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { mockPendingCloudflare, startMock } from "../mock/server";
import { fakeAuth, jarFetch } from "./helpers";

const win = new Window({ url: "http://localhost/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "CSS", "HTMLElement", "HTMLDialogElement", "Node"];

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("Cloudflare cards", () => {
  const m = startMock({ port: 0, distDir: null });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const auth = fakeAuth(m.url);
  let root: HTMLElement;
  let doc: Document;
  // Extra items the tests need, added before the first render.
  const tokenStanding = m.store.spawnCloudflare({ ...mockPendingCloudflare("cf.pages", { project: "shopfront" }, "token"), standing_allowed: true });
  const unknown = m.store.spawnCloudflare({ ...mockPendingCloudflare("cf.read"), scope: "cf.mystery", title: "Mystery" });
  // One exact call (Forgejo #25), with the note the broker puts on a credential call.
  const oneCall = m.store.spawnCloudflare(
    { ...mockPendingCloudflare("cf.call", { method: "POST", path: "/user/tokens" }), risk: "admin", notes: ["This call creates or returns a credential that works outside aqmas: a new API token. Ending the grant does not revoke it; only Cloudflare can (delete or roll it there)."] },
    { ttl_requested: 900, ttl_max: 3600 },
  );
  // One that passes a guard rail (round 2 of #25).
  const passCall = m.store.spawnCloudflare({ ...mockPendingCloudflare("cf.call", { method: "POST", override: "access-protected-hostname", path: "/accounts/x/access/apps" }), risk: "admin" }, { ttl_requested: 900, ttl_max: 900 });
  // Two items whose titles are the same in two organisations: only the signed slugs tell them apart.
  const facts = (org: string, account: string) => ({ org_id: "1".repeat(32), org_slug: org, org_title: "Acme", service_id: "2".repeat(32), service_slug: "cloudflare", service_title: "Cloudflare", set_id: "3".repeat(32), set_slug: "main", set_title: "Main", account_id: account, resource_ids: "", ip_condition: "" });
  const twinA = m.store.spawnCloudflare({ ...mockPendingCloudflare("cf.read"), item: "client-a/cloudflare/main", account_id: "a".repeat(32), account_name: "Acme Ltd", token_digest: "0011223344556677" }, { scoped_facts: facts("client-a", "a".repeat(32)) });
  const twinB = m.store.spawnCloudflare({ ...mockPendingCloudflare("cf.read"), item: "client-b/cloudflare/main", account_id: "b".repeat(32), account_name: "Acme Ltd", token_digest: "8899aabbccddeeff" }, { scoped_facts: facts("client-b", "b".repeat(32)) });

  const card = (id: string) => root.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
  const dialog = () => doc.querySelector("dialog")!;
  const notice = () => root.querySelector<HTMLElement>("#notice")!;
  /** Where an approval is decided: an ordinary card itself, once its text is prepared (decision
   * 261210-140000-01); a high-risk or break-glass one in the sheet, at its confirmation. */
  async function openApprove(id: string): Promise<HTMLElement> {
    dialog()?.close();
    const c = card(id);
    const ready = c.querySelector<HTMLButtonElement>("button.ready-tap");
    if (ready) {
      c.dispatchEvent(new win.Event("pointerover", { bubbles: true }) as unknown as Event);
      await until(() => !ready.disabled && ready.textContent === "Approve with passkey");
      return c;
    }
    c.querySelector<HTMLButtonElement>("button.approve")!.click();
    await until(() => !!dialog().querySelector('input[name*="-ttl-"]') && !!dialog().querySelector("button.confirm"));
    return dialog();
  }
  /** Its approve button: the card's ready one, or the sheet's confirm. */
  const approveIn = (el: HTMLElement) => el.querySelector<HTMLButtonElement>("button.ready-tap, button.confirm")!;

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    if (!(G["CSS"] as { escape?: unknown } | undefined)?.escape) G["CSS"] = { escape: (s: string) => s.replace(/[^A-Za-z0-9_-]/g, (c) => "\\" + c) };
    doc = win.document as unknown as Document;
    doc.body.innerHTML = '<div id="app"></div>'; // test fixture only
    root = doc.getElementById("app")!;
    await completeLogin(api, auth, await prepareLogin(api));
    const { App } = await import("../src/app");
    new App(root, api, auth).start();
    await until(() => !!root.querySelector('[data-id="01JDEMO0CF0ADMIN000000012"]'));
  });

  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("Cloudflare item cards: the signed path and account, and the account name and token digest as unsigned context", () => {
    const a = card(twinA.id).textContent!, b = card(twinB.id).textContent!;
    expect(a).toContain("client-a/cloudflare/main");
    expect(b).toContain("client-b/cloudflare/main");
    expect(a).not.toContain("client-b/cloudflare/main");
    expect(a).toContain("a".repeat(32));
    expect(b).toContain("b".repeat(32));
    for (const [t, digest] of [[a, "0011223344556677"], [b, "8899aabbccddeeff"]] as const) {
      expect(t).toContain("Acme Ltd (context, not signed)");
      expect(t).toContain(`${digest} (context, not signed)`);
    }
    // The mock's item request is bound as the broker binds it: the signed path and account.
    const item = card("01JDEMO0CF0ITEM0ACME00016").textContent!;
    expect(item).toContain("client-a/cloudflare/main");
    expect(item).not.toContain("(not signed)");
    // A personal request without a signed binding says its item and account are not signed.
    expect(card("01JDEMO0CF0DNS0EDIT000009").textContent!).toContain("personal/dns-cdn/proxy (not signed)");
  });

  test("an item request is approved over its v2 text, which leads with the signed path and account", async () => {
    const el = await openApprove("01JDEMO0CF0ITEM0ACME00016");
    expect(el.querySelector(".headline")!.textContent).toContain("client-a/cloudflare/main (Client A › Cloudflare › Acme production), account acce55acce55acce55acce55acce55ac");
    approveIn(el).click();
    await until(() => !dialog().open && !!notice().querySelector(".notice-word.ok"));
    expect(m.store.applied.at(-1)!.canonical).toMatchObject({ v: 2, scope: "cf.dns.edit", org_slug: "client-a", set_slug: "main", account_id: "acce55acce55acce55acce55acce55ac" });
    expect(m.store.grants.find((g) => g.item === "client-a/cloudflare/main")).toBeTruthy();
  });

  test("a DNS card reads in plain words, each parameter on its own", () => {
    const c = card("01JDEMO0CF0DNS0EDIT000009");
    expect(c.querySelector("h3.target")!.textContent).toBe("Edit DNS records in zone example.net (only names matching *.example.net)");
    expect(c.querySelectorAll("h3.target bdi").length).toBe(2);
    expect(c.querySelector(".badge")!.textContent).toBe("High risk");
    expect(c.querySelector(".badge")!.classList.contains("risk-high")).toBe(true);
    const facts = [...c.querySelectorAll(".facts dt")].map((d) => [d.textContent, d.nextElementSibling!.textContent]);
    expect(facts).toContainEqual(["Zone", "example.net"]);
    expect(facts).toContainEqual(["Only DNS names", "*.example.net"]);
    expect(facts).toContainEqual(["Mode", "Through the aqmas proxy (no secret leaves aqmas)"]);
    expect(facts).toContainEqual(["Scope", "cf.dns.edit"]);
    // The Ref and the host are on the top line, as on every card.
    expect(c.querySelector(".card-top .card-ref")!.textContent).toBe("Ref 000009");
    expect(c.querySelector(".card-top .card-from .host-name")).not.toBeNull();
    expect(c.querySelector(".agent")!.textContent).toContain("Add a CNAME");
    expect(c.classList.contains("cf-admin")).toBe(false);
    expect(c.querySelector(".scope-details")!.textContent).toContain("Cannot:");
  });

  test("cf.admin is loud", () => {
    const c = card("01JDEMO0CF0ADMIN000000012");
    expect(c.classList.contains("cf-admin")).toBe(true);
    expect(c.querySelector(".badge.risk-admin")!.textContent).toBe("Break-glass");
    expect(c.querySelector(".breakglass")!.textContent).toMatch(/BREAK-GLASS: full Cloudflare access for 1 hour, everything except the deny-list/);
    expect(c.getAttribute("aria-label")).toMatch(/^Break-glass Cloudflare request/);
    expect(c.querySelector("button.approve")!.textContent).toBe("Approve break-glass…");
  });

  test("a token card shows the server's permissions and notes, and the page's own warning", () => {
    const c = card("01JDEMO0CF0WORKER0TOKEN11");
    const box = c.querySelector(".token-box")!;
    expect(box.textContent).toContain("A real API token leaves aqmas");
    expect([...box.querySelectorAll(".perms li")].map((l) => l.textContent)).toContain("Workers Routes Write (zone example.net)");
    expect(box.querySelector(".notes")!.textContent).toMatch(/ANY Worker/);
    expect(box.querySelector(".warn")!.textContent).toMatch(/ANY Worker on the account/);
    const mode = [...c.querySelectorAll(".facts dt")].find((d) => d.textContent === "Mode")!.nextElementSibling!.textContent;
    expect(mode).toBe("Real API token, usable only from 203.0.113.7/32");
  });

  test("approve sheet: standing offered for a proxy scope that allows it, TTLs within ttl_max", async () => {
    const dlg = await openApprove("01JDEMO0CF0DNS0EDIT000009");
    expect(dlg.querySelectorAll('input[name*="-standing-"]').length).toBe(4);
    for (const i of dlg.querySelectorAll<HTMLInputElement>('input[name*="-ttl-"]')) expect(Number(i.value)).toBeLessThanOrEqual(28800);
  });

  test("no standing offer for token mode (even if the server says allowed) or cf.admin; cf.admin TTLs never above 1 h", async () => {
    let dlg = await openApprove("01JDEMO0CF0WORKER0TOKEN11");
    expect(dlg.querySelectorAll('input[name*="-standing-"]').length).toBe(0);
    dlg = await openApprove(tokenStanding.id);
    expect(dlg.querySelectorAll('input[name*="-standing-"]').length).toBe(0);
    dlg = await openApprove("01JDEMO0CF0ADMIN000000012");
    expect(dlg.querySelectorAll('input[name*="-standing-"]').length).toBe(0);
    const ttls = [...dlg.querySelectorAll<HTMLInputElement>('input[name*="-ttl-"]')].map((i) => Number(i.value));
    expect(Math.max(...ttls)).toBe(3600);
    expect(dlg.querySelector("#sheet-title")!.textContent).toBe("Break-glass: check, then confirm");
  });

  test("cf.admin confirmation is loud, then the passkey prompt starts inside the tap", async () => {
    const dlg = await openApprove("01JDEMO0CF0ADMIN000000012");
    expect(dlg.querySelector("#sheet-title")!.textContent).toBe("Break-glass: check, then confirm");
    expect(dlg.querySelector(".headline")!.classList.contains("loud")).toBe(true);
    expect(dlg.querySelector(".headline")!.textContent).toBe(
      "Approve Cloudflare for agenthost: use the WHOLE Cloudflare account (break-glass: everything except the deny-list) for 1 hour, through the aqmas proxy (no secret leaves aqmas).",
    );
    expect(dlg.querySelector("p.breakglass")!.textContent).toMatch(/^BREAK-GLASS/);
    expect(dlg.querySelector(".badge.risk-admin")).toBeTruthy();
    const before = auth.gets.length;
    const fetches = f.log.length;
    dlg.querySelector<HTMLButtonElement>("button.confirm")!.click();
    expect(auth.gets.length).toBe(before + 1);
    expect(f.log.length).toBe(fetches);
    await until(() => !dialog().open && !!notice().querySelector(".notice-word.ok"));
    expect(notice().textContent).toContain("agenthost has the Cloudflare grant cf.admin");
    expect(m.store.applied.at(-1)!.canonical).toMatchObject({ scope: "cf.admin", ttl_seconds: 3600, standing_hours: 0 });
  });

  test("confirmation lists each parameter separately", async () => {
    const el = await openApprove("01JDEMO0CF0TUNNEL00000010");
    expect([...el.querySelectorAll(".cf-details li")].map((l) => l.textContent)).toEqual(["Tunnel: main", "Mode: through the aqmas proxy"]);
    dialog().close();
  });

  test("cf.call: a red card naming the call, with the broker's note, and no don't ask again", async () => {
    const c = card(oneCall.id);
    expect(c.classList.contains("high")).toBe(true);
    expect(c.querySelector(".breakglass")!.textContent).toMatch(/^ONE CALL: exactly this method and path/);
    expect(c.querySelector(".cf-call-note")!.textContent).toContain("Ending the grant does not revoke it");
    const facts = [...c.querySelectorAll(".facts dt")].map((d) => [d.textContent, d.nextElementSibling!.textContent]);
    expect(facts).toContainEqual(["Method", "POST"]);
    expect(facts).toContainEqual(["Path", "/user/tokens"]);
    const dlg = await openApprove(oneCall.id);
    expect(dlg.querySelectorAll('input[name*="-standing-"]').length).toBe(0);
  });

  test("cf.call that passes a guard rail: the card names the guard and what it protects", () => {
    const c = card(passCall.id);
    expect(c.classList.contains("high")).toBe(true);
    expect(c.textContent).toContain("ONE CALL: exactly this method and path, for up to 15 minutes.");
    expect(c.querySelector(".cf-guard-pass")!.textContent).toBe("PASSES GUARD RAIL access-protected-hostname: it protects the protected hostnames (the identity provider's, at least) never get an Access app, which would break every login, and an Access app that is on one is not changed, deleted or given other policies.");
  });

  test("an unknown scope: Approve is disabled and the card says why", () => {
    const c = card(unknown.id);
    expect(c.querySelector("h3.target")!.textContent).toBe("Unknown Cloudflare scope cf.mystery");
    expect(c.querySelector(".warn")!.textContent).toMatch(/no description of the Cloudflare scope "cf.mystery"/);
    expect(c.querySelector<HTMLButtonElement>("button.approve")!.disabled).toBe(true);
  });

  test("Cloudflare grants and standing approvals are listed; a grant revokes with its own wording", async () => {
    // Wait for the poll after the admin approval to list the new grant.
    await new Promise((r) => setTimeout(r, 50));
    const g = card("01JDEMO0CFGRANT0READ00008");
    expect(g.querySelector("h3")!.textContent).toBe("Read the Cloudflare configuration (allow-listed reads only)");
    const st = card("01JDEMO0CFSTANDING0000013");
    expect(st.querySelector("h3")!.textContent).toBe("Edit DNS records in zone example.net");
    const facts = [...st.querySelectorAll(".facts dt")].map((d) => [d.textContent, d.nextElementSibling!.textContent]);
    expect(facts).toContainEqual(["Zone", "example.net"]);
    expect(facts).toContainEqual(["Mode", "Through the aqmas proxy"]);

    dialog()?.close();
    g.querySelector<HTMLButtonElement>("button.deny")!.click();
    const dlg = dialog();
    await until(() => !!dlg.querySelector("button.confirm"));
    expect(dlg.querySelector(".headline")!.textContent).toBe("Revoke agenthost's Cloudflare access: read the Cloudflare configuration (allow-listed reads only).");
    dlg.querySelector<HTMLButtonElement>("button.confirm")!.click();
    await until(() => !dlg.open && notice().querySelector(".notice-word.neg")?.textContent === "Revoked:");
    expect(notice().textContent).toContain("The aqmas proxy refuses it from the next call.");
    expect(m.store.applied.at(-1)!.canonical).toMatchObject({ object: "grant", kind: "cloudflare", scope: "cf.read" });
  });

  test("Cloudflare activity rows: own glyphs and colours, a cloud mark, their own filter", async () => {
    win.location.hash = "#/activity";
    win.dispatchEvent(new win.Event("hashchange"));
    await until(() => !!root.querySelector("#sec-recent"));
    const sec = root.querySelector<HTMLElement>("#sec-recent")!;
    await until(() => !!sec.querySelector(".ev-cf"));
    const rows = [...sec.querySelectorAll<HTMLElement>(".ev")];
    const row = (label: string) => rows.find((r) => r.querySelector(".ev-label")!.textContent === label)!;
    expect(row("Cloudflare auto-approved").classList.contains("ev-auto")).toBe(true);
    expect(row("Cloudflare write").classList.contains("ev-cfwrite")).toBe(true);
    expect(row("Cloudflare refused").classList.contains("ev-warning")).toBe(true);
    expect(row("Token minted").classList.contains("ev-token")).toBe(true);
    // The owner's approval of cf.admin earlier in this file, and the revoke of the cf.read grant.
    expect(row("Cloudflare approved").classList.contains("ev-approve")).toBe(true);
    for (const r of rows.filter((x) => x.classList.contains("ev-cf"))) {
      expect(r.querySelector(".ev-glyph .cf-mark")!.getAttribute("aria-hidden")).toBe("true");
      expect(r.querySelector(".ev-label")!.textContent).toMatch(/Cloudflare|Token/);
    }
    // SSH rows carry no cloud mark.
    expect(rows.filter((x) => !x.classList.contains("ev-cf")).every((r) => !r.querySelector(".cf-mark"))).toBe(true);
    const btn = (id: string) => root.querySelector<HTMLButtonElement>(`.filters [data-filter="${id}"]`)!;
    btn("cloudflare").click();
    const shown = [...sec.querySelectorAll<HTMLElement>(".ev")];
    expect(shown.length).toBeGreaterThan(3);
    expect(shown.every((r) => r.classList.contains("ev-cf"))).toBe(true);
    btn("all").click();
  });
});
