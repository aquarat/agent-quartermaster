// The UI itself, in happy-dom against the mock: untrusted text stays text, and the passkey
// prompt starts synchronously inside the tap (Safari's user-gesture rule).
//
// Each test brings the page to the state it needs (signed in, on its page, its own requests)
// and puts back what it changes in the mock, so the tests do not depend on their order.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { startMock } from "../mock/server";
import { ulidTime } from "../src/queue";
import { PLACE_SETTLE_MS } from "../src/ready";
import { SSH_PROFILE_UNBOUND, SSH_UNBOUND_WARNING } from "../src/canonical";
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
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

type AppT = InstanceType<typeof import("../src/app").App>;

describe("App in a DOM", () => {
  const m = startMock({ port: 0, distDir: null });
  // A request for a target with source_address = false, as aqmasd describes it on the card.
  const unbound = m.store.spawnRequest({
    ssh: { principal: "alice@forgejo", target_address: "192.0.2.50", target_port: 2222, target_host: "forgejo", login_user: "git", key_fingerprint: "SHA256:unbound" },
    ttl_requested: 3600, ttl_max: 3600, risk: "high", scoped_facts: { cert_profile: SSH_PROFILE_UNBOUND },
  });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const auth = fakeAuth(m.url);
  let root: HTMLElement;
  let app: AppT;
  let timing: { ms: number };
  const doc = () => win.document as unknown as Document;
  const sheet = () => doc().querySelector<HTMLDialogElement>("dialog.sheet")!;
  const notice = () => root.querySelector<HTMLElement>("#notice")!;
  const warnings = () => root.querySelector<HTMLElement>("#notice-warn")!;
  const button = (el: ParentNode, label: string) => [...el.querySelectorAll<HTMLButtonElement>("button")].find((b) => b.textContent === label);
  const card = (id: string) => root.querySelector<HTMLElement>(`[data-id="${id}"]`);
  const go = (hash: string) => {
    win.location.hash = hash;
    win.dispatchEvent(new win.Event("hashchange"));
  };
  /** Ask the app to poll now (it does when the tab becomes visible). */
  const poke = () => void doc().dispatchEvent(new win.Event("visibilitychange") as unknown as Event);
  const signedIn = () => !!root.querySelector("button.signout");

  /** Signed in, whatever the previous test left. */
  async function signIn(): Promise<void> {
    await until(() => signedIn() || !!root.querySelector("main.signin button.primary"));
    // The options are fetched ahead of the tap; a tap before they arrive asks for another.
    for (let i = 0; i < 100 && !signedIn(); i++) {
      const btn = root.querySelector<HTMLButtonElement>("main.signin button.primary");
      if (btn && !btn.disabled && f.log.some((x) => x.url.endsWith("/api/ui/login/begin"))) btn.click();
      await sleep(50);
    }
    await until(signedIn);
  }
  /** Signed in, on Approvals, with the lists drawn. */
  async function approvals(): Promise<void> {
    await signIn();
    go("#/");
    await until(() => !!root.querySelector("#sec-pending") && !!root.querySelector('.tab[aria-current="page"]')?.textContent?.includes("Approvals"));
  }
  /** A request of this test's own, on the page. */
  async function ownRequest(over: Parameters<typeof m.store.spawnRequest>[0] = {}) {
    const item = m.store.spawnRequest(over);
    // A poll already running drops the poke: poke until it shows.
    await until(() => !!card(item.id) || (poke(), false));
    return item;
  }

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    if (!(G["CSS"] as { escape?: unknown } | undefined)?.escape) G["CSS"] = { escape: (s: string) => s.replace(/[^A-Za-z0-9_-]/g, (c) => "\\" + c) };
    doc().body.innerHTML = '<div id="app"></div>'; // test fixture only
    root = doc().getElementById("app")!;
    const mod = await import("../src/app");
    timing = mod.noticeTiming;
    app = new mod.App(root, api, auth);
    app.start();
  });

  beforeEach(() => {
    if (sheet()?.open) sheet().close();
  });

  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("sign-in: the tap calls navigator.credentials.get before any other await", async () => {
    await approvals();
    const begins = () => f.log.filter((x) => x.url.endsWith("/api/ui/login/begin")).length;
    const n = begins();
    root.querySelector<HTMLButtonElement>("button.signout")!.click();
    await until(() => !!root.querySelector("main.signin button.primary") && begins() > n);
    await sleep(100); // the prefetched login options arrive
    const btn = root.querySelector<HTMLButtonElement>("main.signin button.primary")!;
    const before = auth.gets.length;
    const fetches = f.log.length;
    btn.click();
    expect(auth.gets.length).toBe(before + 1); // synchronous, inside the click
    expect(f.log.length).toBe(fetches); // and no request before it
    await until(() => !!root.querySelector("#sec-pending article"));
  });

  test("untrusted fields render as text, inside the fenced box", async () => {
    await approvals();
    await until(() => !!card("01JDEMO0SSH0ROOT00000002"));
    const c = card("01JDEMO0SSH0ROOT00000002")!;
    expect(c.querySelectorAll("img, script, b, iframe, a").length).toBe(0);
    const agent = c.querySelector(".agent")!;
    expect(agent.textContent).toContain('<img src=x onerror="alert(1)">');
    expect(agent.textContent).toContain("<b>not-bold</b>");
    expect(agent.textContent).toContain("⟨U+202E⟩"); // bidi override made visible
    // The trusted facts are outside it.
    expect(c.querySelector(".target")!.textContent).toBe("root@laptop-2");
    expect(agent.contains(c.querySelector(".target"))).toBe(false);
  });

  test("a certificate that is not bound to the requesting host says so on its card, and only there", async () => {
    await approvals();
    await until(() => !!card(unbound.id));
    const c = card(unbound.id)!;
    expect(c.querySelector(".target")!.textContent).toBe("git@forgejo");
    expect(c.querySelector("p.warn.unbound")!.textContent).toBe(SSH_UNBOUND_WARNING);
    expect(c.querySelector(".risk")!.textContent).toBe("High risk");
    expect(root.querySelectorAll("p.warn.unbound").length).toBe(1);
  });

  test("approve from the card: the text is prepared and shown first, the passkey prompt starts inside the click, no Cancel while signing", async () => {
    await approvals();
    const item = await ownRequest({ requesting_host: "web-1", requesting_address: "192.0.2.10" });
    const c = card(item.id)!;
    // Pointing at the card makes it wanted: its text is prepared.
    c.dispatchEvent(new win.Event("pointerover", { bubbles: true }) as unknown as Event);
    const go = () => card(item.id)!.querySelector<HTMLButtonElement>("button.ready-tap");
    await until(() => !!go() && !go()!.disabled && go()!.textContent === "Approve with passkey");
    // A choice on the card prepares again, for that choice.
    const ttl15 = [...c.querySelectorAll<HTMLInputElement>(`input[name="card-ttl-${item.id}"]`)].find((i) => i.value === "900")!;
    ttl15.checked = true;
    ttl15.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
    await until(() => !go()!.disabled && !!c.querySelector(".ready-signed .headline")?.textContent?.includes("15 min"));
    expect(c.querySelector(".ready-signed .headline")!.textContent).toBe("Approve SSH as alice@db-1 for 15 min, requested by web-1.");
    expect(c.querySelectorAll(".ready-signed .headline bdi").length).toBe(5); // kind, user, target, duration, host: each isolated
    expect(c.querySelector(".ready-signed summary")!.textContent).toBe("What your passkey signs");

    const dlg = sheet();
    const before = auth.gets.length;
    const fetches = f.log.length;
    const old = notice().firstElementChild;
    go()!.click();
    expect(auth.gets.length).toBe(before + 1);
    expect(f.log.length).toBe(fetches);
    expect(dlg.open).toBe(true);
    expect(dlg.querySelector("#sheet-title")!.textContent).toBe("Waiting for your passkey");
    expect(button(dlg, "Cancel")).toBeUndefined();

    // No acknowledgement to tap: the sheet closes by itself and the result is announced in the
    // page's polite live region.
    await until(() => !dlg.open && notice().firstElementChild !== old && notice().textContent!.includes("15 min, requested by web-1"));
    expect(notice().getAttribute("role")).toBe("status");
    expect(notice().getAttribute("aria-live")).toBe("polite");
    expect(notice().querySelector(".notice-word.ok")!.textContent).toBe("Approved:");
    expect(notice().textContent).toContain("Approve SSH as alice@db-1 for 15 min, requested by web-1.");
    expect(notice().textContent).toContain("web-1 can now use alice@db-1");
    expect(notice().querySelector("button")).toBeNull(); // nothing to click
    expect(button(dlg, "Done")).toBeUndefined();
    expect(m.store.applied.at(-1)!.canonical).toMatchObject({ id: item.id, ttl_seconds: 900, target: "db-1" });
  });

  test("after a decision, focus moves to the same button on the next card (a keyboard user works down the queue)", async () => {
    await approvals();
    const next = await ownRequest();
    const first = await ownRequest(); // newest first: above `next`
    const deny = button(card(first.id)!, "Deny…")!;
    deny.focus(); // as a keyboard user who tabbed to it
    deny.click();
    const dlg = sheet();
    await until(() => !!dlg.querySelector("button.confirm"));
    const old = notice().firstElementChild;
    dlg.querySelector<HTMLButtonElement>("button.confirm")!.click();
    await until(() => !dlg.open && notice().firstElementChild !== old && notice().querySelector(".notice-word.neg")?.textContent === "Denied:");
    // The card leaves the list once the page has refreshed; focus goes to the card that took
    // its place, on the same button, never to <body>.
    await until(() => !card(first.id));
    await until(() => doc().activeElement !== doc().body);
    const at = doc().activeElement as HTMLElement;
    expect(at.textContent).toBe("Deny…");
    expect(at.closest("[data-id]")!.getAttribute("data-id")).toBe(next.id);
  });

  /** Two requests of this test's own, one above the other, both ready to approve from their
   * cards and in their places for long enough that a click by pointer counts. */
  let auditBefore: typeof m.store.recent | null = null;
  afterEach(() => {
    // The mock keeps 50 audit rows: put back the ones these tests pushed out.
    if (auditBefore) m.store.recent = auditBefore;
    auditBefore = null;
  });
  async function twoReady() {
    auditBefore = [...m.store.recent];
    // The page forgets where the mouse pointer was in an earlier test (as after a scroll).
    doc().dispatchEvent(new win.Event("wheel") as unknown as Event);
    const above = await ownRequest({ requesting_host: "web-1", requesting_address: "192.0.2.10" });
    const below = await ownRequest({ requesting_host: "build-box", requesting_address: "192.0.2.20" });
    const tap = (id: string) => card(id)!.querySelector<HTMLButtonElement>("button.ready-tap")!;
    for (const x of [above, below]) card(x.id)!.dispatchEvent(new win.Event("pointerover", { bubbles: true }) as unknown as Event);
    await until(() => [above, below].every((x) => !tap(x.id).disabled && tap(x.id).textContent === "Approve with passkey"));
    await sleep(PLACE_SETTLE_MS);
    return { above, below, tap };
  }
  /** The requester withdraws its request (or it expires): gone at the next poll. */
  async function withdrawn(item: { id: string }) {
    const i = m.store.pending.findIndex((p) => p.id === item.id);
    if (i >= 0) m.store.pending.splice(i, 1);
    await until(() => !card(item.id) || (poke(), false));
  }
  /** A click by mouse as a browser reports it (a key press, like click(), has detail 0). */
  const mouseClick = (el: HTMLElement) => void el.dispatchEvent(new win.PointerEvent("click", { bubbles: true, detail: 1, pointerType: "mouse" }) as unknown as Event);

  test("a card that moves up when the one above leaves by itself takes no click by pointer just then", async () => {
    await approvals();
    const { above, below, tap } = await twoReady();
    const before = auth.gets.length;
    await withdrawn(above);
    // The click was aimed at the card that was there a moment ago.
    mouseClick(tap(below.id));
    expect(auth.gets.length).toBe(before);
    expect(sheet().open).toBe(false);
    expect(card(below.id)!.querySelector(".ready-note")!.textContent).toBe("Nothing was signed: this card appeared or moved just before the click. Check that it is the request you meant, then press the button again.");
    expect(tap(below.id).textContent).toBe("Approve with passkey");
    // Once the card has been in its place for a moment, the click counts, for that card.
    await sleep(PLACE_SETTLE_MS);
    const old = notice().firstElementChild;
    mouseClick(tap(below.id));
    expect(auth.gets.length).toBe(before + 1);
    await until(() => !sheet().open && notice().firstElementChild !== old && notice().textContent!.includes("requested by build-box"));
    expect(m.store.applied.at(-1)!.canonical).toMatchObject({ id: below.id, action: "approve" });
  });

  test("a mouse pointer at rest stays aimed at the card it was on: the card the list moved under it takes no click", async () => {
    await approvals();
    const { above, below, tap } = await twoReady();
    const before = auth.gets.length;
    // The pointer rests on the upper card's button while the owner reads the card.
    tap(above.id).dispatchEvent(new win.PointerEvent("pointermove", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
    await withdrawn(above);
    await sleep(PLACE_SETTLE_MS); // however long after
    mouseClick(tap(below.id));
    expect(auth.gets.length).toBe(before);
    expect(sheet().open).toBe(false);
    expect(card(below.id)!.querySelector(".ready-note")!.textContent).toBe("Nothing was signed: the list moved, and this is not the card the pointer was on. Check that it is the request you meant, then press the button again.");
    // Told once: after a moment the same click counts.
    await sleep(PLACE_SETTLE_MS);
    const old = notice().firstElementChild;
    mouseClick(tap(below.id));
    expect(auth.gets.length).toBe(before + 1);
    await until(() => !sheet().open && notice().firstElementChild !== old && notice().textContent!.includes("requested by build-box"));
    expect(m.store.applied.at(-1)!.canonical).toMatchObject({ id: below.id, action: "approve" });
  });

  test("a mouse pointer at rest stays aimed even when two cards above leave one after another", async () => {
    await approvals();
    auditBefore = [...m.store.recent];
    doc().dispatchEvent(new win.Event("wheel") as unknown as Event);
    const above = await ownRequest({ requesting_host: "web-1", requesting_address: "192.0.2.10" });
    const middle = await ownRequest({ requesting_host: "build-box", requesting_address: "192.0.2.20" });
    const third = await ownRequest({ requesting_host: "db-box", requesting_address: "192.0.2.30" });
    const tap = (id: string) => card(id)!.querySelector<HTMLButtonElement>("button.ready-tap")!;
    for (const x of [above, middle, third]) card(x.id)!.dispatchEvent(new win.Event("pointerover", { bubbles: true }) as unknown as Event);
    await until(() => [above, middle, third].every((x) => !tap(x.id).disabled && tap(x.id).textContent === "Approve with passkey"));
    await sleep(PLACE_SETTLE_MS);
    const before = auth.gets.length;
    tap(above.id).dispatchEvent(new win.PointerEvent("pointermove", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
    await withdrawn(above);
    // Browser hit-test reports pointerover on the middle card now under the stationary cursor.
    tap(middle.id).dispatchEvent(new win.PointerEvent("pointerover", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
    await withdrawn(middle);
    await sleep(PLACE_SETTLE_MS);
    // Real browser click sequence: pointerdown, pointerup, then click on the third card now under the cursor.
    tap(third.id).dispatchEvent(new win.PointerEvent("pointerdown", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
    tap(third.id).dispatchEvent(new win.PointerEvent("pointerup", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
    mouseClick(tap(third.id));
    expect(auth.gets.length).toBe(before);
    expect(card(third.id)!.querySelector(".ready-note")!.textContent).toBe("Nothing was signed: the list moved, and this is not the card the pointer was on. Check that it is the request you meant, then press the button again.");
    await withdrawn(third);
  }, 15_000);

  test("after the owner's own approval the next card moves up under the pointer and takes the next click once it has settled", async () => {
    await approvals();
    const { above, below, tap } = await twoReady();
    tap(above.id).dispatchEvent(new win.PointerEvent("pointermove", { bubbles: true, pointerType: "mouse" }) as unknown as Event);
    let old = notice().firstElementChild;
    mouseClick(tap(above.id));
    await until(() => !sheet().open && notice().firstElementChild !== old && notice().textContent!.includes("requested by web-1"));
    await until(() => !card(above.id));
    const before = auth.gets.length;
    // A second click that was meant for the first card does not land on the next one.
    mouseClick(tap(below.id));
    expect(auth.gets.length).toBe(before);
    expect(card(below.id)!.querySelector(".ready-note")!.textContent).toContain("appeared or moved just before the click");
    // The owner expects the list to move up: no need to move the pointer away first.
    await sleep(PLACE_SETTLE_MS);
    old = notice().firstElementChild;
    mouseClick(tap(below.id));
    expect(auth.gets.length).toBe(before + 1);
    await until(() => !sheet().open && notice().firstElementChild !== old && notice().textContent!.includes("requested by build-box"));
    expect(m.store.applied.at(-1)!.canonical).toMatchObject({ id: below.id, action: "approve" });
  });

  test("when the focused card leaves by itself, focus goes to the card that took its place, never to its Approve with passkey", async () => {
    await approvals();
    const { above, below, tap } = await twoReady();
    const before = auth.gets.length;
    tap(above.id).focus(); // as a keyboard user who tabbed to it
    await withdrawn(above);
    await until(() => doc().activeElement !== doc().body);
    // On the card, so the next key press signs nothing; Tab goes on to its buttons.
    const at = doc().activeElement as HTMLElement;
    expect(at.textContent).not.toBe("Approve with passkey");
    expect(at.tagName).toBe("ARTICLE");
    expect(at.getAttribute("data-id")).toBe(below.id);
    expect(at.getAttribute("tabindex")).toBe("-1");
    expect(tap(below.id).disabled).toBe(false);
    expect(auth.gets.length).toBe(before);
    // A button that opens a confirmation first still moves to the same button (see the test above).
    button(card(below.id)!, "Deny…")!.focus();
    const third = await ownRequest();
    await withdrawn(below);
    await until(() => doc().activeElement !== doc().body);
    expect((doc().activeElement as HTMLElement).textContent).toBe("Deny…");
    expect((doc().activeElement as HTMLElement).closest("[data-id]")!.getAttribute("data-id")).toBe(third.id);
    await withdrawn(third);
  });

  test("a denial may carry a reason for the agent; an approval has no reason box", async () => {
    await approvals();
    const item = await ownRequest();
    button(card(item.id)!, "Approve…")?.click();
    let dlg = sheet();
    if (button(card(item.id)!, "Approve…")) {
      await until(() => !!dlg.querySelector("button.confirm"));
      expect(dlg.querySelector("textarea[data-reason]")).toBeNull();
      button(dlg, "Cancel")!.click();
      await until(() => !dlg.open);
    }
    button(card(item.id)!, "Deny…")!.click();
    dlg = sheet();
    await until(() => !!dlg.querySelector("button.confirm"));
    const box = dlg.querySelector<HTMLTextAreaElement>("textarea[data-reason]")!;
    expect(dlg.querySelector(".reason-field label")!.textContent).toBe("Reason for the agent (optional)");
    expect(box.maxLength).toBe(500);
    box.value = "That machine is not part of the brief.\n";
    dlg.querySelector<HTMLButtonElement>("button.confirm")!.click();
    await until(() => !dlg.open);
    expect(m.store.applied.some((a) => a.canonical["id"] === item.id && a.canonical["action"] === "deny")).toBe(true);
    expect(m.store.notes.at(-1)).toEqual({ path: `/api/ui/requests/${item.id}/decide`, note: "That machine is not part of the brief." });
  });

  test("a page change that closes the sheet while the passkey is out still reports what was signed", async () => {
    await approvals();
    const item = await ownRequest();
    button(card(item.id)!, "Deny…")!.click();
    const dlg = sheet();
    await until(() => !!dlg.querySelector("button.confirm"));
    const old = notice().firstElementChild;
    dlg.querySelector<HTMLButtonElement>("button.confirm")!.click();
    go("#/help"); // closes the sheet under the signing
    expect(dlg.open).toBe(false);
    await until(() => !!notice() && notice().firstElementChild !== old && notice().querySelector(".notice-word.neg")?.textContent === "Denied:");
    expect(m.store.applied.some((a) => a.canonical["id"] === item.id && a.canonical["action"] === "deny")).toBe(true);
  });

  test("Check this: a status other than the one signed stays as a warning until dismissed", async () => {
    await approvals();
    const item = await ownRequest();
    const apply = api.apply;
    api.apply = async (...a: Parameters<typeof apply>) => {
      api.apply = apply;
      return { ...((await apply(...a)) as object), status: "expired" };
    };
    try {
      button(card(item.id)!, "Deny…")!.click();
      const dlg = sheet();
      await until(() => !!dlg.querySelector("button.confirm"));
      const n = warnings().children.length;
      dlg.querySelector<HTMLButtonElement>("button.confirm")!.click();
      await until(() => !dlg.open && warnings().children.length === n + 1);
      const w = warnings().lastElementChild as HTMLElement;
      expect(w.querySelector(".notice-word")!.textContent).toBe("Check this:");
      expect(w.textContent).toContain('reports the request as "expired", not "denied"');
      expect(w.getAttribute("data-tone")).toBe("warn");
      // It does not go by itself.
      const was = timing.ms;
      timing.ms = 30;
      try {
        app.notify(["an ordinary result after it"]);
        await sleep(120);
      } finally {
        timing.ms = was;
      }
      expect(w.isConnected).toBe(true);
      button(w, "Dismiss")!.click();
      expect(w.isConnected).toBe(false);
    } finally {
      api.apply = apply;
    }
  });

  test("ordinary results go by themselves after 8 s, not while hovered, and an older timer never clears a newer one", async () => {
    await approvals();
    expect(timing.ms).toBe(8000);
    const was = timing.ms;
    timing.ms = 100;
    try {
      app.notify(["first"]);
      expect(notice().textContent).toBe("first");
      await sleep(60);
      app.notify(["second"]); // the first one's timer would fire at 100 ms
      await sleep(60);
      expect(notice().textContent).toBe("second");
      await sleep(100);
      expect(notice().textContent).toBe("");
      // The pointer on it holds it; leaving lets it go.
      app.notify(["held"]);
      notice().dispatchEvent(new win.Event("mouseenter") as unknown as Event);
      await sleep(200);
      expect(notice().textContent).toBe("held");
      notice().dispatchEvent(new win.Event("mouseleave") as unknown as Event);
      await until(() => notice().textContent === "", 1000);
    } finally {
      timing.ms = was;
    }
  });

  test("a warning is not replaced by an ordinary result, survives a sign-in, and Dismiss puts focus on main", async () => {
    await approvals();
    app.notify(["kept warning"], "warn");
    app.notify(["ordinary after it"]);
    expect(warnings().textContent).toContain("kept warning");
    expect(notice().textContent).toBe("ordinary after it");
    expect(warnings().getAttribute("aria-live")).toBe("assertive");
    // Out and back in: the warning is still there, the ordinary result is not.
    root.querySelector<HTMLButtonElement>("button.signout")!.click();
    await until(() => !!root.querySelector("main.signin"));
    await signIn();
    await until(() => !!warnings()?.isConnected);
    expect(warnings().textContent).toContain("kept warning");
    expect(notice().textContent).toBe("");
    const w = [...warnings().children].find((x) => x.textContent!.includes("kept warning")) as HTMLElement;
    const dismiss = button(w, "Dismiss")!;
    dismiss.focus();
    dismiss.click();
    expect(w.isConnected).toBe(false);
    expect(doc().activeElement).toBe(root.querySelector("main"));
  });

  test("a high-risk request keeps the sheet, and offers no auto-approval", async () => {
    await approvals();
    await until(() => !!card(unbound.id));
    // No ready button on the card: "Approve…" opens the sheet's "check, then confirm".
    expect(card(unbound.id)!.querySelector("button.ready-tap")).toBeNull();
    expect(button(card(unbound.id)!, "Approve…")).toBeDefined();
    const mod = await import("../src/app");
    expect(mod.oneClick(unbound as never)).toBe(false);
    const c = mod.approveChoices(unbound as never);
    expect(c.el!.querySelectorAll('input[name*="-ttl-"]').length).toBeGreaterThan(0);
    expect(c.el!.querySelectorAll('input[name*="-standing-"]').length).toBe(0);
    expect(c.read()).toMatchObject({ action: "approve", ttl_seconds: 3600, standing_hours: 0 });
  });

  test("passkeys: listed with authenticator, sync state and this-device; hostile nicknames stay text", async () => {
    await approvals();
    expect(root.querySelector("#sec-passkeys")).toBeNull();
    const pk = m.store.passkeys[1]!;
    const name = pk.info.nickname;
    const evil = '<img src=x onerror="alert(3)">‮key';
    pk.info.nickname = evil;
    try {
      go("#/security");
      await until(() => !!root.querySelector("#sec-passkeys article") && [...root.querySelectorAll("#sec-passkeys .pk-name")].some((n) => n.textContent!.includes("onerror")), 8000);
      const tiles = [...root.querySelectorAll<HTMLElement>("#sec-passkeys article.pk")];
      expect(tiles.length).toBe(3);
      expect(root.querySelectorAll("img, script, iframe").length).toBe(0);
      expect(tiles[1]!.querySelector(".pk-name")!.textContent).toBe('<img src=x onerror="alert(3)">⟨U+202E⟩key');
      expect(tiles[0]!.textContent).toContain("This device");
      expect(tiles[0]!.textContent).toContain("Synced");
      expect(tiles[2]!.textContent).toContain("Device-bound");
      expect(tiles[2]!.textContent).toContain("Security Key NFC by Yubico");
    } finally {
      pk.info.nickname = name;
    }
  });

  test("rename sheet: confirmation text comes from the canonical", async () => {
    await signIn();
    go("#/security");
    await until(() => root.querySelectorAll("#sec-passkeys article.pk").length >= 3, 8000);
    const tile = [...root.querySelectorAll<HTMLElement>("#sec-passkeys article.pk")].find((t) => t.textContent!.includes("YubiKey on keyring"))!;
    button(tile, "Rename…")!.click();
    const dlg = sheet();
    await until(() => !!dlg.querySelector("input#pk-rename"));
    const input = dlg.querySelector<HTMLInputElement>("input#pk-rename")!;
    expect(input.value).toBe("YubiKey on keyring");
    input.value = "Desk key";
    button(dlg, "Continue")!.click();
    await until(() => !!dlg.querySelector("button.confirm"));
    expect(dlg.querySelector(".headline")!.textContent).toMatch(/^Rename the passkey YubiKey on keyring \(id [0-9A-F]{6}\) to Desk key\.$/);
    dlg.close();
  });

  test("adding a passkey: after the new passkey is created the sheet closes by itself", async () => {
    await signIn();
    go("#/security");
    await until(() => !!root.querySelector("#sec-passkeys article") && !!button(root.querySelector("#sec-passkeys")!, "Add a passkey"), 8000);
    const count = m.store.passkeys.length;
    try {
      const add = button(root.querySelector("#sec-passkeys")!, "Add a passkey")!;
      add.focus();
      add.click();
      const dlg = sheet();
      await until(() => !!dlg.querySelector("input#pk-new-name"));
      dlg.querySelector<HTMLInputElement>("input#pk-new-name")!.value = "Spare key";
      button(dlg, "Continue")!.click();
      await until(() => !!dlg.querySelector("button.confirm"));
      dlg.querySelector<HTMLButtonElement>("button.confirm")!.click();
      // Creating the passkey is its own tap (the browser needs a gesture for it), not a notice.
      await until(() => !!button(dlg, "Create the new passkey"));
      const creates = auth.creates.length;
      const old = notice().firstElementChild;
      button(dlg, "Create the new passkey")!.click();
      expect(auth.creates.length).toBe(creates + 1);
      await until(() => !dlg.open && notice().firstElementChild !== old && notice().textContent!.includes("Spare key"));
      expect(notice().querySelector(".notice-word.ok")!.textContent).toBe("Passkey added.");
      expect(notice().querySelector("button")).toBeNull();
      // Back where the owner started (the list was redrawn with the new passkey, so the button
      // is a new one with the same label).
      await until(() => (doc().activeElement as HTMLElement | null)?.textContent === "Add a passkey" && doc().activeElement!.isConnected);
    } finally {
      m.store.passkeys.splice(count);
    }
  });

  test("activity: day groups, kinds as text + icon, filters, untrusted detail as text", async () => {
    await approvals();
    expect(root.querySelector("#sec-recent")).toBeNull();
    // The owner's own rename with markup in the nickname (an audit row of this test's own).
    const evil = '<img src=x onerror="alert(3)">‮key';
    m.store.audit("owner", "passkey_rename", "passkey:" + m.store.passkeys[1]!.info.id, `to=${JSON.stringify(evil)}`);
    go("#/activity");
    await until(() => !!root.querySelector("#sec-recent"));
    const sec = root.querySelector<HTMLElement>("#sec-recent")!;
    await until(() => !!sec.querySelector(".ev-day"));
    const days = [...sec.querySelectorAll(".ev-day-h")].map((x) => x.textContent);
    expect(days[0]).toBe("Today");
    expect(days).toContain("Yesterday");
    // Every row has a glyph (aria-hidden) and words; colour is never alone.
    for (const row of sec.querySelectorAll(".ev")) {
      expect(row.querySelector(".ev-glyph svg")!.getAttribute("aria-hidden")).toBe("true");
      expect(row.querySelector(".ev-label")!.textContent!.length).toBeGreaterThan(0);
    }
    // The hostile detail in the seed is text inside the unverified fence, once expanded.
    const hostile = [...sec.querySelectorAll<HTMLElement>(".ev")].find((r) => r.classList.contains("ev-request") && r.querySelector(".ev-more")!.textContent!.includes("onerror"))!;
    expect(hostile).toBeTruthy();
    const toggle = hostile.querySelector<HTMLButtonElement>(".ev-toggle")!;
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    toggle.click();
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(hostile.querySelector<HTMLElement>(".ev-more")!.hidden).toBe(false);
    expect(hostile.querySelector(".ev-detail .agent-label")!.textContent).toContain("unverified");
    expect(sec.querySelectorAll("img, script, b").length).toBe(0);
    // The owner's own rename row (nickname with markup) is plain text too, not fenced.
    const own = [...sec.querySelectorAll<HTMLElement>(".ev-passkey")].find((r) => r.querySelector(".ev-more")!.textContent!.includes("onerror"))!;
    expect(own.querySelector(".ev-detail-plain")!.textContent).toContain('<img src=x onerror=\\"alert(3)\\">');

    // Filters: pressed state and rows.
    const btn = (id: string) => root.querySelector<HTMLButtonElement>(`.filters [data-filter="${id}"]`)!;
    btn("passkeys").click();
    expect(btn("passkeys").getAttribute("aria-pressed")).toBe("true");
    expect(btn("all").getAttribute("aria-pressed")).toBe("false");
    const labels = [...sec.querySelectorAll(".ev-label")].map((x) => x.textContent);
    expect(labels.length).toBeGreaterThan(0);
    for (const l of labels) expect(["Signed in", "Signed out", "Passkey added", "Passkey renamed", "Passkey removed", "Enroll code made", "Clone warning"]).toContain(l!);
    btn("hosts").click();
    expect([...sec.querySelectorAll(".actor")].some((a) => a.classList.contains("actor-host"))).toBe(true);
    btn("all").click();
  });

  test("activity rows link to their cards on Approvals", async () => {
    await signIn();
    go("#/activity");
    await until(() => !!root.querySelector("#sec-recent .ev-jump"));
    const jump = root.querySelector<HTMLButtonElement>("#sec-recent .ev-jump")!;
    expect(jump.getAttribute("aria-label")).toMatch(/^Show the .+ card$/);
    jump.click();
    // The card is on another tab: the address becomes the same #r=ID the CLI prints.
    expect(win.location.hash).toMatch(/^#r=[A-Za-z0-9_-]+$/);
    win.dispatchEvent(new win.Event("hashchange"));
    await until(() => root.querySelectorAll(".focus").length === 1);
    expect(root.querySelector(".focus")!.closest("#sec-pending, #sec-enroll, #sec-grants, #sec-standing")).toBeTruthy();
    expect(root.querySelector('.tab[aria-current="page"]')!.textContent).toContain("Approvals");
  });

  test("Help uses live values and every displayed command has a copy button", async () => {
    await signIn();
    go("#/help");
    await until(() => !!root.querySelector('[data-platform="aqmas-linux-arm64"] pre'));
    expect(root.querySelector("#sec-passkeys")).toBeNull();
    expect(root.textContent).toContain("https://agent.example.com:8443");
    expect(root.textContent).toContain("sha256:" + "0".repeat(64));
    expect(root.querySelectorAll("pre").length).toBe(root.querySelectorAll(".command button").length);
    // The install blocks carry the broker's own hashes for the release it runs.
    const block = root.querySelector('[data-platform="aqmas-linux-arm64"] pre')!.textContent!;
    expect(block).toContain("'https://github.com/example/agent-quartermaster/releases/download/v1.2.3/aqmas-linux-arm64'");
    expect(block).toContain("echo '" + "b".repeat(64) + "  aqmas-linux-arm64' | sha256sum -c -");
    expect(root.querySelector(".install-check")!.getAttribute("data-check")).toBe("broker");
  });

  test("waiting cards are oldest first, and polling leaves the list alone", async () => {
    await approvals();
    const older = await ownRequest();
    await new Promise((r) => setTimeout(r, 5)); // a later ID
    const newer = await ownRequest();
    await until(() => !!card(newer.id));
    const ids = [...root.querySelectorAll<HTMLElement>("#sec-pending [data-id]")].map((e) => e.dataset["id"]);
    expect(ids.indexOf(older.id)).toBeLessThan(ids.indexOf(newer.id));
    // Every waiting card is in the one list, whatever its kind, in the order it was asked for.
    const times = [...root.querySelectorAll<HTMLElement>("#sec-pending .list > [data-queue]")].map((e) => ulidTime(e.dataset["id"] ?? ""));
    expect(times.filter((t) => !Number.isNaN(t))).toEqual([...times.filter((t) => !Number.isNaN(t))].sort((a, b) => a - b));
    // The tick's check for a deferred render sees no touch: no redraw.
    const first = card(newer.id);
    await new Promise((r) => setTimeout(r, 1200));
    expect(card(newer.id)).toBe(first);
  });

  test("an enrolment waiting is in the waiting list; with nothing at all, the list says so", async () => {
    await approvals();
    const all = m.store.pending;
    const enrolment = all.find((p) => p.kind === "enrollment")!;
    expect(enrolment).toBeDefined();
    await until(() => !!root.querySelector(`#sec-pending [data-queue="enroll"][data-id="${enrolment.id}"]`));
    expect(root.querySelector("#sec-enroll")).toBeNull();
    expect(root.querySelector("#sec-pending p.empty")).toBeNull();
  });
});
