// Settings → Notifications in happy-dom against the mock: what each kind of browser is told,
// the permission prompt only on the Enable click, "This browser" in the list, test and
// remove, keeping the registration in step, ntfy, the section on the Settings page, and the
// one-time offer on the Approvals page.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { createApi } from "../src/api";
import { NotificationOffer, NotificationsPanel, OFFER_ARM_MS, endpointHash, openFromMessage, type PushEnv, type PushSubLike } from "../src/notifications";
import { fromB64url } from "../src/pushPayload";
import { startMock } from "../mock/server";
import { fakeAuth, jarFetch } from "./helpers";

const win = new Window({ url: "http://localhost/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "CSS", "HTMLElement", "HTMLDialogElement", "Node"];

async function until(cond: () => boolean, ms = 5000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

const p256dh = () => {
  const jwk = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
  return Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]).toString("base64url");
};

interface Fake {
  env: PushEnv;
  asked: number;
  keys: Uint8Array[];
  sub: PushSubLike | null;
  remembered: string | null;
  offered: boolean;
  permission: NotificationPermission;
  newSub(endpoint: string): PushSubLike;
}
let seq = 0;
function fakeEnv(o: { supported?: boolean; ios?: boolean; standalone?: boolean; permission?: NotificationPermission; grant?: NotificationPermission } = {}): Fake {
  const f: Fake = {
    asked: 0,
    keys: [],
    sub: null,
    remembered: null,
    offered: false,
    permission: o.permission ?? "default",
    newSub(endpoint) {
      const keys = { p256dh: p256dh(), auth: randomBytes(16).toString("base64url") };
      const s: PushSubLike = {
        endpoint,
        toJSON: () => ({ endpoint, keys }),
        unsubscribe: async () => {
          if (f.sub === s) f.sub = null;
          return true;
        },
      };
      return s;
    },
    env: {
      supported: () => o.supported ?? true,
      ios: () => o.ios ?? false,
      standalone: () => o.standalone ?? false,
      permission: () => f.permission,
      requestPermission: async () => {
        f.asked++;
        f.permission = o.grant ?? "granted";
        return f.permission;
      },
      subscription: async () => f.sub,
      subscribe: async (key) => {
        f.keys.push(key);
        f.sub = f.newSub(`https://push.example.net/sub/${++seq}`);
        return f.sub;
      },
      label: () => "Firefox on Linux",
      remembered: () => f.remembered,
      remember: (v) => void (f.remembered = v),
      offered: () => f.offered,
      markOffered: () => void (f.offered = true),
    },
  };
  return f;
}

describe("Settings → Notifications", () => {
  const m = startMock({ port: 0, distDir: null, seed: false });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const n = m.store.notifications;
  let doc: Document;
  const button = (el: ParentNode, label: string) => [...el.querySelectorAll<HTMLButtonElement>("button")].find((b) => b.textContent === label);
  const panel = async (fake: Fake) => {
    const p = new NotificationsPanel(api, fake.env);
    doc.body.replaceChildren(p.el);
    await p.load();
    return p.el;
  };
  const idle = (el: HTMLElement) => until(() => [...el.querySelectorAll("button")].every((b) => !b.disabled) && el.querySelector(".notify-status")!.textContent !== "");

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    doc = win.document as unknown as Document;
    await f(m.url + "/mock/login", { redirect: "manual" });
    n.rateLimit = false;
  });
  beforeEach(() => {
    n.subs = [];
    n.sent = [];
    n.available = true;
    n.ntfy = { configured: true, host: "ntfy.example.com", source: "config" };
    n.apple = { available: false, channel: "production:com.example.approvals", max: 16, devices: [] };
    n.audited = [];
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("a browser without Web Push is told so and offered nothing", async () => {
    const el = await panel(fakeEnv({ supported: false }));
    expect(el.querySelector(".notify-here")!.textContent).toContain("This browser cannot receive push notifications");
    expect(button(el, "Enable notifications on this browser")).toBeUndefined();
  });

  test("iPhone and iPad: only from the Home Screen", async () => {
    for (const fake of [fakeEnv({ supported: false, ios: true }), fakeEnv({ ios: true, standalone: false })]) {
      const el = await panel(fake);
      expect(el.querySelector(".notify-here")!.textContent).toContain("only when aqmas is opened from the Home Screen: Share → Add to Home Screen");
      expect(button(el, "Enable notifications on this browser")).toBeUndefined();
      expect(fake.asked).toBe(0);
    }
    const home = await panel(fakeEnv({ ios: true, standalone: true }));
    expect(button(home, "Enable notifications on this browser")).toBeDefined();
  });

  test("blocked in the browser's settings", async () => {
    const el = await panel(fakeEnv({ permission: "denied" }));
    expect(el.querySelector(".notify-here .warn")!.textContent).toContain("blocked for this site");
    expect(button(el, "Enable notifications on this browser")).toBeUndefined();
  });

  test("a broker mode without Web Push", async () => {
    n.available = false;
    const el = await panel(fakeEnv());
    expect(el.querySelector(".notify-here")!.textContent).toContain("without Web Push");
    expect(el.querySelector(".notify-list")).toBeNull();
    expect(el.querySelector(".notify-ntfy")).not.toBeNull();
  });

  test("Enable asks for permission only on the click, subscribes with the broker's key and marks this browser", async () => {
    const fake = fakeEnv();
    const el = await panel(fake);
    expect(fake.asked).toBe(0);
    expect(el.textContent).toContain("Browsers that get notifications (0 of 10)");
    button(el, "Enable notifications on this browser")!.click();
    await idle(el);
    expect(fake.asked).toBe(1);
    expect([...fake.keys[0]!]).toEqual([...fromB64url(n.vapid)]);
    expect(n.subs.length).toBe(1);
    expect(n.subs[0]!.label).toBe("Firefox on Linux");
    expect(fake.remembered).toBe(fake.sub!.endpoint);
    expect(el.querySelector(".notify-status")!.textContent).toContain("Notifications are on for this browser");
    const row = el.querySelector<HTMLElement>(`.notify-sub[data-id="${n.subs[0]!.id}"]`)!;
    expect(row.classList.contains("current")).toBe(true);
    expect(row.querySelector(".badge.this")!.textContent).toBe("This browser");
    expect(row.textContent).toContain("push.example.net");
    expect(row.textContent).toContain("not yet");
    expect(button(el, "Turn off on this browser")).toBeDefined();

    // Test: the broker sends it, the row shows the delivery.
    button(el, "Send a test notification")!.click();
    await idle(el);
    expect(n.sent).toEqual([n.subs[0]!.id]);
    expect(el.querySelector(".notify-status")!.textContent).toContain("Test sent");
    expect(el.querySelector(".notify-sub")!.textContent).not.toContain("not yet");

    // A refused test says what the push service answered, and the row shows the failure.
    n.nextTestStatus = 403;
    button(el.querySelector(".notify-sub")!, "Test")!.click();
    await idle(el);
    expect(el.querySelector(".notify-status")!.textContent).toContain("HTTP 403");
    expect(el.querySelector(".notify-status")!.classList.contains("error")).toBe(true);
    expect(el.querySelector(".notify-sub .warn")!.textContent).toContain("(HTTP 403)");

    // Turn off: the browser unsubscribes and the broker forgets it.
    button(el, "Turn off on this browser")!.click();
    await idle(el);
    expect(fake.sub).toBeNull();
    expect(fake.remembered).toBeNull();
    expect(n.subs).toEqual([]);
    expect(button(el, "Enable notifications on this browser")).toBeDefined();
  });

  test("permission refused at the prompt: nothing is registered", async () => {
    const fake = fakeEnv({ grant: "denied" });
    const el = await panel(fake);
    button(el, "Enable notifications on this browser")!.click();
    await idle(el);
    expect(n.subs).toEqual([]);
    expect(el.querySelector(".notify-status")!.textContent).toContain("blocked");
  });

  test("a rotated endpoint is registered again; one removed elsewhere is turned off here", async () => {
    const fake = fakeEnv({ permission: "granted" });
    fake.sub = fake.newSub("https://push.example.net/old");
    fake.remembered = "https://push.example.net/old";
    const first = await api.pushSubscribe!({ endpoint: "https://push.example.net/old", keys: fake.sub.toJSON().keys as { p256dh: string; auth: string }, label: "Safari on iPad" });
    // The browser replaced the subscription while no page was open: a re-registration that
    // names the old endpoint, so the entry (id, label) stays and nothing new is announced.
    fake.sub = fake.newSub("https://push.example.net/new");
    let el = await panel(fake);
    expect(n.subs.map((s) => [s.id, s.endpoint, s.label])).toEqual([[(first as { id: string }).id, "https://push.example.net/new", "Safari on iPad"]]);
    expect(fake.remembered).toBe("https://push.example.net/new");
    expect(el.querySelectorAll(".notify-sub.current").length).toBe(1);
    // Removed from another device: this browser stops too.
    await api.pushRemove!(n.subs.find((s) => s.endpoint.endsWith("/new"))!.id);
    el = await panel(fake);
    expect(fake.sub).toBeNull();
    expect(fake.remembered).toBeNull();
    expect(button(el, "Enable notifications on this browser")).toBeDefined();
  });

  test("a subscription this page did not make is left alone", async () => {
    const fake = fakeEnv({ permission: "granted" });
    fake.sub = fake.newSub("https://push.example.net/foreign");
    await panel(fake);
    expect(fake.sub).not.toBeNull();
    expect(n.subs).toEqual([]);
  });

  test("another browser's row: remove it", async () => {
    await api.pushSubscribe!({ endpoint: "https://fcm.example.com/x", keys: { p256dh: p256dh(), auth: randomBytes(16).toString("base64url") }, label: "Chrome on Android" });
    const fake = fakeEnv();
    const el = await panel(fake);
    const row = el.querySelector<HTMLElement>(".notify-sub")!;
    expect(row.textContent).toContain("Chrome on Android");
    expect(row.querySelector(".badge.this")).toBeNull();
    button(row, "Remove")!.click();
    await idle(el);
    expect(n.subs).toEqual([]);
    expect(el.querySelector(".notify-status")!.textContent).toBe("Removed Chrome on Android.");
  });

  describe("iPhones and iPads with Apple alerts", () => {
    test("not shown without an Apple provider", async () => {
      n.addAppleDevice();
      const el = await panel(fakeEnv());
      expect(el.querySelector(".notify-apple")).toBeNull();
      expect(el.textContent).not.toContain("Apple alerts");
    });

    test("each device: reference, environment, times and where it was registered from; never its installation id", async () => {
      n.apple.available = true;
      const a = n.addAppleDevice({ installation: "00112233445566778899aabbccddeeff", created_at: "2026-12-01T10:00:00Z", updated_at: "2026-12-05T08:30:00Z", from: "203.0.113.9 (NL)" });
      // A row an earlier build stored, on the sandbox channel the broker no longer sends to.
      const old = n.addAppleDevice({ channel: "sandbox:com.example.approvals", installation: "ffeeddccbbaa99887766554433221100", created_at: undefined, updated_at: undefined, from: undefined });
      const el = await panel(fakeEnv());
      const list = el.querySelector<HTMLElement>(".notify-apple")!;
      expect(list.querySelector("h3")!.textContent).toBe("iPhones and iPads that get Apple alerts (1 of 16)");
      expect(list.textContent).toContain("cannot tell which of them, if any, is the device you are holding");
      const row = list.querySelector<HTMLElement>(`.notify-apple-device[data-id="${a.id}"]`)!;
      expect(row.querySelector("h4")!.textContent).toBe("iPhone or iPad apple:DDEEFF");
      expect(row.textContent).toContain("production (com.example.approvals)");
      expect(row.textContent).toContain("203.0.113.9 (NL)");
      expect(row.querySelector("time[datetime='2026-12-01T10:00:00Z']")).not.toBeNull();
      expect(row.querySelector("time[datetime='2026-12-05T08:30:00Z']")).not.toBeNull();
      expect(row.classList.contains("inactive")).toBe(false);
      // No "This device": a browser cannot know which installation it runs beside.
      expect(el.querySelector(".notify-apple .badge")).toBeNull();
      expect(el.innerHTML).not.toContain(a.installation);
      expect(el.innerHTML).not.toContain(old.installation);
      const stale = list.querySelector<HTMLElement>(`.notify-apple-device[data-id="${old.id}"]`)!;
      expect(stale.classList.contains("inactive")).toBe(true);
      expect(stale.textContent).toContain("None: the broker now sends to production:com.example.approvals.");
      expect(stale.textContent).toContain("not recorded");
    });

    test("Remove deletes only that device, says so, and leaves the browsers alone", async () => {
      n.apple.available = true;
      const a = n.addAppleDevice({ installation: "0123456789abcdef0123456789abc123" });
      const b = n.addAppleDevice({ installation: "0123456789abcdef0123456789abc456" });
      await api.pushSubscribe!({ endpoint: "https://fcm.example.com/keep", keys: { p256dh: p256dh(), auth: randomBytes(16).toString("base64url") }, label: "Chrome on Android" });
      const el = await panel(fakeEnv());
      button(el.querySelector<HTMLElement>(`.notify-apple-device[data-id="${a.id}"]`)!, "Remove")!.click();
      await idle(el);
      expect(n.apple.devices.map((d) => d.id)).toEqual([b.id]);
      expect(n.audited).toEqual([["apple_remove", "apple:ABC123", "channel=production:com.example.approvals via=settings"]]);
      expect(n.subs.length).toBe(1);
      expect(el.querySelector(".notify-status")!.textContent).toBe("Removed apple:ABC123. If the app on it turns alerts on again, that is announced as a new device.");
      expect(el.querySelectorAll(".notify-apple-device").length).toBe(1);
      expect(el.querySelectorAll(".notify-sub").length).toBe(1);
    });

    test("a device removed meanwhile: the broker's answer is shown and the list reloads", async () => {
      n.apple.available = true;
      const a = n.addAppleDevice();
      const el = await panel(fakeEnv());
      n.apple.devices = [];
      button(el.querySelector<HTMLElement>(".notify-apple-device")!, "Remove")!.click();
      await idle(el);
      expect(el.querySelector(".notify-status")!.classList.contains("error")).toBe(true);
      expect(el.querySelector(`.notify-apple-device[data-id="${a.id}"]`)).toBeNull();
      expect(el.querySelector(".notify-apple .empty")!.textContent).toBe("None yet.");
    });
  });

  test("at the limit, Enable is off and says why", async () => {
    n.max = 1;
    await api.pushSubscribe!({ endpoint: "https://fcm.example.com/y", keys: { p256dh: p256dh(), auth: randomBytes(16).toString("base64url") }, label: "Chrome on Android" });
    const el = await panel(fakeEnv());
    expect(button(el, "Enable notifications on this browser")!.disabled).toBe(true);
    expect(el.textContent).toContain("1 browsers already get notifications");
    n.max = 10;
  });

  test("ntfy: where it sends (host only) and a test; or how to set it up", async () => {
    let el = await panel(fakeEnv());
    const card = el.querySelector<HTMLElement>(".notify-ntfy")!;
    expect(card.textContent).toContain("Sends to ntfy.example.com (from the bastion configuration)");
    button(card, "Send a test to ntfy")!.click();
    await idle(el);
    expect(n.sent).toEqual(["ntfy"]);
    expect(el.querySelector(".notify-status")!.textContent).toBe("Test sent to ntfy.");
    n.ntfy = { configured: true, host: "ntfy.example.com", source: "database" };
    el = await panel(fakeEnv());
    expect(el.querySelector(".notify-ntfy")!.textContent).toContain("(stored in the broker's database)");
    n.ntfy.configured = false;
    el = await panel(fakeEnv());
    const how = el.querySelector<HTMLElement>(".notify-ntfy")!;
    expect(how.textContent).toContain("Not set up");
    expect(how.textContent).toContain("[ntfy] topic_url");
    expect(how.textContent).toContain("aqmasd notice-topic");
    expect(button(how, "Send a test to ntfy")).toBeUndefined();
  });

  describe("the one-time offer", () => {
    const offer = async (fake: Fake) => {
      const said: [string, boolean][] = [];
      const o = new NotificationOffer(api, fake.env, { done: (t, bad) => void said.push([t, bad]) });
      doc.body.replaceChildren(o.el);
      await o.load();
      // The buttons arm a moment after the card appears.
      if (o.el.querySelector("button")) await until(() => !button(o.el, "Not now")!.disabled);
      return { el: o.el, said };
    };
    const settled = (said: unknown[]) => until(() => said.length > 0);

    test("offered once: nothing is asked until Turn on, which enables this browser", async () => {
      const fake = fakeEnv();
      const { el, said } = await offer(fake);
      expect(el.querySelector(".notify-offer h2")!.textContent).toBe("Get a notification for each new request?");
      expect(fake.asked).toBe(0);
      button(el, "Turn on notifications")!.click();
      await settled(said);
      expect(fake.asked).toBe(1);
      expect([...fake.keys[0]!]).toEqual([...fromB64url(n.vapid)]);
      expect(n.subs.length).toBe(1);
      expect(fake.remembered).toBe(fake.sub!.endpoint);
      expect(fake.offered).toBe(true);
      expect(said).toEqual([["Notifications are on for this browser. Settings → Notifications sends a test.", false]]);
      expect(el.children.length).toBe(0);
      // Never again on this browser.
      expect((await offer(fake)).el.children.length).toBe(0);
    });

    test("the buttons arm only a moment after the card appears", async () => {
      const fake = fakeEnv();
      const o = new NotificationOffer(api, fake.env);
      doc.body.replaceChildren(o.el);
      await o.load();
      expect(button(o.el, "Not now")!.disabled).toBe(true);
      expect(button(o.el, "Turn on notifications")!.disabled).toBe(true);
      await until(() => !button(o.el, "Not now")!.disabled, OFFER_ARM_MS + 2000);
    });

    test("not drawn once its page is gone", async () => {
      const o = new NotificationOffer(api, fakeEnv().env);
      doc.body.replaceChildren();
      await o.load();
      expect(o.el.children.length).toBe(0);
    });

    test("answered in another tab meanwhile: Not now just closes it", async () => {
      const fake = fakeEnv();
      const { el, said } = await offer(fake);
      fake.offered = true;
      button(el, "Not now")!.click();
      expect(el.children.length).toBe(0);
      expect(said).toEqual([]);
    });

    test("Not now ends the offer without asking", async () => {
      const fake = fakeEnv();
      const { el, said } = await offer(fake);
      button(el, "Not now")!.click();
      expect(fake.asked).toBe(0);
      expect(fake.offered).toBe(true);
      expect(n.subs).toEqual([]);
      expect(said[0]![1]).toBe(false);
      expect(el.children.length).toBe(0);
      expect((await offer(fake)).el.children.length).toBe(0);
    });

    test("refused at the prompt: nothing is registered, and it is not offered again", async () => {
      for (const grant of ["denied", "default"] as const) {
        const fake = fakeEnv({ grant });
        const { el, said } = await offer(fake);
        button(el, "Turn on notifications")!.click();
        await settled(said);
        expect(n.subs).toEqual([]);
        expect(fake.offered).toBe(true);
        expect(said[0]![1]).toBe(false);
        expect(said[0]![0]).toContain("Settings → Notifications can turn them on later.");
      }
    });

    test("a broker error is a warning, and the offer is still over", async () => {
      const fake = fakeEnv();
      const { el, said } = await offer(fake);
      // The list was not full when the card was drawn; it is by the click.
      n.max = 0;
      button(el, "Turn on notifications")!.click();
      await settled(said);
      n.max = 10;
      expect(said[0]![1]).toBe(true);
      expect(said[0]![0]).toContain("Settings → Notifications can try again.");
      expect(fake.offered).toBe(true);
    });

    test("not made where it cannot work, or where this browser is on already", async () => {
      const none = async (fake: Fake) => {
        expect((await offer(fake)).el.children.length).toBe(0);
        expect(fake.asked).toBe(0);
      };
      await none(fakeEnv({ supported: false }));
      await none(fakeEnv({ ios: true, standalone: false }));
      await none(fakeEnv({ permission: "denied" }));
      const answered = fakeEnv();
      answered.offered = true;
      await none(answered);
      // Turned on from this page before, though its endpoint has since rotated (not listed):
      // on already; Settings registers the new endpoint.
      const rotated = fakeEnv({ permission: "granted" });
      rotated.sub = rotated.newSub("https://push.example.net/rotated");
      rotated.remembered = "https://push.example.net/before";
      await none(rotated);
      expect(rotated.offered).toBe(true);
      n.available = false;
      await none(fakeEnv());
      n.available = true;
      n.max = 1;
      await api.pushSubscribe!({ endpoint: "https://fcm.example.com/z", keys: { p256dh: p256dh(), auth: randomBytes(16).toString("base64url") }, label: "Chrome on Android" });
      await none(fakeEnv());
      n.max = 10;
      n.subs = [];
      // Turned on before the offer existed: on already, and the offer is marked made.
      const on = fakeEnv({ permission: "granted" });
      on.sub = on.newSub("https://push.example.net/on");
      on.remembered = on.sub.endpoint;
      await api.pushSubscribe!({ endpoint: on.sub.endpoint, keys: on.sub.toJSON().keys as { p256dh: string; auth: string }, label: "Firefox on Linux" });
      await none(on);
      expect(on.offered).toBe(true);
      // Allowed for the site but not subscribed (removed elsewhere): offered.
      const allowed = fakeEnv({ permission: "granted" });
      expect((await offer(allowed)).el.querySelector(".notify-offer")).not.toBeNull();
      // An iPhone Home Screen app is a browser of its own.
      expect((await offer(fakeEnv({ ios: true, standalone: true }))).el.querySelector(".notify-offer")).not.toBeNull();
    });

    test("Enable under Settings ends the offer too", async () => {
      const fake = fakeEnv();
      const el = await panel(fake);
      button(el, "Enable notifications on this browser")!.click();
      await idle(el);
      expect(fake.offered).toBe(true);
    });
  });

  test("a notification click opens only the fixed addresses", () => {
    win.location.hash = "";
    openFromMessage({ type: "aqmas-open", url: "/#r=ABC" });
    expect(win.location.hash).toBe("#r=ABC");
    openFromMessage({ type: "aqmas-open", url: "/#/settings" });
    expect(win.location.hash).toBe("#/settings");
    for (const bad of [{ type: "aqmas-open", url: "https://evil.example/#r=x" }, { type: "aqmas-open", url: "/#/vault" }, { type: "other", url: "/#r=X" }, null, "x"]) {
      openFromMessage(bad);
      expect(win.location.hash).toBe("#/settings");
    }
  });
});

describe("the Settings page", () => {
  const m = startMock({ port: 0, distDir: null, seed: false });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const auth = fakeAuth(m.url);
  let root: HTMLElement;

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    if (!(G["CSS"] as { escape?: unknown } | undefined)?.escape) G["CSS"] = { escape: (s: string) => s.replace(/[^A-Za-z0-9_-]/g, (c) => "\\" + c) };
    const doc = win.document as unknown as Document;
    win.happyDOM.setURL(m.url + "/");
    doc.body.innerHTML = '<div id="app"></div>'; // test fixture only
    root = doc.getElementById("app")!;
    const { App } = await import("../src/app");
    new App(root, api, auth).start();
    await until(() => !!root.querySelector("button.primary") && f.log.some((x) => x.url.endsWith("/api/ui/login/begin")));
    await new Promise((r) => setTimeout(r, 50));
    root.querySelector<HTMLButtonElement>("button.primary")!.click();
    await until(() => !!root.querySelector("main.sections"));
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("Notifications is the first section, and says what this browser can do", async () => {
    win.location.hash = "#/settings";
    win.dispatchEvent(new win.Event("hashchange"));
    await until(() => !!root.querySelector("#sec-notifications .notify-ntfy"));
    expect(root.querySelector("main section")!.id).toBe("sec-notifications");
    const sec = root.querySelector<HTMLElement>("#sec-notifications")!;
    // happy-dom has no Push API: the page says so instead of offering a button.
    expect(sec.querySelector(".notify-here")!.textContent).toContain("cannot receive push notifications");
    expect(sec.querySelector(".notify-ntfy")!.textContent).toContain("ntfy.example.com");
    expect(f.log.some((x) => x.url.endsWith("/api/ui/notifications"))).toBe(true);
  });
});
