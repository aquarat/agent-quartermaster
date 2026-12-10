// Settings → Notifications, "Phones subscribe at" (docs/NOTIFICATIONS.md): the owner's address
// phones subscribe at, beside the topic URL the broker publishes to. The card says what it is
// for, checks a typed address as the broker does, changes or clears it with a passkey tap over
// a text it checks first (unsealed and sealed broker), and the revealed subscription then uses
// it for the server and both links while the topic name stays the publish URL's.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { NotificationsPanel, expectedNtfySubscribeAt, ntfySubscription, subscribeAddress, type PushEnv } from "../src/notifications";
import { fakeAuth, jarFetch } from "./helpers";

const GLOBALS = ["window", "document", "location", "CSS", "HTMLElement", "HTMLDialogElement", "Node", "Event", "KeyboardEvent", "navigator"];
const TOPIC = "aqmas-0123456789abcdef0123456789abcdef";
const LAN = `http://192.0.2.7:8080/${TOPIC}`;

describe("subscribeAddress (mirrors the broker's rule)", () => {
  test("normal form: lower-case scheme and host, no default port, no trailing slash", () => {
    for (const [raw, value] of [
      ["", ""],
      ["  https://ntfy.example.com/  ", "https://ntfy.example.com"],
      ["HTTPS://NTFY.Example.COM", "https://ntfy.example.com"],
      ["https://ntfy.example.com:443", "https://ntfy.example.com"],
      ["http://192.0.2.7:8080/", "http://192.0.2.7:8080"],
      ["https://example.com/ntfy/", "https://example.com/ntfy"],
      ["https://bücher.example", "https://xn--bcher-kva.example"],
      // Numeric hosts come out dotted, the only numeric form the broker takes.
      ["https://0x7f.1", "https://127.0.0.1"],
      ["https://2130706433:8443", "https://127.0.0.1:8443"],
      ["https://[2001:DB8:0:0::1]:8443/", "https://[2001:db8::1]:8443"],
    ] as const) {
      const a = subscribeAddress(raw);
      expect([a.value, a.problem]).toEqual([value, ""]);
    }
    expect(subscribeAddress("http://192.0.2.7:8080").plain).toBe(true);
    expect(subscribeAddress("https://ntfy.example.com").plain).toBe(false);
  });
  test("what the broker refuses is said at once", () => {
    for (const [raw, says] of [
      ["ntfy.example.com", "Start with https://"],
      ["ftp://ntfy.example.com", "Start with https://"],
      ["https://user:pass@ntfy.example.com", "No user name or password"],
      ["https://ntfy.example.com/?auth=QmFzaWM", "no query (such as auth=)"],
      ["https://ntfy.example.com/#x", "no fragment"],
      ["https://ntfy.example.com/a b", "path prefix"],
      ["https://ntfy_example.com", "host name"],
      ["https://" + "a".repeat(260) + ".example", "At most 256"],
      // Forms the broker refuses although a browser would rewrite them into something else.
      ["https://[::ffff:1.2.3.4]", "IPv4-mapped"],
      ["https://[0:0:0:0:0:ffff:c000:207]:8443", "IPv4-mapped"],
      ["https://ntfy.example.com:0", "Port 0"],
      ["http://192.0.2.7:0/ntfy", "Port 0"],
    ] as const) {
      const a = subscribeAddress(raw);
      expect(a.value).toBe("");
      expect(a.problem).toContain(says);
    }
  });
});

describe("ntfySubscription with an address phones subscribe at", () => {
  test("server and links use it; the topic name and the URL stay the publish URL's", () => {
    const s = ntfySubscription(LAN, "https://ntfy.example.com")!;
    expect(s).toEqual({ url: LAN, host: "ntfy.example.com", topic: TOPIC, server: "https://ntfy.example.com", web: `https://ntfy.example.com/${TOPIC}`, deepLink: `ntfy://ntfy.example.com/${TOPIC}`, credentials: false });
    // Under a path: no deep link; http: secure=false; ntfy.sh is the app's default.
    const p = ntfySubscription(LAN, "https://example.com/ntfy")!;
    expect([p.server, p.deepLink, p.web]).toEqual(["https://example.com/ntfy", "", `https://example.com/ntfy/${TOPIC}`]);
    expect(ntfySubscription(`https://ntfy.example.com/${TOPIC}`, "http://192.0.2.8:8080")!.deepLink).toBe(`ntfy://192.0.2.8:8080/${TOPIC}?secure=false`);
    expect(ntfySubscription(LAN, "https://ntfy.sh")!.server).toBe("");
    // A publish path prefix does not carry over to the subscribe address.
    expect(ntfySubscription(`http://192.0.2.7/ntfy/${TOPIC}`, "https://ntfy.example.com")!.deepLink).toBe(`ntfy://ntfy.example.com/${TOPIC}`);
  });
  test("credentials in the publish URL are still noticed and in no link", () => {
    const s = ntfySubscription(`http://broker:s3cret@192.0.2.7/${TOPIC}?auth=QmFzaWM`, "https://ntfy.example.com")!; // public-check: allow[secret-url-credentials] (a made-up fixture)
    expect(s.credentials).toBe(true);
    for (const l of [s.web, s.deepLink, s.server]) expect(l).not.toMatch(/auth|s3cret/);
  });
});

const quiet: PushEnv = {
  supported: () => false,
  ios: () => false,
  standalone: () => false,
  permission: () => "default",
  requestPermission: async () => "default",
  subscription: async () => null,
  subscribe: async () => Promise.reject(Error("no")),
  label: () => "test",
  remembered: () => null,
  remember: () => undefined,
  offered: () => true,
  markOffered: () => undefined,
};

for (const sealed of [false, true]) {
  describe(`Phones subscribe at (${sealed ? "sealed" : "unsealed"} broker)`, () => {
    const m = startMock({ port: 0, distDir: null, vault: sealed });
    const win = new Window({ url: m.url + "/" });
    const G = globalThis as Record<string, unknown>;
    const saved: Record<string, unknown> = {};
    const api = createApi({ base: m.url, fetch: jarFetch() });
    const auth = fakeAuth(m.url);
    const rp = new URL(m.url).hostname;
    const n = m.store.notifications;
    let seal: { installation: string; epoch: string } | null = null;
    const button = (el: ParentNode, label: string) => [...el.querySelectorAll<HTMLButtonElement>("button")].find((b) => b.textContent === label);
    const status = (el: HTMLElement) => el.querySelector(".notify-status")!;
    const idle = async (el: HTMLElement) => {
      const t0 = Date.now();
      while ([...el.querySelectorAll("button")].some((b) => b.disabled && b.textContent !== "Save with a passkey") || status(el).textContent === "") {
        if (Date.now() - t0 > 5000) throw new Error("timed out");
        await new Promise((r) => setTimeout(r, 10));
      }
    };
    const section = (el: HTMLElement) => el.querySelector<HTMLElement>(".notify-subscribe-at")!;
    const type = (el: HTMLElement, text: string) => {
      const input = el.querySelector<HTMLInputElement>("#notify-subscribe-input")!;
      input.value = text;
      input.dispatchEvent(new Event("input"));
      return { hint: el.querySelector<HTMLElement>(".notify-subscribe-hint")!, save: button(el, "Save with a passkey")! };
    };
    const panel = async (hooks = true) => {
      const p = new NotificationsPanel(api, quiet, hooks ? { reveal: { auth, seal: () => seal, rp } } : {});
      (win.document.body as unknown as HTMLElement).replaceChildren(p.el);
      await p.load();
      return p.el;
    };
    /** Set through the card: open the form, type, save with one tap. */
    const setVia = async (el: HTMLElement, address: string) => {
      button(el, section(el).querySelector(".notify-subscribe-address") ? "Change…" : "Set the address phones subscribe at…")!.click();
      type(el, address).save.click();
      await idle(el);
    };
    beforeAll(async () => {
      for (const k of GLOBALS) {
        saved[k] = G[k];
        G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
      }
      await completeLogin(api, auth, await prepareLogin(api));
      if (sealed) {
        const s = await api.sealStatus!();
        seal = { installation: s.installation, epoch: s.epoch };
      }
      n.ntfy = { configured: true, host: "192.0.2.7", source: "config" };
      n.topicUrl = LAN;
    });
    afterAll(async () => {
      await win.happyDOM.abort();
      win.close();
      m.stop();
      for (const k of GLOBALS) G[k] = saved[k];
    });

    test("not set: phones use the publish server; why one might set it; one button", async () => {
      const s = section(await panel());
      expect(s.querySelector("h4")!.textContent).toBe("Phones subscribe at");
      expect(s.textContent).toContain("Phones subscribe at the server the broker publishes to (192.0.2.7).");
      expect(s.textContent).toContain("If the broker publishes over your local network");
      expect(s.textContent).toContain("Set the public address of the same ntfy server");
      expect(s.textContent).toContain("Changing it takes a passkey tap, is logged, and is announced");
      expect(button(s, "Set the address phones subscribe at…")).toBeDefined();
      expect(button(s, "Change…")).toBeUndefined();
      expect(button(s, "Clear")).toBeUndefined();
    });

    test("the form checks as the broker does: a problem disables Save, plain http warns, Cancel closes", async () => {
      const el = await panel();
      button(el, "Set the address phones subscribe at…")!.click();
      let t = type(el, "ntfy.example.com");
      expect(t.hint.textContent).toContain("Start with https://");
      expect(t.hint.classList.contains("error")).toBe(true);
      expect(t.save.disabled).toBe(true);
      t = type(el, "https://ntfy.example.com/?auth=QmFzaWM");
      expect(t.save.disabled).toBe(true);
      t = type(el, "http://192.0.2.9:8080");
      expect(t.hint.textContent).toContain("Plain http: a phone away from your network normally needs https");
      expect(t.hint.classList.contains("warn")).toBe(true);
      expect(t.save.disabled).toBe(false);
      t = type(el, "HTTPS://NTFY.example.com/");
      expect(t.hint.textContent).toBe("Saved as https://ntfy.example.com.");
      expect(t.save.disabled).toBe(false);
      button(el, "Cancel")!.click();
      expect(el.querySelector("#notify-subscribe-input")).toBeNull();
      expect(n.subscribeRevision).toBe(0);
    });

    test("set with one tap: the card names it, says it differs from the publish server, audited", async () => {
      const el = await panel();
      const before = auth.gets.length;
      await setVia(el, "HTTPS://NTFY.example.com/");
      expect(status(el).classList.contains("error")).toBe(false);
      expect(status(el).textContent).toBe("Phones now subscribe at https://ntfy.example.com.");
      expect(auth.gets.length).toBe(before + 1);
      expect([n.subscribeAt, n.subscribeRevision]).toEqual(["https://ntfy.example.com", 1]);
      const s = section(el);
      expect(s.querySelector(".notify-subscribe-address")!.textContent).toBe("https://ntfy.example.com");
      expect(s.querySelector(".notify-subscribe-differs")!.textContent).toContain("The broker publishes to 192.0.2.7, another address");
      expect(s.querySelector(".notify-subscribe-plain")).toBeNull();
      expect(button(s, "Change…")).toBeDefined();
      expect(button(s, "Clear")).toBeDefined();
      expect(el.querySelector(".notify-subscribe .notify-steps")!.textContent).toContain("tick “Use another server” and enter https://ntfy.example.com.");
      expect(m.store.recent.some((r) => r.action === "ntfy_subscribe_at" && r.detail === "old=none new=https://ntfy.example.com revision=1")).toBe(true);
    });

    test("the revealed subscription uses it for the server and both links; the publish URL is labelled as such", async () => {
      const el = await panel();
      button(el, "Show the subscription…")!.click();
      await idle(el);
      const card = el.querySelector<HTMLElement>(".notify-ntfy")!;
      const facts = [...card.querySelectorAll(".notify-topic dt")].map((dt) => [dt.textContent, dt.nextElementSibling!.textContent]);
      expect(facts).toEqual([
        ["Topic name", TOPIC],
        ["Server", "https://ntfy.example.com"],
        ["Broker publishes to", LAN],
      ]);
      const links = Object.fromEntries([...card.querySelectorAll(".notify-links a")].map((a) => [a.textContent, a.getAttribute("href")]));
      expect(links).toEqual({ "Open in the ntfy app": `ntfy://ntfy.example.com/${TOPIC}`, "Open in the browser": `https://ntfy.example.com/${TOPIC}` });
      for (const a of card.querySelectorAll(".notify-links a")) expect(a.getAttribute("href")).not.toContain("192.0.2.7");
    });

    test("under a path there is no deep link; plain http says secure=false and warns on the card", async () => {
      let el = await panel();
      await setVia(el, "https://example.com/ntfy");
      button(el, "Show the subscription…")!.click();
      await idle(el);
      let links = Object.fromEntries([...el.querySelectorAll(".notify-links a")].map((a) => [a.textContent, a.getAttribute("href")]));
      expect(links).toEqual({ "Open in the browser": `https://example.com/ntfy/${TOPIC}` });
      el = await panel();
      await setVia(el, "http://192.0.2.8:8080");
      expect(section(el).querySelector(".notify-subscribe-plain")!.textContent).toContain("plain http");
      button(el, "Show the subscription…")!.click();
      await idle(el);
      links = Object.fromEntries([...el.querySelectorAll(".notify-links a")].map((a) => [a.textContent, a.getAttribute("href")]));
      expect(links).toEqual({ "Open in the ntfy app": `ntfy://192.0.2.8:8080/${TOPIC}?secure=false`, "Open in the browser": `http://192.0.2.8:8080/${TOPIC}` });
      expect(n.subscribeRevision).toBe(3);
    });

    test("the same server as the publish one is not called another address", async () => {
      n.ntfy = { configured: true, host: "ntfy.example.com", source: "config" };
      const el = await panel();
      await setVia(el, "https://ntfy.example.com");
      expect(section(el).querySelector(".notify-subscribe-address")!.textContent).toBe("https://ntfy.example.com");
      expect(section(el).querySelector(".notify-subscribe-differs")).toBeNull();
      n.ntfy = { configured: true, host: "192.0.2.7", source: "config" };
    });

    test("the signed text is checked before the tap; a stale page is refused", async () => {
      expect(expectedNtfySubscribeAt("", "https://ntfy.example.com", 1, seal)).toEqual({ v: 3, object: "notifications", action: "ntfy-subscribe-at", id: "ntfy", old: "", new: "https://ntfy.example.com", revision: 1, ...(seal ?? {}) });
      const rev = n.subscribeRevision;
      // A broker that would sign another address than the one typed: refused without a tap.
      const orig = n.subscribe.bind(n);
      n.subscribe = (req, p, body, session, cj, fail) => orig(req, p, p.endsWith("/challenge") ? { ...body, new: "https://ntfy.example.net" } : body, session, cj, fail);
      let el = await panel();
      let before = auth.gets.length;
      await setVia(el, "https://ntfy.example.org");
      expect(status(el).textContent).toContain("Canonical differs");
      expect(auth.gets.length).toBe(before);
      n.subscribe = orig;
      // The page loaded one revision; the broker moved on: 409, nothing changes.
      el = await panel();
      n.subscribeRevision++;
      await setVia(el, "https://ntfy.example.org");
      expect(status(el).classList.contains("error")).toBe(true);
      expect(status(el).textContent).toContain("changed since this page loaded it");
      expect(n.subscribeAt).toBe("https://ntfy.example.com");
      n.subscribeRevision--;
      expect(n.subscribeRevision).toBe(rev);
      // A page that expects another installation refuses the broker's text, without a tap.
      if (seal) {
        const right = seal;
        seal = { ...right, epoch: "AAAA" };
        el = await panel();
        before = auth.gets.length;
        await setVia(el, "https://ntfy.example.org");
        expect(status(el).textContent).toContain("Canonical differs");
        expect(auth.gets.length).toBe(before);
        seal = right;
      }
    });

    test("Clear: one tap, back to the publish server", async () => {
      const el = await panel();
      const rev = n.subscribeRevision, before = auth.gets.length;
      button(el, "Clear")!.click();
      await idle(el);
      expect(status(el).textContent).toBe("Cleared: phones subscribe at the server the broker publishes to.");
      expect(auth.gets.length).toBe(before + 1);
      expect([n.subscribeAt, n.subscribeRevision]).toEqual(["", rev + 1]);
      expect(button(el, "Set the address phones subscribe at…")).toBeDefined();
      expect(m.store.recent.some((r) => r.action === "ntfy_subscribe_at" && r.detail === `old=https://ntfy.example.com new=none revision=${rev + 1}`)).toBe(true);
      button(el, "Show the subscription…")!.click();
      await idle(el);
      const facts = [...el.querySelectorAll(".notify-topic dt")].map((dt) => dt.textContent);
      expect(facts).toEqual(["Topic name", "Server", "Topic URL"]);
      expect([...el.querySelectorAll(".notify-links a")].map((a) => a.getAttribute("href"))).toEqual([`ntfy://192.0.2.7:8080/${TOPIC}?secure=false`, `http://192.0.2.7:8080/${TOPIC}`]);
    });

    test("ntfy not set up but an address still stored: shown, and Clear works", async () => {
      n.ntfy.configured = false;
      n.subscribeAt = "https://ntfy.example.com";
      let el = await panel();
      let card = el.querySelector<HTMLElement>(".notify-ntfy")!;
      expect(card.textContent).toContain("ntfy is a free notification app for your phone");
      expect(section(el).querySelector(".notify-subscribe-address")!.textContent).toBe("https://ntfy.example.com");
      expect(button(card, "Set the address phones subscribe at…")).toBeUndefined();
      const rev = n.subscribeRevision, before = auth.gets.length;
      button(card, "Clear")!.click();
      await idle(el);
      expect(status(el).classList.contains("error")).toBe(false);
      expect(auth.gets.length).toBe(before + 1);
      expect([n.subscribeAt, n.subscribeRevision]).toEqual(["", rev + 1]);
      card = el.querySelector<HTMLElement>(".notify-ntfy")!;
      expect(card.querySelector(".notify-subscribe-at")).toBeNull();
      // Nothing stored: the not-set-up card has no such section.
      el = await panel();
      expect(el.querySelector(".notify-subscribe-at")).toBeNull();
      n.ntfy.configured = true;
    });

    test("without the passkey hooks (an older page shell), it is shown but not offered for change", async () => {
      n.subscribeAt = "https://ntfy.example.com";
      const el = await panel(false);
      expect(section(el).querySelector(".notify-subscribe-address")!.textContent).toBe("https://ntfy.example.com");
      expect(button(el, "Change…")).toBeUndefined();
      expect(button(el, "Clear")).toBeUndefined();
      n.subscribeAt = "";
    });
  });
}
