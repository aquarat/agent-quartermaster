// Settings → Notifications, the ntfy card (docs/NOTIFICATIONS.md "ntfy"): what an owner without
// ntfy is told (the app links, a long random topic, where it is set), and with ntfy the
// "Subscribe on your phone" steps; the topic itself only after a passkey tap whose signed text
// the page checks first (unsealed and sealed broker), never with the broker's credentials in a
// link.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { NTFY_LINKS, NotificationsPanel, expectedNtfyReveal, ntfyProblem, ntfySubscription, type PushEnv } from "../src/notifications";
import { fakeAuth, jarFetch } from "./helpers";

const GLOBALS = ["window", "document", "location", "CSS", "HTMLElement", "HTMLDialogElement", "Node", "Event", "navigator"];
const TOPIC = "aqmas-0123456789abcdef0123456789abcdef";

describe("ntfySubscription", () => {
  test("a topic on ntfy.sh: the app's default server, a deep link and the web page", () => {
    expect(ntfySubscription(`https://ntfy.sh/${TOPIC}`)).toEqual({
      url: `https://ntfy.sh/${TOPIC}`,
      host: "ntfy.sh",
      topic: TOPIC,
      server: "",
      web: `https://ntfy.sh/${TOPIC}`,
      deepLink: `ntfy://ntfy.sh/${TOPIC}`,
      credentials: false,
    });
  });
  test("an own server: its address for “Use another server”; plain http says secure=false", () => {
    const s = ntfySubscription(`https://ntfy.example.net:8443/${TOPIC}`)!;
    expect([s.server, s.deepLink, s.web]).toEqual(["https://ntfy.example.net:8443", `ntfy://ntfy.example.net:8443/${TOPIC}`, `https://ntfy.example.net:8443/${TOPIC}`]);
    expect(ntfySubscription(`http://192.0.2.7/${TOPIC}`)!.deepLink).toBe(`ntfy://192.0.2.7/${TOPIC}?secure=false`);
    // Under a path: the deep link has no room for it, so there is none.
    const p = ntfySubscription(`https://example.net/ntfy/${TOPIC}`)!;
    expect([p.server, p.deepLink, p.web]).toEqual(["https://example.net/ntfy", "", `https://example.net/ntfy/${TOPIC}`]);
  });
  test("credentials in the URL are noticed and left out of every link", () => {
    for (const url of [`https://ntfy.example.net/${TOPIC}?auth=QmFzaWMgc2VjcmV0`, `https://broker:s3cret@ntfy.example.net/${TOPIC}`]) {
      const s = ntfySubscription(url)!;
      expect(s.credentials).toBe(true);
      for (const l of [s.web, s.deepLink, s.server, s.topic]) {
        expect(l).not.toContain("auth");
        expect(l).not.toContain("s3cret");
      }
      expect(s.url).toBe(url); // the reveal itself shows the URL as the broker uses it
    }
  });
  test("a malformed %-escape is said as such, not thrown", () => {
    expect(ntfySubscription("https://ntfy.sh/aqmas-%E0%A4%A")).toBeNull();
    expect(ntfyProblem("https://ntfy.sh/aqmas-%E0%A4%A")).toContain("malformed %-escape");
    expect(ntfyProblem(`https://ntfy.sh/${TOPIC}`)).toBe("");
  });
  test("not a topic URL", () => {
    for (const bad of ["", "ntfy.sh/x", "ftp://ntfy.sh/x", "https://ntfy.sh/", "https://ntfy.sh/a%20b", "javascript:alert(1)//x"]) expect(ntfySubscription(bad)).toBeNull();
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
  describe(`the ntfy card (${sealed ? "sealed" : "unsealed"} broker)`, () => {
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
    const idle = async (el: HTMLElement) => {
      const t0 = Date.now();
      while ([...el.querySelectorAll("button")].some((b) => b.disabled) || el.querySelector(".notify-status")!.textContent === "") {
        if (Date.now() - t0 > 5000) throw new Error("timed out");
        await new Promise((r) => setTimeout(r, 10));
      }
    };
    let last: NotificationsPanel | undefined;
    const panel = async (reveal = true) => {
      const p = (last = new NotificationsPanel(api, quiet, reveal ? { reveal: { auth, seal: () => seal, rp } } : {}));
      (win.document.body as unknown as HTMLElement).replaceChildren(p.el);
      await p.load();
      return p.el;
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
    });
    afterAll(async () => {
      await win.happyDOM.abort();
      win.close();
      m.stop();
      for (const k of GLOBALS) G[k] = saved[k];
    });

    test("not set up: what ntfy is, the apps, a long random topic, where it goes, the docs", async () => {
      n.ntfy = { configured: false, host: "", source: "" };
      const card = (await panel()).querySelector<HTMLElement>(".notify-ntfy")!;
      expect(card.textContent).toContain("ntfy is a free notification app for your phone");
      const links = Object.fromEntries([...card.querySelectorAll("a")].map((a) => [a.textContent, a.getAttribute("href")]));
      expect(links).toEqual({ "Google Play": NTFY_LINKS.play, "F-Droid": NTFY_LINKS.fdroid, "App Store": NTFY_LINKS.appStore, "docs/NOTIFICATIONS.md": NTFY_LINKS.guide, "guide to the phone app": NTFY_LINKS.docs });
      for (const a of card.querySelectorAll("a")) expect([a.getAttribute("target"), a.getAttribute("rel")]).toEqual(["_blank", "noopener noreferrer"]);
      expect(card.textContent).toContain("Choose a long random topic: whoever knows its name can read the notices");
      expect(card.textContent).toContain("openssl rand -hex 16");
      expect(card.textContent).toContain("[ntfy] topic_url");
      expect(card.textContent).toContain("sudo -u aqmas aqmasd notice-topic");
      expect(button(card, "Show the subscription…")).toBeUndefined();
      expect(button(card, "Send a test to ntfy")).toBeUndefined();
      n.ntfy = { configured: true, host: "ntfy.example.com", source: "config" };
    });

    test("set up: subscribe steps; the topic only after a tap; Hide forgets it", async () => {
      n.topicUrl = `https://ntfy.example.com/${TOPIC}`;
      const el = await panel();
      const card = el.querySelector<HTMLElement>(".notify-ntfy")!;
      const sub = card.querySelector<HTMLElement>(".notify-subscribe")!;
      expect(sub.querySelector("h4")!.textContent).toBe("Subscribe on your phone");
      expect([...sub.querySelectorAll("a")].map((a) => a.getAttribute("href"))).toEqual([NTFY_LINKS.play, NTFY_LINKS.fdroid, NTFY_LINKS.appStore]);
      expect(sub.textContent).toContain("Showing it takes a passkey tap, is logged, and is announced");
      expect(el.textContent).not.toContain(TOPIC);
      const before = auth.gets.length;
      button(card, "Show the subscription…")!.click();
      await idle(el);
      expect(auth.gets.length).toBe(before + 1); // one passkey tap
      const shown = el.querySelector<HTMLElement>(".notify-ntfy")!;
      expect(shown.querySelector(".warn")!.textContent).toContain("Anyone with this topic name or these links can read every notice");
      const facts = [...shown.querySelectorAll(".notify-topic dt")].map((dt) => [dt.textContent, dt.nextElementSibling!.textContent]);
      expect(facts).toEqual([
        ["Topic name", TOPIC],
        ["Server", "https://ntfy.example.com"],
        ["Topic URL", `https://ntfy.example.com/${TOPIC}`],
      ]);
      const links = Object.fromEntries([...shown.querySelectorAll(".notify-links a")].map((a) => [a.textContent, a.getAttribute("href")]));
      expect(links).toEqual({ "Open in the ntfy app": `ntfy://ntfy.example.com/${TOPIC}`, "Open in the browser": `https://ntfy.example.com/${TOPIC}` });
      expect(shown.querySelector(".notify-credentials")).toBeNull();
      expect(m.store.recent.some((r) => r.action === "ntfy_reveal" && r.detail === "host=ntfy.example.com" && !String(r.detail).includes(TOPIC))).toBe(true);
      button(shown, "Hide")!.click();
      expect(el.textContent).not.toContain(TOPIC);
      expect(button(el, "Show the subscription…")).toBeDefined();
    });

    test("a URL with the broker's credentials: they are in no link, and the card says what the app needs", async () => {
      n.topicUrl = `https://ntfy.example.com/${TOPIC}?auth=QmFzaWMgYnJva2VyOnB1Ymxpc2g`;
      const el = await panel();
      button(el, "Show the subscription…")!.click();
      await idle(el);
      const card = el.querySelector<HTMLElement>(".notify-ntfy")!;
      expect(card.querySelector(".notify-credentials")!.textContent).toContain("Subscribe in the app with a user that may read the topic");
      for (const a of card.querySelectorAll(".notify-links a")) expect(a.getAttribute("href")).not.toContain("auth");
      expect(card.querySelector(".notify-url")!.textContent).toBe(n.topicUrl);
      n.topicUrl = `https://ntfy.example.com/${TOPIC}`;
    });

    test("the signed text is checked before the tap; a changed topic is refused", async () => {
      expect(expectedNtfyReveal("ntfy.example.com", seal)).toEqual({ v: 3, object: "notifications", action: "ntfy-reveal", id: "ntfy", host: "ntfy.example.com", ...(seal ?? {}) });
      // Before the tap the page gets the host and nothing else about the topic: no URL, no hash.
      const b = await api.ntfyReveal!<{ canonical: string }>("challenge", { host: "ntfy.example.com" });
      const digest = new Bun.CryptoHasher("sha256").update(n.topicUrl).digest("hex");
      expect(b.canonical).not.toContain(TOPIC);
      expect(b.canonical).not.toContain(digest);
      expect(b.canonical).not.toContain("topic_sha256");
      // The page loaded one host; the broker now has another: the challenge is refused.
      const el = await panel();
      n.ntfy = { configured: true, host: "ntfy.example.org", source: "config" };
      button(el, "Show the subscription…")!.click();
      await idle(el);
      expect(el.querySelector(".notify-status")!.classList.contains("error")).toBe(true);
      expect(el.textContent).not.toContain(TOPIC);
      n.ntfy = { configured: true, host: "ntfy.example.com", source: "config" };
      // A page that expects another installation refuses the broker's text, without a tap.
      if (seal) {
        const right = seal;
        seal = { ...right, epoch: "AAAA" };
        const again = await panel();
        const before = auth.gets.length;
        button(again, "Show the subscription…")!.click();
        await idle(again);
        expect(again.querySelector(".notify-status")!.textContent).toContain("Canonical differs");
        expect(auth.gets.length).toBe(before);
        seal = right;
      }
    });

    test("a port, upper case or an IDN host: shown for the host the view has, as the broker answered", async () => {
      for (const [host, url] of [
        ["ntfy.example.net", `https://ntfy.example.net:8443/${TOPIC}`],
        ["NTFY.Example.NET", `https://NTFY.Example.NET/${TOPIC}`],
        ["bücher.example", `https://bücher.example/${TOPIC}`],
      ] as const) {
        n.ntfy = { configured: true, host, source: "config" };
        n.topicUrl = url;
        const el = await panel();
        button(el, "Show the subscription…")!.click();
        await idle(el);
        expect(el.querySelector(".notify-status")!.classList.contains("error")).toBe(false);
        expect(el.querySelector(".notify-topic dd")!.textContent).toBe(TOPIC);
      }
      n.ntfy = { configured: true, host: "ntfy.example.com", source: "config" };
      n.topicUrl = `https://ntfy.example.com/${TOPIC}`;
    });

    test("another topic on the same host between the challenge and the tap shows nothing (the challenge record holds the topic)", async () => {
      const el = await panel();
      n.topicUrl = `https://ntfy.example.com/aqmas-changed-after-the-challenge`;
      const orig = n.reveal.bind(n);
      // The topic changes on the same host between the challenge and the finish.
      n.reveal = (req, p, body, session, cj, fail) => {
        const out = orig(req, p, body, session, cj, fail);
        if (p.endsWith("/challenge")) n.topicUrl = `https://ntfy.example.com/aqmas-changed-again`;
        return out;
      };
      button(el, "Show the subscription…")!.click();
      await idle(el);
      expect(el.querySelector(".notify-status")!.classList.contains("error")).toBe(true);
      expect(el.querySelector(".notify-status")!.textContent).toContain("the ntfy topic changed since the review");
      expect(el.textContent).not.toContain("aqmas-changed");
      n.reveal = orig;
      n.topicUrl = `https://ntfy.example.com/${TOPIC}`;
    });

    test("a revealed topic is forgotten at the next reload: a topic rotated on the same host is never shown from memory", async () => {
      const el = await panel();
      button(el, "Show the subscription…")!.click();
      await idle(el);
      expect(el.querySelector(".notify-topic dd")!.textContent).toBe(TOPIC); // the reload right after the reveal keeps it
      // aqmasd notice-topic: a new topic on the same host; the page reloads its view.
      n.topicUrl = "https://ntfy.example.com/aqmas-rotated-topic";
      await last!.load();
      expect(el.textContent).not.toContain(TOPIC);
      expect(el.textContent).not.toContain("aqmas-rotated-topic");
      expect(button(el, "Show the subscription…")).toBeDefined();
      // Any other action reloads too (here a test send): the topic goes with it.
      button(el, "Show the subscription…")!.click();
      await idle(el);
      expect(el.textContent).toContain("aqmas-rotated-topic");
      button(el, "Send a test to ntfy")!.click();
      await idle(el);
      expect(el.textContent).not.toContain("aqmas-rotated-topic");
      n.topicUrl = `https://ntfy.example.com/${TOPIC}`;
    });

    test("a malformed %-escape in the topic is named", async () => {
      n.topicUrl = "https://ntfy.example.com/aqmas-%E0%A4%A";
      const el = await panel();
      button(el, "Show the subscription…")!.click();
      await idle(el);
      expect(el.querySelector(".notify-status")!.textContent).toContain("malformed %-escape");
      n.topicUrl = `https://ntfy.example.com/${TOPIC}`;
    });

    test("without the passkey hooks (an older page shell), nothing offers the reveal", async () => {
      const el = await panel(false);
      expect(button(el, "Show the subscription…")).toBeUndefined();
      expect(el.querySelector(".notify-subscribe h4")!.textContent).toBe("Subscribe on your phone");
    });
  });
}
