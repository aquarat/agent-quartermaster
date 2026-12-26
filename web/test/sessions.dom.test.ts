// Settings → Sessions: "Sign out everywhere" ends every session on the server after an inline
// question (no passkey: it only takes access away) and shows the sign-in page. In happy-dom
// against the mock.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { startMock } from "../mock/server";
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

describe("Settings: sign out everywhere", () => {
  const m = startMock({ port: 0, distDir: null });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const auth = fakeAuth(m.url);
  let root: HTMLElement;
  const doc = () => win.document as unknown as Document;
  const go = (hash: string) => {
    win.location.hash = hash;
    win.dispatchEvent(new win.Event("hashchange"));
  };
  const signedIn = () => !!root.querySelector("button.signout");
  const control = (name: string) => root.querySelector<HTMLButtonElement>(`#sec-sessions [data-sessions="${name}"]`);
  const posts = () => f.log.filter((x) => x.url.endsWith("/api/ui/logout/all") && x.method === "POST").length;

  async function signIn(): Promise<void> {
    await until(() => signedIn() || !!root.querySelector("main.signin button.primary"));
    for (let i = 0; i < 100 && !signedIn(); i++) {
      const btn = root.querySelector<HTMLButtonElement>("main.signin button.primary");
      if (btn && !btn.disabled && f.log.some((x) => x.url.endsWith("/api/ui/login/begin"))) btn.click();
      await sleep(50);
    }
    await until(signedIn);
  }
  const stay = () => [...root.querySelectorAll<HTMLButtonElement>("#sec-sessions button")].find((b) => b.textContent === "Stay signed in");
  /** Signed in, on Settings, the control back at its first button whatever a test left. */
  async function settings(): Promise<void> {
    await signIn();
    go("#/settings");
    await until(() => !!root.querySelector('#sec-sessions [data-sessions="card"]'));
    stay()?.click();
    await until(() => !!control("end-all"));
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
    new mod.App(root, api, auth).start();
  });

  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("the section says what it does; the first tap only asks", async () => {
    await settings();
    const sec = root.querySelector<HTMLElement>("#sec-sessions")!;
    expect(sec.querySelector("h2, h3")!.textContent).toContain("Sessions");
    expect(sec.textContent).toContain("Ends every signed-in browser and app at once, this one included");
    expect(sec.textContent).toContain("It needs no passkey, because it only takes access away");
    control("end-all")!.click();
    expect(posts()).toBe(0);
    expect(sec.querySelector('[role="alertdialog"]')!.textContent).toContain("Sign out everywhere now?");
    expect(control("end-all-yes")!.textContent).toBe("Yes, sign out everywhere");
    // Backing out leaves every session as it was.
    stay()!.click();
    expect(control("end-all")).not.toBeNull();
    expect(control("end-all-yes")).toBeNull();
    expect(posts()).toBe(0);
    expect(m.store.sessions.size).toBeGreaterThan(0);
  });

  test("a failure says so and keeps the session", async () => {
    await settings();
    const real = api.logoutAll!;
    api.logoutAll = () => Promise.reject(new Error("no route to the broker"));
    try {
      control("end-all")!.click();
      control("end-all-yes")!.click();
      await until(() => !!root.querySelector("#sec-sessions .error")?.textContent);
      expect(root.querySelector("#sec-sessions .error")!.textContent).toBe("Could not sign out everywhere (no route to the broker). Try again.");
      expect(control("end-all-yes")!.disabled).toBe(false);
      expect(signedIn()).toBe(true);
    } finally {
      api.logoutAll = real;
    }
  });

  // Last: it ends the session the other tests use.
  test("confirming ends every session, another device's too, and shows the sign-in page", async () => {
    await settings();
    // A session on another device (or in someone else's hands).
    m.store.sessions.add("another-device");
    const before = m.store.sessions.size;
    expect(before).toBeGreaterThan(1);
    control("end-all")!.click();
    control("end-all-yes")!.click();
    await until(() => !!root.querySelector("main.signin button.primary") && !root.querySelector("header.topbar"));
    expect(posts()).toBe(1);
    expect(m.store.sessions.size).toBe(0);
    expect(root.querySelector(".signin-note")!.textContent).toBe(`Signed out everywhere: ${before} sessions ended.`);
    expect(m.store.recent[0]).toMatchObject({ actor: "owner", action: "logout_all", detail: `sessions=${before}` });
    // The old cookie no longer works.
    await expect(api.state()).rejects.toMatchObject({ code: "unauthenticated" });
  });
});
