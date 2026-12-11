// Hosts → "aqmas on each host" in happy-dom: the table of hosts, the order turned on with a
// passkey (against the mock: challenge, checks, tap, decide) and off without one, and a
// challenge for anything else than what the owner chose is never signed.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createHash } from "node:crypto";
import { createApi, type Api } from "../src/api";
import { encode } from "../src/b64url";
import { FleetPanel, type FleetHost, type FleetView } from "../src/fleet";
import { startMock } from "../mock/server";
import { fakeAuth, jarFetch } from "./helpers";

const win = new Window({ url: "http://localhost/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "HTMLElement", "Node", "localStorage"];

async function until(cond: () => boolean, ms = 5000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

const host = (over: Partial<FleetHost>): FleetHost => ({
  id: "01E",
  name: "web-1",
  class: "agent",
  version: "0.13.0",
  os: "linux",
  arch: "arm64",
  install: "user",
  autoupgrade: "user",
  seen_at: new Date().toISOString(),
  checkin_at: new Date().toISOString(),
  result: "",
  result_from: "",
  result_to: "",
  result_error: "",
  result_at: null,
  behind: false,
  ...over,
});

const button = (el: ParentNode, act: string) => el.querySelector<HTMLButtonElement>(`button[data-act="${act}"]`);

describe("Hosts → aqmas on each host", () => {
  const m = startMock({ port: 0, distDir: null });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  let doc: Document;

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    doc = win.document as unknown as Document;
    await f(m.url + "/mock/login", { redirect: "manual" });
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("every host with its version, its timer and its last upgrade", async () => {
    const v: FleetView = {
      bastion_version: "0.13.0",
      target: "0.13.0",
      mode: "off",
      revision: 0,
      hosts: [
        host({ name: "web-1" }),
        host({ name: "db-1", version: "0.12.0", behind: true, autoupgrade: "", install: "system", result: "failed", result_from: "0.12.0", result_to: "0.13.0", result_error: "GitHub verification: offline", result_at: new Date().toISOString() }),
        host({ name: "old-1", version: "0.11.2", behind: true, os: "", arch: "", install: "", autoupgrade: "" }),
        host({ name: "new-1", version: "", os: "", arch: "", install: "", autoupgrade: "", seen_at: null, checkin_at: null }),
      ],
    };
    const fake = { fleet: async () => v, fleetPost: async () => v } as unknown as Api;
    const p = new FleetPanel(fake, fakeAuth());
    doc.body.replaceChildren(p.el);
    await p.load();
    const el = p.el;
    expect(el.querySelector(".fleet-summary")!.textContent).toContain("The bastion's verified release is 0.13.0");
    expect(el.querySelector(".fleet-summary")!.textContent).toContain("4 enrolled hosts, 2 behind, 1 not reported yet; 1 upgrades automatically.");
    expect(el.querySelector(".fleet-order")!.textContent).toContain("Automatic upgrades are off");
    expect(button(el, "review")!.textContent).toBe("Upgrade fleet CLIs to 0.13.0…");
    expect(button(el, "off")).toBeNull();
    const row = (name: string) => el.querySelector<HTMLElement>(`tr[data-host="${name}"]`)!;
    expect(row("web-1").dataset["tone"]).toBe("ok");
    expect(row("web-1").textContent).toContain("on (user timer)");
    expect(row("db-1").dataset["tone"]).toBe("failed");
    expect(row("db-1").textContent).toContain("sudo aqmas autoupgrade enable");
    expect(row("db-1").querySelector(".fleet-error")!.textContent).toBe("GitHub verification: offline");
    expect(row("old-1").dataset["tone"]).toBe("behind");
    expect(row("old-1").textContent).toContain("not reported (CLI before 0.13.0)");
    expect(row("new-1").textContent).toContain("not reported yet");
    expect(row("new-1").textContent).toContain("never");

    // Without a verified record there is nothing to order.
    v.target = "";
    await p.load();
    expect(el.querySelector(".fleet-summary")!.textContent).toContain("no verified release record");
    expect(button(el, "review")).toBeNull();
  });

  test("the card can be hidden: one line with the state and Show, remembered in this browser", async () => {
    const v: FleetView = {
      bastion_version: "0.13.0",
      target: "0.13.0",
      mode: "follow",
      revision: 1,
      hosts: [host({ name: "web-1" }), host({ name: "db-1", version: "0.12.0", behind: true })],
    };
    const fake = { fleet: async () => v, fleetPost: async () => v } as unknown as Api;
    const p = new FleetPanel(fake, fakeAuth());
    doc.body.replaceChildren(p.el);
    await p.load();
    button(p.el, "hide-summary")!.click();
    expect(p.el.querySelector(".fleet-summary")).toBeNull();
    expect(p.el.querySelector(".fleet-summary-line")!.textContent).toBe("Automatic upgrades on 2 enrolled hosts, 1 behind. Show");
    expect(p.el.querySelector(".fleet-table")).not.toBeNull(); // the hosts stay
    // A new page in this browser keeps it hidden.
    const again = new FleetPanel(fake, fakeAuth());
    doc.body.replaceChildren(again.el);
    await again.load();
    expect(again.el.querySelector(".fleet-summary")).toBeNull();
    button(again.el, "show-summary")!.click();
    expect(again.el.querySelector(".fleet-summary")).not.toBeNull();
    expect(button(again.el, "off")!.textContent).toBe("Turn automatic upgrades off");
  });

  test("on with a passkey, after showing exactly what is signed; off without one", async () => {
    const auth = fakeAuth(m.url);
    const p = new FleetPanel(api, auth);
    doc.body.replaceChildren(p.el);
    await p.load();
    const el = p.el;
    button(el, "review")!.click();
    await until(() => !!el.querySelector(".fleet-review"));
    expect(el.querySelector(".fleet-review h3")!.textContent).toBe("Upgrade fleet CLIs to 0.13.0 and keep them at the bastion's release.");
    expect(el.querySelector(".fleet-review")!.textContent).toContain('{"mode":"follow","version":"0.13.0"}');
    expect(auth.gets.length).toBe(0);
    button(el, "confirm")!.click();
    await until(() => !!el.querySelector('.fleet-order[data-mode="follow"]'));
    expect(auth.gets.length).toBe(1);
    expect(m.store.fleet.mode).toBe("follow");
    expect(m.store.applied.at(-1)!.object).toBe("fleet");
    expect(el.querySelector(".fleet-status")!.textContent).toContain("Automatic upgrades are on");
    expect(button(el, "review")).toBeNull();
    button(el, "off")!.click();
    await until(() => !!el.querySelector('.fleet-order[data-mode="off"]'));
    expect(m.store.fleet.mode).toBe("off");
    expect(auth.gets.length).toBe(1);
  });

  test("a challenge for another version is not signed", async () => {
    const real = api;
    const other = '{"action":"set","id":"cli","issued_at":"2026-11-30T10:00:00Z","nonce":"' + encode(new Uint8Array(32)) + '","object":"fleet","params":"{\\"mode\\":\\"follow\\",\\"version\\":\\"9.9.9\\"}","v":1}';
    const challenge = encode(createHash("sha256").update(other).digest());
    const sneaky = {
      fleet: () => real.fleet!(),
      fleetPost: async (path: string, body: unknown) =>
        path === "challenge" ? { challenge_id: "c1", canonical: other, public_key: { publicKey: { challenge, timeout: 60000, userVerification: "required" } } } : real.fleetPost!(path as "off", body),
    } as unknown as Api;
    const auth = fakeAuth(m.url);
    const p = new FleetPanel(sneaky, auth);
    doc.body.replaceChildren(p.el);
    await p.load();
    button(p.el, "review")!.click();
    await until(() => p.el.querySelector(".fleet-status")!.textContent !== "");
    expect(p.el.querySelector(".fleet-status")!.textContent).toContain("Not signing");
    expect(p.el.querySelector(".fleet-review")).toBeNull();
    expect(auth.gets.length).toBe(0);
  });
});
