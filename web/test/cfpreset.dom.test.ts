// Forgejo #25 on the Cloudflare page: an upgraded broker shows the former built-in deny-list
// once, with Keep and Turn off, while the configuration does not set deny_preset; the editor
// reads and writes the deny-list settings.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import type { CFDenyLists } from "../src/cfweb";
import { emptyConfig } from "../src/cfweb";

const win = new Window({ url: "http://localhost/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "HTMLElement", "Node", "Event"];

const ACCT = "0123456789abcdef0123456789abcdef";
const lists = (legacy: boolean): CFDenyLists => ({
  legacy_preset: legacy,
  preset: [{ entry: "* /user/tokens (and below)", reason: "API tokens" }],
  exact_call_only: [
    { entry: "POST /user/tokens", reason: "a new API token", kind: "credential" },
    { entry: "POST /zones/*/dns_records/batch", reason: "a DNS batch write", kind: "unguarded" },
  ],
});

describe("the deny-list on the Cloudflare page", () => {
  let page: typeof import("../src/cloudflarePage");
  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    page = await import("../src/cloudflarePage");
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("the notice: only on an upgraded broker, only while deny_preset is not set", () => {
    const c = emptyConfig(ACCT);
    expect(page.presetNotice(lists(false), c)).toBeNull();
    expect(page.presetNotice(lists(true), { ...c, deny_preset: "on" })).toBeNull();
    expect(page.presetNotice(lists(true), { ...c, deny_preset: "off" })).toBeNull();
    expect(page.presetNotice(undefined, c)).toBeNull();
    const chosen: string[] = [];
    const n = page.presetNotice(lists(true), c, (v) => chosen.push(v))!;
    expect(n.textContent).toContain("aqmas no longer refuses Cloudflare calls on a list of its own");
    expect(n.querySelector("details")!.open).toBe(true);
    expect(n.querySelector("li")!.textContent).toBe("* /user/tokens (and below) · API tokens");
    const buttons = [...n.querySelectorAll("button")];
    expect(buttons.map((b) => b.textContent)).toEqual(["Keep it as the preset…", "Turn it off…"]);
    buttons[0]!.click();
    buttons[1]!.click();
    expect(chosen).toEqual(["on", "off"]);
    // A file-configured broker: no buttons, the key to set.
    const f = page.presetNotice(lists(true), c)!;
    expect(f.querySelectorAll("button").length).toBe(0);
    expect(f.textContent).toContain('deny_preset = "on"');
  });

  test("the editor reads the deny-list settings into the canonical form", () => {
    const ed = page.configEditor(ACCT, { ...emptyConfig(ACCT), deny: ["GET /user/tokens"] }, [], "", { lists: lists(true) });
    const el = ed.el;
    const select = el.querySelector<HTMLSelectElement>("#cf-deny-preset")!;
    expect(select.options[0]!.textContent).toBe("Not set: on, kept from before 0.25.0 until you choose");
    expect(el.querySelector<HTMLTextAreaElement>("#cf-deny")!.value).toBe("GET /user/tokens");
    let c = ed.read();
    expect(c.deny).toEqual(["GET /user/tokens"]);
    expect("deny_preset" in c || "exact_call_only" in c || "no_builtin_exact_call_only" in c).toBe(false);
    select.value = "off";
    el.querySelector<HTMLTextAreaElement>("#cf-exact")!.value = "POST /zones/{zone}/logpush\n";
    el.querySelector<HTMLInputElement>("#cf-no-builtin-exact")!.checked = true;
    c = ed.read();
    expect(c.deny_preset).toBe("off");
    expect(c.exact_call_only).toEqual(["POST /zones/{zone}/logpush"]);
    expect(c.no_builtin_exact_call_only).toBe(true);
    // The built-in lists are shown, closed; the writes the guard rails do not check apart, since
    // they need a card of their own only when kept for one (exact_call_only_shapes).
    expect([...el.querySelectorAll("details.cf-list summary")].map((s) => s.textContent)).toEqual([
      "The preset's entries (1)",
      "Built-in: only on a card of their own (1)",
      "Built-in: writes the guard rails do not check (on a card of their own only when kept below) (1)",
    ]);
    // Guard rails (round 2 of #25): off for cf.admin and requestable unless set here.
    expect("admin_guard_rails" in c || "guards_not_requestable" in c).toBe(false);
    el.querySelector<HTMLInputElement>("#cf-admin-guard-rails")!.checked = true;
    el.querySelector<HTMLInputElement>("#cf-exact-shapes")!.checked = true;
    el.querySelector<HTMLTextAreaElement>("#cf-guards-not-requestable")!.value = "redacted-write\n*";
    c = ed.read();
    expect(c.admin_guard_rails).toBe(true);
    expect(c.exact_call_only_shapes).toBe(true);
    expect(c.guards_not_requestable).toEqual(["*", "redacted-write"]);
  });
});
