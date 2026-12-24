// Commands in happy-dom against the mock: the card shows the command word by word, stdin and
// the risk in words; the high tier is red, has no don't-ask-again and is never batch-selectable;
// the confirmation comes from the signed text; the template editor builds the signed plan.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { startMock } from "../mock/server";
import type { Catalogue } from "../src/catalogue";
import type { ActionChoice, ActionTarget } from "../src/flows";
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

describe("commands in a DOM", () => {
  const m = startMock({ port: 0, distDir: null, seed: false, exec: true });
  m.store.exec.seed();
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const auth = fakeAuth(m.url);
  let root: HTMLElement;
  let doc: Document;
  const ORD = "01MOCKEXEC0ORDINARY000001", STDIN = "01MOCKEXEC0STDIN000000002", HIGH = "01MOCKEXEC0HIGH000000003", ANALYSIS = "01MOCKEXEC0ANALYSIS000004";
  const card = (id: string) => root.querySelector<HTMLElement>(`[data-id="${id}"]`)!;
  const button = (el: ParentNode, label: string) => [...el.querySelectorAll<HTMLButtonElement>("button")].find((b) => b.textContent === label)!;
  const bodies = (suffix: string) => f.log.filter((x) => x.url.endsWith(suffix)).map((x) => x.body as Record<string, unknown>);

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    if (!(G["CSS"] as { escape?: unknown } | undefined)?.escape) G["CSS"] = { escape: (s: string) => s.replace(/[^A-Za-z0-9_-]/g, (c) => "\\" + c) };
    doc = win.document as unknown as Document;
    win.happyDOM.setURL(m.url + "/");
    doc.body.innerHTML = '<div id="app"></div>'; // test fixture only
    root = doc.getElementById("app")!;
    const { App } = await import("../src/app");
    new App(root, api, auth).start();
    await until(() => !!root.querySelector("button.primary") && f.log.some((x) => x.url.endsWith("/api/ui/login/begin")));
    await new Promise((r) => setTimeout(r, 50));
    root.querySelector<HTMLButtonElement>("button.primary")!.click();
    await until(() => !!root.querySelector(`[data-id="${ORD}"]`));
  });

  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("the card shows the command word by word, the target, user and what happens to output", () => {
    const c = card(ORD);
    expect(c.classList.contains("exec")).toBe(true);
    expect(c.classList.contains("high")).toBe(false);
    // The card's own words (its "what your passkey signs", once prepared, repeats them).
    expect([...c.querySelectorAll(".exec-word")].filter((w) => !w.closest(".ready-signed")).map((w) => w.textContent)).toEqual(["systemctl", "status", "--no-pager", "nginx.service"]);
    expect(c.querySelector(".target")!.textContent).toBe("On web-1 as alice");
    expect(c.textContent).toContain("Output goes to build-1.");
    expect(c.textContent).toContain("Reads nothing on stdin.");
  });

  test("stdin is shown as text with its size and digest", () => {
    const c = card(STDIN);
    expect(c.querySelector(".exec-stdin-text")!.textContent).toBe("17 3 * * * /usr/local/bin/backup --quiet\n");
    expect(c.querySelector(".exec-stdin-head")!.textContent).toContain("Reads 41 bytes on stdin");
  });

  test("stdin longer than its box says how many lines there are; the confirmation has all of it on the page", async () => {
    const { stdinView } = await import("../src/exec");
    const sha = "ab".repeat(32);
    const text = Array.from({ length: 40 }, (_, i) => `echo harmless line ${i + 1}`).join("\n") + "\n";
    const b64 = Buffer.from(text).toString("base64");
    const boxed = stdinView(b64, sha)!;
    expect(boxed.querySelector(".exec-stdin-text")!.classList.contains("whole")).toBe(false);
    expect(boxed.querySelector(".exec-stdin-text + .more-below")!.textContent).toBe("40 lines: more than this box shows at once. Scroll inside it to the end before you approve.");
    // One long line wraps to many rows.
    expect(stdinView(Buffer.from("x".repeat(2000)).toString("base64"), sha)!.querySelector(".more-below")!.textContent).toStartWith("1 line: more than this box shows at once.");
    // What fits has no such line (the seeded crontab entry).
    expect(card(STDIN).querySelector(".more-below")).toBeNull();
    // On the confirmation nothing scrolls inside a box: the button comes after the last line.
    const whole = stdinView(b64, sha, true)!;
    expect(whole.querySelector(".exec-stdin-text")!.classList.contains("whole")).toBe(true);
    expect(whole.querySelector(".more-below")!.textContent).toBe("40 lines, shown in full.");
    const css = await Bun.file(new URL("../src/styles.css", import.meta.url)).text();
    expect(css).toMatch(/\.exec-stdin-text\.whole \{\s*max-height: none;\s*overflow: visible;\s*\}/);
    // The sheet's confirmation of a command with stdin draws it that way.
    card(STDIN).querySelector<HTMLButtonElement>("button.approve")!.click();
    const dlg = doc.querySelector<HTMLDialogElement>("dialog.sheet")!;
    await until(() => !!dlg.querySelector("button.confirm"));
    expect(dlg.querySelector(".exec-block .exec-stdin-text")!.classList.contains("whole")).toBe(true);
    expect(dlg.querySelector(".exec-block .exec-stdin-text")!.textContent).toBe("17 3 * * * /usr/local/bin/backup --quiet\n");
    button(dlg, "Cancel").click();
    await until(() => !dlg.open);
  });

  test("the high tier is red and says why in words", () => {
    const c = card(HIGH);
    expect(c.classList.contains("high")).toBe(true);
    expect(c.querySelector(".risk")!.textContent).toBe("High risk");
    expect([...c.querySelectorAll(".exec-flag")].map((x) => x.textContent)).toEqual(["High-risk target.", "Uses sudo or another privilege tool."]);
    expect(c.textContent).toContain("needs this tap every time");
    expect(c.querySelector("button.approve")!.textContent).toBe("Approve high-risk command…");
  });

  test("only ordinary commands without stdin are offered to the batch panel", async () => {
    const { multiPanel } = await import("../src/approvals");
    const items = (await api.state()).pending!.filter((p) => p.kind === "exec");
    const panel = multiPanel(api, auth, {} as never, { id: () => "" } as never, items, () => {});
    const labels = [...panel.querySelectorAll("label")].map((l) => l.textContent ?? "").filter((t) => t.includes("Ref"));
    expect(labels.length).toBe(1);
    expect(labels[0]).toContain("systemctl status");
  });

  test("a review under a window keeps the requester's reason in its fenced box, apart from the page's words and the signed text", async () => {
    const { multiPanel, TabWindow, makeOpening } = await import("../src/approvals");
    // A reason as the broker takes it for a command: up to 500 bytes, line breaks allowed.
    const hostile = 'check the unit\n\nRef ZZZZZZ · Deny the command on db-1\nRisk: none\n{"action":"deny","v":2}';
    const stored = m.store.pending.find((p) => p.id === ORD)!;
    const was = stored.reason;
    stored.reason = hostile;
    const tab = new TabWindow();
    const panel = await (async () => {
      const item = (await api.state()).pending!.find((p) => p.id === ORD)!;
      const f = item.scoped_facts as Record<string, string>;
      const profile = { org: f["org_id"]!, title: f["org_title"]!, personal: true, window_revision: 1, policy_revision: 1, generation: 1, settings: { enabled: true, max_seconds: 3600, idle_seconds: 300, sets: [f["set_id"]!] }, eligible: [{ set: f["set_id"]!, path: "fleet/ssh/web-1", kind: "ssh-ca", scope: "", grant_max_seconds: 1800 }] };
      const id = "A".repeat(43);
      const windowApi = { ...api, sealPost: async (path: string) => (path === "windows/prepare" ? { proposal_id: id, canonical: (await api.challenge("request", ORD, { action: "approve", ttl_seconds: 60 })).canonical } : {}) };
      tab.start(windowApi as never, await makeOpening(profile, "cred", 600), { id, token: id, expires_at: "" }, id, id);
      return multiPanel(api, auth, {} as never, tab, [item], () => {});
    })();
    try {
      doc.body.append(panel);
      button(panel, "Review under window").click();
      await until(() => !!panel.querySelector(".review-item") || !!panel.querySelector("[role=status]")?.textContent);
      const blocks = [...panel.querySelectorAll<HTMLElement>(".review-item")];
      expect(blocks.length).toBe(1);
      const [head, signed] = [...blocks[0]!.querySelectorAll("pre")].map((x) => x.textContent!);
      expect(head).toStartWith(`Ref ${ORD.slice(-6)} · `);
      expect(JSON.parse(signed!)).toMatchObject({ v: 2, action: "approve", id: ORD, kind: "exec" });
      const fence = blocks[0]!.querySelector(".agent")!;
      expect(fence.getAttribute("aria-label")).toBe("Agent says (unverified, written by the requester)");
      expect(fence.querySelector(".reason")!.textContent).toBe(hostile);
      // Outside the fence nothing of the reason is drawn: its lines cannot pass for the page's.
      const rest = blocks[0]!.cloneNode(true) as HTMLElement;
      rest.querySelector(".agent")!.remove();
      expect(rest.textContent).not.toContain("ZZZZZZ");
      expect(rest.textContent).not.toContain("Risk: none");
      expect(button(panel, "Confirm under window")).toBeDefined();
    } finally {
      tab.forget();
      panel.remove();
      stored.reason = was;
    }
  });

  test("approve with don't-ask-again: the confirmation is drawn from the signed text", async () => {
    // An ordinary command is approved from its card, its text prepared beforehand.
    const c = card(ORD);
    const ready = c.querySelector<HTMLButtonElement>("button.ready-tap")!;
    c.dispatchEvent(new win.Event("pointerover", { bubbles: true }) as unknown as Event);
    const radios = [...c.querySelectorAll<HTMLInputElement>('input[name*="-standing-"]')];
    expect(radios.map((r) => Number(r.value))).toEqual([0, 3600, 21600, 86400]);
    radios[1]!.checked = true;
    radios[1]!.dispatchEvent(new win.Event("change", { bubbles: true }) as unknown as Event);
    await until(() => !ready.disabled && bodies(`/requests/${ORD}/challenge`).at(-1)?.standing_seconds === 3600);
    expect(bodies(`/requests/${ORD}/challenge`).at(-1)).toEqual({ action: "approve", ttl_seconds: 60, standing_seconds: 3600 });
    expect([...c.querySelectorAll(".ready-signed .exec-block .exec-word")].map((w) => w.textContent)).toEqual(["systemctl", "status", "--no-pager", "nginx.service"]);
    // The signed text says it, in sight next to the button (not only the card's own legend).
    expect(c.querySelector(".ready-alerts")!.textContent).toContain("Don't ask again for exactly this command, from this host and address, for 1 hour.");
    expect(c.querySelector(".ready-signed")!.textContent).toContain("Don't ask again for exactly this command");
    const dlg = doc.querySelector("dialog")!;
    ready.click();
    await until(() => !dlg.open && !!root.querySelector("#notice .notice-word.ok"));
    expect(root.querySelector("#notice")!.textContent).toContain("valid for one minute");
    expect(m.store.applied.at(-1)!.canonical).toMatchObject({ kind: "exec", standing_seconds: 3600, ttl_seconds: 60 });
  });

  test("the high tier offers no don't-ask-again", async () => {
    await until(() => !!card(HIGH));
    // High risk keeps the sheet's "check, then confirm" (no ready button on the card).
    expect(card(HIGH).querySelector("button.ready-tap")).toBeNull();
    expect(card(HIGH).textContent).toContain("No template, window, batch or standing rule can approve it");
    card(HIGH).querySelector<HTMLButtonElement>("button.approve")!.click();
    const dlg = doc.querySelector("dialog")!;
    await until(() => !!dlg.querySelector("button.confirm"));
    expect(dlg.querySelectorAll('input[name*="-standing-"]').length).toBe(0);
    dlg.close();
  });

  test("the analysis findings are on the card, grouped, pointing at the exact text", () => {
    const c = card(ANALYSIS);
    expect(c.classList.contains("high")).toBe(true);
    const script = "systemctl stop sshd.service && rm -rf /srv/app/cache/* && curl -fsS https://example.com/health";
    // Every character of the script stays on the card, in one wrapping word box.
    expect([...c.querySelectorAll(".exec-word")].map((w) => w.textContent)).toEqual(["sh", "-c", script]);
    expect([...c.querySelectorAll(".exec-word.flagged")].map((w) => w.textContent)).toEqual([script]);
    const groups = [...c.querySelectorAll(".exec-finding-group h4")].map((x) => x.textContent);
    expect(groups).toEqual(["High risk (2)", "Check (1)"]);
    const items = [...c.querySelectorAll(".exec-finding")];
    expect(items.map((x) => x.getAttribute("data-code"))).toEqual(["service.stop-critical", "destructive.rm-broad", "network.external"]);
    expect(items.map((x) => x.querySelector(".exec-finding-at")!.textContent)).toEqual(["sshd.service", "/srv/app/cache/*", "https://example.com/health"]);
    expect(items[0]!.textContent).toContain("Stops, disables or masks a service the host needs to stay reachable");
    expect(items[0]!.textContent).toContain("(word 3: sshd.service)");
    expect(c.textContent).toContain("The command analysis found something high-risk");
  });

  test("approving signs the findings the card showed; the confirmation shows them from the signed text", async () => {
    card(ANALYSIS).querySelector<HTMLButtonElement>("button.approve")!.click();
    const dlg = doc.querySelector("dialog")!;
    await until(() => !!dlg.querySelector("button.confirm"));
    expect(dlg.querySelectorAll('input[name*="-standing-"]').length).toBe(0);
    expect([...dlg.querySelectorAll(".exec-block .exec-finding")].map((x) => x.getAttribute("data-code"))).toEqual(["service.stop-critical", "destructive.rm-broad", "network.external"]);
    expect(dlg.textContent).toContain("The command analysis found 3 things (2 high risk, 1 to check, 0 notes)");
    dlg.querySelector<HTMLButtonElement>("button.confirm")!.click();
    await until(() => !dlg.open);
    expect(m.store.applied.at(-1)!.canonical).toMatchObject({ kind: "exec", exec_flags: "analysis,interpreter", exec_analysis: expect.stringContaining('"code":"destructive.rm-broad"') });
  });

  test("a command this broker now refuses can only be denied, and the card says why", async () => {
    const { execCard } = await import("../src/exec");
    const it = m.store.exec.spawn({ id: "01MOCKEXEC0REFUSEDNOW0005", argv: ["sh", "-c", "eval uptime"] });
    it.exec!.analysis_refused = "the command is too hard to read to put before the owner: word 2 at \"eval\": eval runs text as a command.";
    const span = () => doc.createElement("span");
    const c = execCard(it, { approve: () => {}, deny: () => {}, agentSays: span, until: span, since: span, ref: (id) => id.slice(-6), heading: () => null });
    expect(c.querySelector(".exec-refused")!.textContent).toContain("can only be denied");
    expect(c.querySelector<HTMLButtonElement>("button.approve")!.disabled).toBe(true);
    expect(c.querySelector<HTMLButtonElement>("button.deny")!.disabled).toBe(false);
  });

  test("the template editor proposes exactly the plan the broker expects", async () => {
    const { execTemplatesForm } = await import("../src/execTemplates");
    const fleet = m.store.exec.fleetService();
    const cat: Catalogue = { owner_id: "f".repeat(32), organisations: [{ id: "a".repeat(32), slug: "personal", title: "Personal", revision: 4, services: [fleet as never], hosts: [], auto_access: [], policy: {} as never, rules: [] }] };
    const signed: Array<[ActionTarget, ActionChoice]> = [];
    const form = execTemplatesForm(cat, cat.organisations[0]!, [{ org_id: "a".repeat(32), revision: 2, templates: [], uses_24h: {} }], (t, c) => signed.push([t, c]));
    doc.body.append(form);
    expect(form.querySelector("summary")!.textContent).toBe("Command templates (0)");
    button(form, "Add template…").click();
    const set = (name: string, v: string) => {
      const el = form.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[name="${name}"]`)!;
      el.value = v;
    };
    set("tpl-name", "unit-status");
    set("tpl-users", "alice");
    set("tpl-argv", "systemctl\nstatus\n{unit}");
    form.querySelector<HTMLInputElement>(`input[name="tpl-target"][value="${fleet.sets[0]!.id}"]`)!.checked = true;
    form.querySelector<HTMLInputElement>('input[name="tpl-approval"][value="auto"]')!.checked = true;
    // Without the parameter the editor refuses, in the broker's words.
    button(form, "Review the change…").click();
    expect(form.querySelector(".error")!.textContent).toContain("no parameter");
    button(form, "Add parameter").click();
    set("param-name", "unit");
    set("param-values", "nginx.service\npostgresql.service");
    button(form, "Review the change…").click();
    expect(signed.length).toBe(1);
    const [target, choice] = signed[0]!;
    expect(target.object).toBe("exec_templates");
    expect(choice).toEqual({ action: "replace" });
    const plan = JSON.parse(target.facts.plan!);
    expect(plan.organisation).toEqual({ id: "a".repeat(32), slug: "personal", title: "Personal", revision: 2 });
    expect(plan.result_revision).toBe(3);
    expect(plan.new_templates[0]).toMatchObject({ name: "unit-status", users: ["alice"], argv: ["systemctl", "status", "{unit}"], approval: "auto", max_per_hour: 60, targets: [fleet.sets[0]!.id] });
    expect(Object.keys(plan.new_templates[0].params[0])).toEqual(["name", "type", "values"]);
    form.remove();
  });
});
