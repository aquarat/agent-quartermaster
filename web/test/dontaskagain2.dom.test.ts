// "Don't ask again" after the owner's answers of 2026-12-17 (issue #23) in happy-dom: the SSH,
// Cloudflare and command cards offer up to the binding's class maximum (720 hours on an owner
// device) and "until revoked" where the policy offers it; the policy form shows the switch and
// signs what it shows; the signing card offers a signing rule only when the key's limit and the
// broker's hourly cap are on, and says plainly what it allows; a signing rule is an Approvals
// item with Revoke.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import type { Api } from "../src/api";
import type { Catalogue, Org } from "../src/catalogue";
import type { ActionChoice, ActionTarget } from "../src/flows";
import type { SealView } from "../src/sealPanel";
import type { PendingItem } from "../src/types";
import type { SignRequest, SSHStanding, VaultSet, VaultState } from "../src/vault";
import type { VaultHost } from "../src/vaultPage";

const win = new Window({ url: "https://aqmas.example.net/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator", "CSS"];
beforeAll(() => {
  for (const k of GLOBALS) {
    saved[k] = G[k];
    G[k] = (win as unknown as Record<string, unknown>)[k];
  }
});
afterAll(() => {
  for (const k of GLOBALS) G[k] = saved[k];
});

const values = (el: HTMLElement | null, name: string) => [...(el?.querySelectorAll<HTMLInputElement>(`input[name*="-${name}-"]`) ?? [])].map((i) => i.value);

describe("cards: up to the class maximum, and until revoked when offered", () => {
  const ssh = (hours: number, forever = false) =>
    ({
      id: "01KB2F8Z6S0N4J6C1R9V7Y3QWA", kind: "ssh", risk: "low", requesting_host: "laptop", ttl_requested: 1800, ttl_max: 28800, max_standing_hours: hours,
      ssh: { login_user: "deploy", target_host: "web-1" },
      scoped_facts: { offers_standing: true, ...(forever ? { offers_standing_indefinite: true } : {}) },
    }) as unknown as PendingItem;
  const cf = (hours: number, forever = false) =>
    ({
      id: "01KB2F8Z6S0N4J6C1R9V7Y3QWB", kind: "cloudflare", risk: "low", requesting_host: "laptop", ttl_requested: 1800, ttl_max: 28800, max_standing_hours: hours,
      cloudflare: { scope: "cf.read", params: null, scope_params: "", mode: "proxy", ip_condition: "", title: "", description: "", risk: "low", standing_allowed: true },
      scoped_facts: { offers_standing: true, ...(forever ? { offers_standing_indefinite: true } : {}) },
    }) as unknown as PendingItem;

  test("an owner device's SSH and Cloudflare cards offer 720 hours", async () => {
    const { approveChoices } = await import("../src/app");
    for (const p of [ssh(720), cf(720)]) {
      const c = approveChoices(p);
      expect(values(c.el, "standing")).toEqual(["0", "1", "6", "24", "720"]);
      expect(c.el!.textContent).toContain("for 720 hours");
      const r = [...c.el!.querySelectorAll<HTMLInputElement>('input[name*="-standing-"]')].find((i) => i.value === "720")!;
      r.checked = true;
      expect(c.read()).toMatchObject({ standing_hours: 720, standing_indefinite: false });
    }
    // An agent with the default 24 hours, and a class maximum of 8.
    expect(values(approveChoices(ssh(24)).el, "standing")).toEqual(["0", "1", "6", "24"]);
    expect(values(approveChoices(ssh(8)).el, "standing")).toEqual(["0", "1", "6", "8"]);
  });

  test("“until revoked” only when the policy offers it, and read as such", async () => {
    const { approveChoices } = await import("../src/app");
    expect(values(approveChoices(cf(24)).el, "standing")).not.toContain("-1");
    const c = approveChoices(cf(24, true));
    expect(values(c.el, "standing")).toContain("-1");
    expect(c.el!.textContent).toContain("Indefinite standing — until revoked");
    [...c.el!.querySelectorAll<HTMLInputElement>('input[name*="-standing-"]')].find((i) => i.value === "-1")!.checked = true;
    expect(c.read()).toMatchObject({ standing_indefinite: true });
  });

  test("commands: above 24 hours up to the class maximum", async () => {
    const { approveChoices } = await import("../src/app");
    const p = { id: "01KB2F8Z6S0N4J6C1R9V7Y3QWC", kind: "exec", risk: "low", requesting_host: "laptop", exec: { exec_flags: [], tier: "ordinary" }, scoped_facts: { offers_standing: true, max_standing_hours: 720, standing_default: 0 } } as unknown as PendingItem;
    expect(values(approveChoices(p).el, "standing")).toEqual(["0", "3600", "21600", "86400", String(720 * 3600)]);
  });
});

describe("the policy form: “until revoked” for auto-approval", () => {
  const policy = { default_seconds: 3600, soft_cap_seconds: 86400, indefinite: true, standing_default_seconds: 3600, standing_soft_cap_seconds: 86400, standing_indefinite: true };
  const org: Org = { id: "o1", slug: "acme", title: "Acme", revision: 4, services: [], hosts: [], auto_access: [], policy, rules: [] };
  const cat: Catalogue = { owner_id: "owner", organisations: [org] };

  test("shows the stored switch and signs exactly what it shows", async () => {
    const { policyForm } = await import("../src/catalogue");
    const asked: { t: ActionTarget; c: ActionChoice }[] = [];
    const form = policyForm(cat, org, (t, c) => asked.push({ t, c }));
    const box = [...form.querySelectorAll("label.check")].find((l) => l.textContent?.includes("Auto-approval: offer “until revoked”"))!.querySelector<HTMLInputElement>("input")!;
    expect(box.checked).toBe(true);
    expect(form.textContent).not.toContain("24 hours at most");
    const review = () => [...form.querySelectorAll("button")].find((b) => b.textContent === "Review policy replacement…")!.click();
    review();
    let plan = JSON.parse(String(asked.at(-1)!.t.facts["plan"]));
    expect(plan.old_policy.standing_indefinite).toBe(true);
    expect(plan.new_policy.standing_indefinite).toBe(true);
    box.checked = false;
    box.dispatchEvent(new win.Event("change") as unknown as Event);
    review();
    plan = JSON.parse(String(asked.at(-1)!.t.facts["plan"]));
    expect(plan.new_policy.standing_indefinite).toBe(false);
  });
});

describe("signing with a key: don't ask again on the card", () => {
  const set = (cap: number): VaultSet =>
    ({ org_id: "o", org_slug: "acme", org_title: "Acme", service_id: "v", service_slug: "release", service_title: "Release", set_id: "s", set_slug: "builds", set_title: "Builds", kind: "signer", revision: 0, scheme: "ed25519", fingerprint: "ab".repeat(32), standing_cap_seconds: cap }) as unknown as VaultSet;
  const req = (extra: Partial<SignRequest> = {}): SignRequest =>
    ({
      id: "01KB2F8Z6S0N4J6C1R9V7Y3QWD", set: "s", path: "acme/release/builds", title: "Acme / Release / Builds", scheme: "ed25519", public_key: "", status: "pending", host: "build-1", address: "192.0.2.21", reason: "sign the build",
      items: [{ name: "app.tar.gz", size: 10, sha256: "cd".repeat(32) }], ttl_seconds: 0, max_signatures: 1, soft_cap_seconds: 86400, used: 0, deadline: Date.now() + 60_000, not_after: 0, ...extra,
    }) as unknown as SignRequest;
  const host = { api: {} as Api, auth: {} as never, changed() {} } as VaultHost;
  const seal = { installation: "i", epoch: "e" } as unknown as SealView;
  const state = (cap: number, perHour: number | undefined, requests: SignRequest[], rules: SSHStanding[] = [], ruleMax = 86400): VaultState =>
    ({ schemes: [{ id: "ed25519", title: "Ed25519", signed: "the file", input: "message" }], organisations: [], sets: [set(cap)], requests, ssh_standing: rules, rule_max_seconds: ruleMax, ...(perHour === undefined ? {} : { signing_rule_per_hour: perHour }) }) as unknown as VaultState;

  test("offered up to the key's limit, never while it or the broker's hourly cap is off", async () => {
    const { signItems } = await import("../src/vaultPage");
    const options = (cap: number, perHour?: number, ruleMax = 86400) => {
      const card = signItems(host, seal, state(cap, perHour, [req()], [], ruleMax))[0]!.card() as HTMLElement;
      const sel = card.querySelector<HTMLSelectElement>("select.sign-standing");
      return sel ? [...sel.options].map((o) => Number(o.value)) : [];
    };
    expect(options(0, 30)).toEqual([]);
    expect(options(86400, 0)).toEqual([]);
    // A broker before 0.24.0 sends no hourly cap.
    expect(options(86400)).toEqual([]);
    expect(options(21600, 30)).toEqual([0, 3600, 21600]);
    expect(options(86400, 30)).toEqual([0, 3600, 21600, 86400]);
    // A key may allow longer than 24 hours when the broker's ceiling does.
    expect(options(720 * 3600, 30, 720 * 3600)).toEqual([0, 3600, 21600, 86400, 3 * 86400, 7 * 86400, 30 * 86400]);
    // Never more than the broker accepts: a limit above a ceiling lowered since is offered up to the ceiling.
    expect(options(720 * 3600, 30)).toEqual([0, 3600, 21600, 86400]);
    // A limit that is not a step is offered itself; the steps beyond a day stop below it.
    expect(options(48 * 3600, 30, 720 * 3600)).toEqual([0, 3600, 21600, 86400, 48 * 3600]);
  });

  test("a chosen rule says plainly that the host can have anything signed", async () => {
    const { signItems } = await import("../src/vaultPage");
    const card = signItems(host, seal, state(86400, 30, [req()]))[0]!.card() as HTMLElement;
    const sel = card.querySelector<HTMLSelectElement>("select.sign-standing")!;
    const text = () => card.textContent ?? "";
    expect(text()).not.toContain("The host can have anything signed");
    sel.value = "21600";
    sel.dispatchEvent(new win.Event("change") as unknown as Event);
    expect(text()).toContain("The host can have anything signed with this key, up to 30 signatures an hour, until the rule ends.");
    expect(text()).toContain("DON'T ASK AGAIN for 6 hours");
    expect(text()).toContain("A time-boxed request (--ttl) still asks.");
  });

  test("a request approved by a rule says so", async () => {
    const { signItems } = await import("../src/vaultPage");
    const card = signItems(host, seal, state(86400, 30, [req({ status: "approved", rule: "01KB2F8Z6S0N4J6C1R9V7Y3QWE", not_after: Date.now() + 600_000 })]))[0]!.card() as HTMLElement;
    expect(card.textContent).toContain("Approved without asking you, by a “don't ask again” rule.");
  });

  test("a live signing rule is an Approvals item with Revoke", async () => {
    const { signItems } = await import("../src/vaultPage");
    const rule: SSHStanding = { id: "01KB2F8Z6S0N4J6C1R9V7Y3QWF", kind: "sign", set: "s", path: "acme/release/builds", host: "build-1", enrollment: "E", address: "192.0.2.21", max_ttl_seconds: 600, max_signatures: 16, signatures_per_hour: 30, created_at: Date.now(), expires_at: Date.now() + 3_600_000, uses: 3 };
    const items = signItems(host, seal, state(86400, 30, [], [rule]));
    expect(items.map((i) => i.id)).toEqual(["sshrule-" + rule.id]);
    const card = items[0]!.card() as HTMLElement;
    expect(card.textContent).toContain("acme/release/builds · build-1 · don't ask again");
    expect(card.textContent).toContain("Signing with this key for build-1 from 192.0.2.21: single-use requests of up to 16 artifacts, whatever they contain, up to 30 signatures an hour, without asking you");
    expect(card.textContent).toContain("used 3 times");
    expect([...card.querySelectorAll("button")].map((b) => b.textContent)).toEqual(["Revoke…"]);
  });

  test("the item page offers the key's limit up to the broker's ceiling, with what it means", async () => {
    const { VaultForms } = await import("../src/vaultPage");
    const forms = new VaultForms(host);
    forms.bind(state(0, 30, [], [], 720 * 3600), seal);
    const box = forms.standingLine(set(0));
    expect([...box.querySelectorAll("option")].map((o) => Number(o.getAttribute("value")))).toEqual([0, 3600, 21600, 86400, 3 * 86400, 7 * 86400, 30 * 86400]);
    expect(box.textContent).toContain("ANYTHING signed with this key");
    expect(box.textContent).toContain("up to 30 signatures an hour");
    expect(box.textContent).toContain("keep it off for a release key");
  });
});
