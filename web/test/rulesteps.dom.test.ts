// "Don't ask again" beyond 24 hours for every kind (decision 261217-163555-01) in happy-dom:
// the pages offer 3, 7 and 30 days only where the broker's ceiling ([ttl] rule_max_hours, the
// vault state's rule_max_seconds) allows them, never more than the broker accepts, and
// exactly the old steps at the default (24 hours).
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import type { Api } from "../src/api";
import type { SealView } from "../src/sealPanel";
import type { GHOwnerRequest } from "../src/github";
import type { FJOwnerRequest, LinOwnerRequest } from "../src/types";
import type { VaultSet, VaultState } from "../src/vault";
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

const H = 3600;
const D = 86400;
const DEFAULT = [0, H, 6 * H, D];
const values = (sel: HTMLSelectElement | null) => [...(sel?.options ?? [])].map((o) => Number(o.value));

describe("the steps", () => {
  test("1, 6 and 24 hours, then 3, 7 and 30 days only up to the cap, and the cap itself", async () => {
    const { ruleSteps, limitOptions, ruleWords, standingCapMost } = await import("../src/vault");
    expect(ruleSteps(0)).toEqual([]);
    expect(ruleSteps(2 * H)).toEqual([H]);
    expect(ruleSteps(D)).toEqual([H, 6 * H, D]);
    expect(ruleSteps(48 * H)).toEqual([H, 6 * H, D, 48 * H]);
    expect(ruleSteps(3 * D)).toEqual([H, 6 * H, D, 3 * D]);
    expect(ruleSteps(7 * D)).toEqual([H, 6 * H, D, 3 * D, 7 * D]);
    expect(ruleSteps(10 * D)).toEqual([H, 6 * H, D, 3 * D, 7 * D, 10 * D]);
    expect(ruleSteps(720 * H)).toEqual([H, 6 * H, D, 3 * D, 7 * D, 30 * D]);
    // A limit select: off, the steps up to the ceiling, and the current limit (kept by the broker).
    expect(limitOptions(D, 0)).toEqual(DEFAULT);
    expect(limitOptions(D, 7 * D)).toEqual([...DEFAULT, 7 * D]);
    expect(limitOptions(7 * D, 1800)).toEqual([0, 1800, H, 6 * H, D, 3 * D, 7 * D]);
    expect([0, 90 * 60, H, 6 * H, 3 * D].map((s) => ruleWords(s))).toEqual(["off", "90 minutes", "1 hour", "6 hours", "3 days"]);
    // Every kind follows the ceiling now, env sets and secrets too.
    for (const kind of ["env-set", "secret", "ssh-key", "signer"]) expect(standingCapMost({ kind } as VaultSet, 7 * D)).toBe(7 * D);
  });

  test("env set cards: the set's limit, as the broker sends it within its ceiling", async () => {
    const { standingChoices, hoursWords } = await import("../src/envsets");
    // The card names the long steps in days, as the item pages do.
    expect([H, 6 * H, D, 3 * D, 30 * D, 25 * H, 90 * 60].map(hoursWords)).toEqual(["1 hour", "6 hours", "24 hours", "3 days", "30 days", "25 hours", "90 minutes"]);
    expect(standingChoices(D)).toEqual([H, 6 * H, D]);
    expect(standingChoices(7 * D)).toEqual([H, 6 * H, D, 3 * D, 7 * D]);
    expect(standingChoices(30 * D)).toEqual([H, 6 * H, D, 3 * D, 7 * D, 30 * D]);
  });

  test("tree read cards: 1, 4, 8 and 24 hours, then the long steps up to the view's ceiling", async () => {
    const { ruleChoices } = await import("../src/tree");
    expect(ruleChoices(1800, D)).toEqual([0, H, 4 * H, 8 * H, D]);
    expect(ruleChoices(1800, 7 * D)).toEqual([0, H, 4 * H, 8 * H, D, 3 * D, 7 * D]);
    expect(ruleChoices(2 * D, 7 * D)).toEqual([0, 3 * D, 7 * D]);
    expect(ruleChoices(1800, 6 * H)).toEqual([0, H, 4 * H]);
  });
});

describe("the item pages: a limit up to the broker's ceiling", () => {
  test("GitHub, Forgejo and Linear bounds editors", async () => {
    const gh = await import("../src/githubPage");
    const fj = await import("../src/forgejoPage");
    const lin = await import("../src/linearPage");
    const ghb = (await import("../src/ghaccess")).defaultBounds(false);
    const fjb = (await import("../src/fjaccess")).defaultBounds();
    const linb = (await import("../src/linaccess")).defaultBounds();
    const opts = (el: HTMLElement, id: string) => values(el.querySelector<HTMLSelectElement>(`#${id}-standing`));
    for (const [most, cap, want] of [
      [D, 0, DEFAULT],
      [7 * D, 0, [0, H, 6 * H, D, 3 * D, 7 * D]],
      [720 * H, 0, [0, H, 6 * H, D, 3 * D, 7 * D, 30 * D]],
      // A limit set under a higher ceiling is kept as it is (the broker keeps it), never raised.
      [D, 7 * D, [...DEFAULT, 7 * D]],
    ] as Array<[number, number, number[]]>) {
      expect(opts(gh.boundsEditor({ ...ghb, standing_cap_seconds: cap }, false, "a", most).el, "a")).toEqual(want);
      expect(opts(fj.boundsEditor({ ...fjb, standing_cap_seconds: cap }, "b", most).el, "b")).toEqual(want);
      expect(opts(lin.boundsEditor({ ...linb, standing_cap_seconds: cap }, "c", most).el, "c")).toEqual(want);
    }
    // A longer limit reads back as what was chosen; the broker checks it against its ceiling.
    const ed = gh.boundsEditor(ghb, false, "d", 7 * D);
    const sel = ed.el.querySelector<HTMLSelectElement>("#d-standing")!;
    sel.value = String(7 * D);
    expect(ed.read()).toMatchObject({ standing_cap_seconds: 7 * D });
  });

  test("the host gives the ceiling; without one the page offers 24 hours at most", async () => {
    const { hostRuleMax } = await import("../src/vaultPage");
    expect(hostRuleMax({} as VaultHost)).toBe(D);
    expect(hostRuleMax({ ruleMax: () => 7 * D } as unknown as VaultHost)).toBe(7 * D);
  });
});

describe("request cards: up to the limit the broker sends (the item's, within its ceiling)", () => {
  const host = { api: {} as Api, auth: {}, changed: () => {} } as unknown as VaultHost;
  const seal = {} as SealView;
  const set = (kind: string) => ({ org_id: "o", org_slug: "acme", org_title: "Acme", service_id: "v", service_slug: "app", service_title: "App", set_id: "s", set_slug: "item", set_title: "Item", kind, revision: 1, ...(kind === "linear" ? { linear: { viewer_id: "u-1", viewer_name: "Owner Example", workspace: "Example Co", teams: [] } } : {}) }) as unknown as VaultSet;
  const ask = { id: "01JREQUEST0000000000000001", ref: "000001", status: "pending", path: "acme/app/item", set_id: "s", host: "build-1", address: "192.0.2.10", enrollment: "e".repeat(32), class: "agent", admission_generation: 1, policy_revision: 1, service_revision: 1, reason: "work", created_at: 1, expires_at: Date.now() + 600_000, ttl_seconds: 3600, high_risk: false, soft_cap_seconds: 86400, calls: 0, writes: 0 };
  const state = (kind: string, key: string, req: unknown) => ({ schemes: [], organisations: [], sets: [set(kind)], requests: [], [key]: [req] }) as unknown as VaultState;

  test("GitHub", async () => {
    const { githubItems } = await import("../src/githubPage");
    const offer = (cap: number) => {
      const req = { ...ask, kind: "github", login: "owner", repositories: ["acme/app"], level: "read", caps: [], standing_cap_seconds: cap, main_has_workflow_scope: false } as unknown as GHOwnerRequest;
      const card = githubItems(host, seal, state("github", "github", req))[0]!.card() as HTMLElement;
      return values(card.querySelector<HTMLSelectElement>(`#ghq-s-${ask.id}`));
    };
    expect(offer(D)).toEqual(DEFAULT);
    expect(offer(7 * D)).toEqual([0, H, 6 * H, D, 3 * D, 7 * D]);
    expect(offer(0)).toEqual([0]);
  });

  test("Forgejo", async () => {
    const { forgejoItems } = await import("../src/forgejoPage");
    const offer = (cap: number) => {
      const req = { ...ask, kind: "forgejo", login: "bot", repositories: ["acme/app"], level: "read", caps: [], standing_cap_seconds: cap } as unknown as FJOwnerRequest;
      const card = forgejoItems(host, seal, state("forgejo", "forgejo", req))[0]!.card() as HTMLElement;
      return values(card.querySelector<HTMLSelectElement>(`#fjq-s-${ask.id}`));
    };
    expect(offer(D)).toEqual(DEFAULT);
    expect(offer(3 * D)).toEqual([0, H, 6 * H, D, 3 * D]);
  });

  test("Linear", async () => {
    const { linearItems } = await import("../src/linearPage");
    const offer = (cap: number) => {
      const req = { ...ask, kind: "linear", viewer_id: "u-1", viewer_name: "Owner Example", workspace: "Example Co", level: "read", caps: [], standing_cap_seconds: cap } as unknown as LinOwnerRequest;
      const card = linearItems(host, seal, state("linear", "linear", req))[0]!.card() as HTMLElement;
      return values(card.querySelector<HTMLSelectElement>(`#linq-s-${ask.id}`));
    };
    expect(offer(D)).toEqual(DEFAULT);
    expect(offer(30 * D)).toEqual([0, H, 6 * H, D, 3 * D, 7 * D, 30 * D]);
  });
});
