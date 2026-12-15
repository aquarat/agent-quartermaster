// "Don't ask again" for SSH logins (issue #23) in happy-dom: the card offers it only up to the
// key's limit (nothing while the limit is off, never on a hand-out), and a live rule is an
// Approvals item with Revoke.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import type { Api } from "../src/api";
import type { SealView } from "../src/sealPanel";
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

const set = (cap: number): VaultSet =>
  ({ org_id: "o", org_slug: "acme", org_title: "Acme", service_id: "v", service_slug: "forge", service_title: "Forge", set_id: "s", set_slug: "deploy-key", set_title: "Deploy key", kind: "ssh-key", revision: 0, scheme: "ssh-ed25519", fingerprint: "SHA256:x", standing_cap_seconds: cap }) as unknown as VaultSet;
const req = (use: "ssh-agent" | "ssh-handout"): SignRequest =>
  ({ id: "01KB2F8Z6S0N4J6C1R9V7Y3QWX", set: "s", path: "acme/forge/deploy-key", title: "Acme / Forge / Deploy key", scheme: "ssh-ed25519", public_key: "", items: [], use, status: "pending", host: "build-1", address: "192.0.2.21", reason: "clone", ttl_seconds: use === "ssh-agent" ? 600 : 0, max_signatures: use === "ssh-agent" ? 5 : 1, soft_cap_seconds: 86400, used: 0, deadline: Date.now() + 60_000, not_after: 0 }) as unknown as SignRequest;
const rule: SSHStanding = { id: "01KB2F8Z6S0N4J6C1R9V7Y3QWY", set: "s", path: "acme/forge/deploy-key", host: "build-1", enrollment: "E", address: "192.0.2.21", max_ttl_seconds: 600, max_signatures: 5, created_at: Date.now(), expires_at: Date.now() + 3_600_000, uses: 2 };
const host = { api: {} as Api, auth: {} as never, changed() {} } as VaultHost;
const seal = { installation: "i", epoch: "e" } as unknown as SealView;
const state = (cap: number, requests: SignRequest[], rules: SSHStanding[] = []): VaultState => ({ schemes: [], organisations: [], sets: [set(cap)], requests, ssh_standing: rules }) as unknown as VaultState;

describe("SSH logins: don't ask again on the card", () => {
  test("offered up to the key's limit, never while it is off or on a hand-out", async () => {
    const { signItems } = await import("../src/vaultPage");
    const options = (cap: number, use: "ssh-agent" | "ssh-handout") => {
      const card = signItems(host, seal, state(cap, [req(use)]))[0]!.card() as HTMLElement;
      const sel = card.querySelector<HTMLSelectElement>("select.ssh-standing");
      return sel ? [...sel.options].map((o) => Number(o.value)) : [];
    };
    expect(options(0, "ssh-agent")).toEqual([]);
    expect(options(21600, "ssh-agent")).toEqual([0, 3600, 21600]);
    expect(options(86400, "ssh-agent")).toEqual([0, 3600, 21600, 86400]);
    expect(options(86400, "ssh-handout")).toEqual([]);
  });

  test("a live rule is an Approvals item with Revoke", async () => {
    const { signItems } = await import("../src/vaultPage");
    const items = signItems(host, seal, state(3600, [], [rule]));
    expect(items.map((i) => i.id)).toEqual(["sshrule-" + rule.id]);
    expect(items[0]!.waiting).toBe(false);
    const card = items[0]!.card() as HTMLElement;
    expect(card.textContent).toContain("acme/forge/deploy-key · build-1 · don't ask again");
    expect(card.textContent).toContain("up to 5 logins");
    expect(card.textContent).toContain("used 2 times");
    expect([...card.querySelectorAll("button")].map((b) => b.textContent)).toEqual(["Revoke…"]);
  });
});
