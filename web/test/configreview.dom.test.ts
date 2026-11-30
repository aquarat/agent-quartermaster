// Settings → Configuration changed, in happy-dom against the mock: the card shows every
// difference, the text the passkey signs is exactly that difference (with installation and
// epoch on a sealed broker), and a canonical that says anything else is refused before the tap.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi, type Api } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { configReviewCard, expectedRepin, type ConfigReview } from "../src/configReview";
import { fakeAuth, jarFetch } from "./helpers";

const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

for (const sealed of [false, true]) {
  describe(`configuration review card (${sealed ? "sealed" : "unsealed"} broker)`, () => {
    const m = startMock({ port: 0, distDir: null, vault: sealed, configChange: true });
    const win = new Window({ url: m.url + "/" });
    const G = globalThis as Record<string, unknown>;
    const saved: Record<string, unknown> = {};
    const api = createApi({ base: m.url, fetch: jarFetch() });
    const auth = fakeAuth(m.url);
    const rp = new URL(m.url).hostname;
    const body = () => win.document.body as unknown as HTMLElement;

    beforeAll(async () => {
      for (const k of GLOBALS) {
        saved[k] = G[k];
        G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
      }
      await completeLogin(api, auth, await prepareLogin(api));
    });
    afterAll(async () => {
      await win.happyDOM.abort();
      win.close();
      m.stop();
      for (const k of GLOBALS) G[k] = saved[k];
    });

    test("the state says a review waits; the card lists every difference as text", async () => {
      expect((await api.state()).config_changed).toBe(true);
      const r = (await api.configReview!())!;
      const el = configReviewCard(r, { api, auth, refresh: () => {}, rp });
      body().append(el);
      expect(el.querySelector("h3")!.textContent).toBe("Configuration changed");
      expect(el.querySelector(".held")!.textContent).toContain("SSH targets db-1, forge, old-box");
      const changed = el.querySelector('[data-target="db-1"]')!;
      expect(changed.querySelector("h4")!.textContent).toBe("Changed SSH target db-1");
      const row = changed.querySelector('tr[data-key="address"]')!;
      expect([...row.querySelectorAll("td")].map((td) => td.textContent)).toEqual(["address", '"192.0.2.61"', '"192.0.2.62"']);
      // A key a newer broker adds (source_address) is shown like any other.
      const added = el.querySelector('[data-target="forge"]')!;
      expect([...added.querySelectorAll('tr[data-key="source_address"] td')].map((td) => td.textContent)).toEqual(["source_address", "(not set)", "false"]);
      expect(el.querySelector('[data-target="old-box"] h4')!.textContent).toBe("Removed SSH target old-box");
      expect([...el.querySelectorAll(".config-effects li")].map((li) => li.textContent)).toEqual([
        "personal/fleet/db-1: new revision",
        "personal/fleet/forge: added (or restored)",
        "personal/fleet/old-box: archived",
      ]);
      expect(el.textContent).toContain(r.pinned_sha256);
      expect(el.textContent).toContain(r.config_sha256);
      expect(el.textContent).toContain("Restore /etc/aqmas/config.toml");
      el.remove();
    });

    test("approving is one tap over exactly the shown difference", async () => {
      const r = (await api.configReview!())!;
      const seal = sealed ? await api.sealStatus!() : null;
      const el = configReviewCard(r, { api, auth, seal: seal ? { installation: seal.installation, epoch: seal.epoch } : null, refresh: () => {}, rp });
      body().append(el);
      const gets = auth.gets.length;
      el.querySelector<HTMLButtonElement>("button.approve")!.click();
      await until(() => !!el.querySelector("[role=status] p"));
      expect(el.querySelector("[role=status]")!.textContent).toBe("Approved: the new configuration is pinned and served.");
      expect(auth.gets.length).toBe(gets + 1);
      expect(m.store.configReview.pinned).toEqual([r.config_sha256]);
      expect(await api.configReview!()).toBeNull();
      expect((await api.state()).config_changed).toBeUndefined();
      el.remove();
    });
  });
}

describe("configuration review card refuses another text", () => {
  const review: ConfigReview = {
    pinned_sha256: "a".repeat(64),
    config_sha256: "b".repeat(64),
    pinned_verified: false,
    targets: [],
    sections: [{ section: "ttl", fields: [{ key: "max_seconds", old: "28800", new: "86400" }] }],
    effects: [{ path: "personal/fleet/db-1", effect: "revise" }],
    held: { targets: [], all_targets: true, cloudflare: true },
  };
  const win = new Window({ url: "https://aqmas.example.com/" });
  const G = globalThis as Record<string, unknown>;
  const saved: Record<string, unknown> = {};
  beforeAll(() => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("a canonical for another difference is never signed", async () => {
    const auth = fakeAuth("https://aqmas.example.com");
    const other = { ...review, held: { ...review.held, cloudflare: false } };
    const text = JSON.stringify(
      Object.fromEntries(
        Object.entries({ ...expectedRepin(other), issued_at: "2026-11-30T10:00:00Z", nonce: "A".repeat(43) }).sort(([a], [b]) => (a < b ? -1 : 1)),
      ),
    );
    const posts: string[] = [];
    const api = {
      configPost: async (path: string) => {
        posts.push(path);
        return { canonical: text, challenge_id: "c", public_key: { publicKey: { challenge: "A".repeat(43), rpId: "aqmas.example.com" } } };
      },
    } as unknown as Api;
    const el = configReviewCard(review, { api, auth, refresh: () => {}, rp: "aqmas.example.com" });
    (win.document.body as unknown as HTMLElement).append(el);
    expect(el.querySelector(".warn")!.textContent).toContain("could not be read back");
    expect(el.querySelector(".held")!.textContent).toContain("every SSH target and Cloudflare");
    expect(el.querySelector('[data-section="ttl"] h4')!.textContent).toBe("[ttl]");
    el.querySelector<HTMLButtonElement>("button.approve")!.click();
    await until(() => !!el.querySelector("[role=status] .error"));
    expect(el.querySelector("[role=status]")!.textContent).toContain("Canonical differs");
    expect(auth.gets.length).toBe(0);
    expect(posts).toEqual(["challenge"]);
  });
});
