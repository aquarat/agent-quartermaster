// Settings → Configuration, in happy-dom against the mock: the card shows every difference
// (an added target's unset host key, false and 0 included), warns about look-alike names and
// an unpinned host key, the text the passkey signs is exactly that difference (with
// installation and epoch on a sealed broker), and a canonical that says anything else is
// refused before the tap. An incomplete difference cannot be approved.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi, type Api } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { configPinSummary, configReviewCard, expectedRepin, type ConfigReview } from "../src/configReview";
import { fakeAuth, jarFetch } from "./helpers";

const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}
const cells = (row: Element | null) => [...(row?.querySelectorAll("td") ?? [])].map((td) => td.textContent);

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
      const v = (await api.configReview!())!;
      expect(v.repins).toBe(0);
      const r = v.review!;
      const el = configReviewCard(r, { api, auth, refresh: () => {}, rp });
      body().append(el);
      expect(el.querySelector("h3")!.textContent).toBe("Configuration changed");
      expect(el.querySelector(".held")!.textContent).toContain("SSH targets db-1, forge, old-box");
      const changed = el.querySelector('[data-target="db-1"]')!;
      expect(changed.querySelector("h4")!.textContent).toBe("Changed SSH target db-1");
      expect(cells(changed.querySelector('tr[data-key="address"]'))).toEqual(["address", '"192.0.2.61"', '"192.0.2.62"']);
      // An added target: false and 0 are shown, and the host key that is not set has a row
      // and a warning.
      const added = el.querySelector('[data-target="forge"]')!;
      expect(cells(added.querySelector('tr[data-key="high_risk"]'))).toEqual(["high_risk", "(not set)", "false"]);
      expect(cells(added.querySelector('tr[data-key="max_ttl_seconds"]'))).toEqual(["max_ttl_seconds", "(not set)", "0 (the global maximum)"]);
      expect(cells(added.querySelector('tr[data-key="host_key"]'))).toEqual(["host_key", "(not set)", "(not set)"]);
      expect(added.querySelector(".warn")!.textContent).toContain("the first key the server presents will be trusted");
      expect(el.querySelector('[data-target="old-box"] h4')!.textContent).toBe("Removed SSH target old-box");
      expect(el.querySelector('[data-target="old-box"] .warn')).toBeNull();
      expect([...el.querySelectorAll(".config-effects li")].map((li) => li.getAttribute("data-effect"))).toEqual(["revise", "add", "archive"]);
      expect(el.querySelector('.config-effects li[data-effect="add"]')!.textContent).toContain("default policy");
      expect(el.textContent).toContain(r.pinned_sha256);
      expect(el.textContent).toContain(r.config_sha256);
      expect(el.textContent).toContain("Restore /etc/aqmas/config.toml");
      el.remove();
    });

    test("approving is one tap over exactly the shown difference", async () => {
      const r = (await api.configReview!())!.review!;
      const seal = sealed ? await api.sealStatus!() : null;
      const el = configReviewCard(r, { api, auth, seal: seal ? { installation: seal.installation, epoch: seal.epoch } : null, refresh: () => {}, rp });
      body().append(el);
      const gets = auth.gets.length;
      el.querySelector<HTMLButtonElement>("button.approve")!.click();
      await until(() => !!el.querySelector("[role=status] p"));
      expect(el.querySelector("[role=status]")!.textContent).toBe("Approved: the new configuration is pinned and served.");
      expect(auth.gets.length).toBe(gets + 1);
      expect(m.store.configReview.pinned).toEqual([r.config_sha256]);
      const v = (await api.configReview!())!;
      expect(v.review).toBeNull();
      expect(v.repins).toBe(1);
      expect(v.pinned_sha256).toBe(r.config_sha256);
      const summary = configPinSummary(v);
      expect(summary.textContent).toContain("re-pinned 1 time, last ");
      expect((await api.state()).config_changed).toBeUndefined();
      el.remove();
    });
  });
}

describe("configuration review card, offline", () => {
  const review: ConfigReview = {
    pinned_sha256: "a".repeat(64),
    config_sha256: "b".repeat(64),
    pinned_verified: false,
    complete: true,
    targets: [],
    sections: [{ section: "ttl", fields: [{ key: "max_seconds", old: "28800", new: "86400" }] }],
    effects: [{ path: "personal/fleet/db-1", effect: "revise" }],
    held: { targets: [], all_targets: true, cloudflare: true, ttl: true },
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
  const noApi = {} as Api;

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
    expect(el.querySelector(".held")!.textContent).toContain("the pinned values stay in use");
    expect(el.querySelector('[data-section="ttl"] h4')!.textContent).toBe("[ttl]");
    el.querySelector<HTMLButtonElement>("button.approve")!.click();
    await until(() => !!el.querySelector("[role=status] .error"));
    expect(el.querySelector("[role=status]")!.textContent).toContain("Canonical differs");
    expect(auth.gets.length).toBe(0);
    expect(posts).toEqual(["challenge"]);
    el.remove();
  });

  test("an incomplete difference offers no approval", () => {
    const el = configReviewCard({ ...review, complete: false }, { api: noApi, auth: fakeAuth(), refresh: () => {} });
    expect(el.querySelector("button.approve")).toBeNull();
    expect(el.textContent).toContain("cannot be shown completely");
  });

  test("look-alike names and an unpinned host key are flagged; any key is shown", () => {
    const r: ConfigReview = {
      ...review,
      pinned_verified: true,
      sections: [],
      targets: [
        {
          name: "db-1",
          change: "changed",
          fields: [
            { key: "address", old: '"db.example.com"', new: '"db.exаmple.com"' },
            { key: "principal", old: '"alice@forge"', new: '"аlice@forge"' },
            { key: "host_key", old: '"ssh-ed25519 AAAA"', new: "" },
            { key: "source_address", old: "", new: "false" },
          ],
        },
      ],
    };
    const el = configReviewCard(r, { api: noApi, auth: fakeAuth(), refresh: () => {} });
    const warns = [...el.querySelectorAll('[data-target="db-1"] .warn')].map((w) => w.textContent);
    expect(warns.length).toBe(4);
    expect(warns[0]).toContain("new address");
    expect(warns[1]).toContain("new principal");
    expect(warns[2]).toContain("not pinned");
    expect(warns[3]).toContain("will work from any address, up to 1 h");
    expect(cells(el.querySelector('tr[data-key="source_address"]'))).toEqual(["source_address", "(not set)", "false"]);
  });

  test("source_address = false and exec_helper_user_owned are explained; the implied cap is labelled; templates are named", () => {
    const r: ConfigReview = {
      ...review,
      pinned_verified: true,
      sections: [],
      command_templates: ["personal/fleet/forge"],
      targets: [
        {
          name: "forge",
          change: "changed",
          fields: [
            { key: "max_ttl_seconds", old: "0", new: "3600" },
            { key: "source_address", old: "", new: "false" },
          ],
        },
        {
          name: "web-1",
          change: "changed",
          fields: [
            { key: "max_ttl_seconds", old: "0", new: "3600" },
            { key: "exec_helper", old: "", new: '".local/bin/aqmas"' },
            { key: "exec_helper_user_owned", old: "", new: "true" },
          ],
        },
      ],
    };
    const el = configReviewCard(r, { api: noApi, auth: fakeAuth(), refresh: () => {} });
    const forge = [...el.querySelectorAll('[data-target="forge"] .warn')].map((w) => w.textContent);
    expect(forge).toEqual(["source_address = false: certificates for this target will work from any address, up to 1 h. Whoever obtains a copy of one can use it from anywhere until it expires. Every certificate needs its own tap."]);
    expect(el.querySelector('[data-target="forge"] tr[data-key="max_ttl_seconds"] .implied')!.textContent).toContain("implied by source_address = false");
    // Without source_address = false, a cap of 3600 is just a value.
    expect(el.querySelector('[data-target="web-1"] tr[data-key="max_ttl_seconds"] .implied')).toBeNull();
    const web = [...el.querySelectorAll('[data-target="web-1"] .warn')].map((w) => w.textContent);
    expect(web.length).toBe(1);
    expect(web[0]).toContain("exec_helper_user_owned = true");
    expect(el.querySelector(".config-effects")!.textContent).toContain("command templates");
    expect(el.querySelector(".config-templates p")!.textContent).toContain("Removed from every command template");
    expect([...el.querySelectorAll(".config-templates li")].map((li) => li.textContent)).toEqual(["personal/fleet/forge"]);
  });
});
