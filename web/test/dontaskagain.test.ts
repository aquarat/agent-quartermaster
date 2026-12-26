// "Don't ask again" (issue #23, the owner's answers of 2026-12-17): the same 1, 6 and 24 hour
// steps on every card up to the binding's class maximum (720 hours on an owner device), "until
// revoked" again where a policy offers it, and the key rules refused by the page wherever the
// broker refuses them (a hand-out, beyond the key's limit, a signing rule the broker has off),
// before anything is sent.
import { describe, expect, test } from "bun:test";
import { STANDING_PRESETS } from "../src/format";
import { standingChoices } from "../src/exec";
import { NEW_ORG_POLICY, POLICY_WORDS } from "../src/catalogue";
import { vaultSignDecision, type SignRequest, type VaultSet } from "../src/vault";
import type { Api } from "../src/api";
import type { SealView } from "../src/sealPanel";
import type { PendingItem } from "../src/types";

describe("the same steps, up to the class maximum", () => {
  test("SSH and Cloudflare cards: off, 1, 6 or 24 hours", () => {
    expect(STANDING_PRESETS).toEqual([0, 1, 6, 24]);
  });

  test("commands: 1, 6 and 24 hours within the binding's class maximum, and the maximum when longer", () => {
    const p = (hours: number) => ({ id: "x", kind: "exec", risk: "low", exec: { exec_flags: [], tier: "ordinary" }, scoped_facts: { offers_standing: true, max_standing_hours: hours, standing_default: 0 } }) as unknown as PendingItem;
    expect(standingChoices(p(24))).toEqual([0, 3600, 21600, 86400]);
    expect(standingChoices(p(8))).toEqual([0, 3600, 21600]);
    expect(standingChoices(p(2))).toEqual([0, 3600]);
    // An owner device: up to 720 hours.
    expect(standingChoices(p(720))).toEqual([0, 3600, 21600, 86400, 720 * 3600]);
    expect(standingChoices(p(48))).toEqual([0, 3600, 21600, 86400, 48 * 3600]);
  });

  test("a new organisation starts without auto-approval until revoked; the forms offer it", () => {
    expect(NEW_ORG_POLICY.standing_indefinite).toBe(false);
    expect(POLICY_WORDS.standing_indefinite).toBe("Auto-approval: offer “until revoked”");
  });
});

describe("keys: don't ask again", () => {
  const never = (() => {
    throw Error("the page asked the broker");
  }) as unknown;
  const api = { vaultPost: never } as unknown as Api;
  const seal = { installation: "i", epoch: "e" } as unknown as SealView;
  const req = (use?: "ssh-agent" | "ssh-handout"): SignRequest =>
    ({ id: "r", set: "s", scheme: use ? "ssh-ed25519" : "ed25519", public_key: "", items: [], use, ttl_seconds: use === "ssh-handout" ? 0 : 600, max_signatures: use === "ssh-handout" ? 1 : 5, host: "h", address: "192.0.2.1" }) as unknown as SignRequest;
  const set = (kind: string, cap: number): VaultSet => ({ set_id: "s", kind, scheme: kind === "ssh-key" ? "ssh-ed25519" : "ed25519", standing_cap_seconds: cap, fingerprint: "" }) as unknown as VaultSet;

  test("refused by the page before anything is sent", async () => {
    for (const [r, s, standing] of [
      [req("ssh-agent"), set("ssh-key", 0), 3600],
      [req("ssh-agent"), set("ssh-key", 3600), 21600],
      [req("ssh-agent"), set("ssh-key", 86400), 90],
      [req("ssh-handout"), set("ssh-key", 86400), 3600],
      // A signing rule: beyond the key's limit, or with the key's limit off.
      [req(), set("signer", 3600), 21600],
      [req(), set("signer", 0), 3600],
    ] as const) {
      await expect(vaultSignDecision(api, seal, s, r, "sign-approve", r.ttl_seconds, r.max_signatures, "rp", standing, 30)).rejects.toThrow("Don't ask again");
    }
    // A signing rule on a broker that sets no hourly cap (before 0.24.0): off.
    await expect(vaultSignDecision(api, seal, set("signer", 86400), req(), "sign-approve", 600, 5, "rp", 3600, 0)).rejects.toThrow("off on this broker");
    // Never on a denial.
    await expect(vaultSignDecision(api, seal, set("signer", 86400), req(), "sign-deny", 0, 0, "rp", 3600, 30)).rejects.toThrow("Don't ask again");
  });
});

// Revoking a grant ends the rule behind it, and the confirmation names that rule: the one the
// grant came with, or the one that approved it (the broker ends both kinds).
import { decisionWords as ghWords, type GHOwnerRequest } from "../src/github";
import { decisionWords as fjWords } from "../src/forgejo";
import { decisionWords as linWords } from "../src/linear";
import type { FJOwnerRequest, LinOwnerRequest } from "../src/types";

describe("GitHub, Forgejo, Linear: what a revoke ends", () => {
  const set = {} as VaultSet;
  const rec = { repositories: ["acme/web"], level: "read", caps: [] };
  const req = (extra: object) => ({ host: "h", address: "192.0.2.1", ...extra }) as unknown;
  test("the confirmation names the rule that ends with the grant", () => {
    for (const words of [
      (r: unknown) => ghWords(set, r as GHOwnerRequest, "github-revoke", rec),
      (r: unknown) => fjWords(set, r as FJOwnerRequest, "forgejo-revoke", rec),
      (r: unknown) => linWords(set, r as LinOwnerRequest, "linear-revoke", rec),
    ]) {
      expect(words(req({}))).not.toContain("don't ask again");
      expect(words(req({ standing_until: Date.now() + 60_000 }))).toContain("and its “don't ask again” rule");
      expect(words(req({ rule: "01RULE" }))).toContain("and the “don't ask again” rule that approved it, with that rule's other grants");
    }
  });
});

// ---- the signing rule end to end against the mock: what the passkey signs ----
import { afterAll, beforeAll } from "bun:test";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { canonicalJSON, revokeEndsRule, vaultSSHStandingRevoke, vaultStandingCap, type VaultState } from "../src/vault";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth } from "./helpers";

type Json = Record<string, unknown>;
/** An Api whose challenge answers pass through `tamper` (a hostile or stale server). */
function tampering(api: Api, tamper: (meta: Json) => void): Api {
  return {
    ...api,
    vaultPost: async <T>(path: "attempt" | "challenge" | "finish", body: unknown) => {
      const res = (await api.vaultPost!<Json>(path, body)) as Json;
      if (path === "challenge") {
        const c = JSON.parse(res.canonical as string) as Json;
        const meta = JSON.parse(c.metadata as string) as Json;
        tamper(meta);
        c.metadata = canonicalJSON(meta);
        res.canonical = canonicalJSON(c);
      }
      return res as T;
    },
  };
}

describe("signing rule against the mock", () => {
  const m = startMock({ port: 0, distDir: null, vault: true });
  const api = createApi({ base: m.url, fetch: jarFetch() });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  const rp = new URL(m.url).hostname;
  let seal: SealView;
  let state: VaultState;
  const refresh = async () => {
    state = await api.vaultState!();
  };
  beforeAll(async () => {
    await completeLogin(api, auth, await prepareLogin(api));
    seal = await api.sealStatus!();
    await refresh();
  });
  afterAll(() => m.stop());

  test("the key's limit, then an approval whose signed text carries the rule and its hourly cap", async () => {
    const single = state.requests.find((r) => r.ttl_seconds === 0 && r.status === "pending" && r.use === undefined)!;
    const setOf = () => state.sets.find((s) => s.set_id === single.set)!;
    expect(setOf().kind).toBe("signer");
    expect(setOf().standing_cap_seconds).toBe(0);
    const perHour = state.signing_rule_per_hour!;
    expect(perHour).toBe(30);
    // Off until the owner sets the key's limit; then up to the broker's ceiling, no further.
    await expect(vaultSignDecision(api, seal, setOf(), single, "sign-approve", 0, single.items.length, rp, 3600, perHour)).rejects.toThrow("Don't ask again");
    await expect(vaultStandingCap(api, seal, setOf(), state.rule_max_seconds! + 3600, rp, state.rule_max_seconds)).rejects.toThrow("up to 24 hours");
    await (await vaultStandingCap(api, seal, setOf(), 86400, rp, state.rule_max_seconds)).tap(auth);
    await refresh();
    expect(setOf().standing_cap_seconds).toBe(86400);
    await expect(vaultSignDecision(api, seal, setOf(), single, "sign-approve", 0, single.items.length, rp, 86400 + 3600, perHour)).rejects.toThrow("Don't ask again");
    // A server that leaves out or changes the hourly cap, or the rule, is not signed for.
    for (const t of [(x: Json) => delete x.standing_signatures_per_hour, (x: Json) => (x.standing_signatures_per_hour = 1000), (x: Json) => (x.standing_seconds = 86400), (x: Json) => delete x.standing_seconds])
      await expect(vaultSignDecision(tampering(api, t), seal, setOf(), single, "sign-approve", 0, single.items.length, rp, 3600, perHour)).rejects.toThrow();
    const a = await vaultSignDecision(api, seal, setOf(), single, "sign-approve", 0, single.items.length, rp, 3600, perHour);
    const meta = JSON.parse(JSON.parse(a.canonical).metadata as string) as Json;
    expect(meta.standing_seconds).toBe(3600);
    expect(meta.standing_signatures_per_hour).toBe(30);
    expect(a.detail).toContain(`DON'T ASK AGAIN for 1 h: ${single.host} at ${single.address} can have ANYTHING signed with this key`);
    expect(a.detail).toContain("up to 30 signatures an hour, until the rule ends");
    await a.tap(auth);
    await refresh();
    const rule = state.ssh_standing!.find((x) => x.id === single.id)!;
    expect(rule).toMatchObject({ kind: "sign", signatures_per_hour: 30, max_signatures: 16 });
    // Revoke signs the rule as it is, its hourly cap included.
    await expect(vaultSSHStandingRevoke(tampering(api, (x) => (x.signatures_per_hour = 31)), seal, setOf(), rule, rp)).rejects.toThrow();
    const r = await vaultSSHStandingRevoke(api, seal, setOf(), rule, rp);
    expect(r.detail).toContain("signing key");
    await r.tap(auth);
    await refresh();
    expect(state.ssh_standing!.some((x) => x.id === single.id)).toBe(false);
  });

  test("revoking a grant ends the rule made with its approval, and the confirmation says so", async () => {
    const timed = state.requests.find((r) => r.ttl_seconds > 0 && r.status === "pending" && r.use === undefined)!;
    const setOf = () => state.sets.find((s) => s.set_id === timed.set)!;
    await (await vaultStandingCap(api, seal, setOf(), 3600, rp, state.rule_max_seconds)).tap(auth);
    await refresh();
    await (await vaultSignDecision(api, seal, setOf(), timed, "sign-approve", 600, 5, rp, 3600, state.signing_rule_per_hour!)).tap(auth);
    await refresh();
    const live = state.requests.find((r) => r.id === timed.id)!;
    expect(live.status).toBe("approved");
    expect(state.ssh_standing!.some((x) => x.id === timed.id)).toBe(true);
    expect(revokeEndsRule(state, live)).toContain("rule ends too");
    // A grant the rule approved names the rule; a grant with no rule behind it names none.
    expect(revokeEndsRule(state, { id: "another", rule: timed.id })).toContain("rule ends too");
    expect(revokeEndsRule(state, { id: "another" })).toBe("");
    await (await vaultSignDecision(api, seal, setOf(), live, "sign-revoke", 0, 0, rp)).tap(auth);
    await refresh();
    expect(state.ssh_standing!.some((x) => x.id === timed.id)).toBe(false);
    expect(revokeEndsRule(state, live)).toBe("");
  });
});
