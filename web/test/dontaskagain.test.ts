// "Don't ask again" for up to 24 hours (issue #23): the same 1, 6 and 24 hour steps on every
// card, no "until revoked", and the SSH-key rule refused by the page wherever the broker
// refuses it (a hand-out, a signing key, beyond the key's limit), before anything is sent.
import { describe, expect, test } from "bun:test";
import { STANDING_PRESETS } from "../src/format";
import { standingChoices } from "../src/exec";
import { NEW_ORG_POLICY, POLICY_WORDS, withoutForever } from "../src/catalogue";
import { vaultSignDecision, type SignRequest, type VaultSet } from "../src/vault";
import type { Api } from "../src/api";
import type { SealView } from "../src/sealPanel";
import type { PendingItem } from "../src/types";

describe("one ceiling, the same steps", () => {
  test("SSH and Cloudflare cards: off, 1, 6 or 24 hours", () => {
    expect(STANDING_PRESETS).toEqual([0, 1, 6, 24]);
  });

  test("commands: 1, 6 and 24 hours within the binding's class maximum", () => {
    const p = (hours: number) => ({ id: "x", kind: "exec", risk: "low", exec: { exec_flags: [], tier: "ordinary" }, scoped_facts: { offers_standing: true, max_standing_hours: hours, standing_default: 0 } }) as unknown as PendingItem;
    expect(standingChoices(p(24))).toEqual([0, 3600, 21600, 86400]);
    expect(standingChoices(p(8))).toEqual([0, 3600, 21600]);
    expect(standingChoices(p(2))).toEqual([0, 3600]);
    // An older broker that still says 720 hours gets no more than 24 from this page.
    expect(standingChoices(p(720))).toEqual([0, 3600, 21600, 86400]);
  });

  test("a new organisation and every policy form: no auto-approval until revoked", () => {
    expect(NEW_ORG_POLICY.standing_indefinite).toBe(false);
    expect(Object.keys(POLICY_WORDS)).not.toContain("standing_indefinite");
    expect(withoutForever({ ...NEW_ORG_POLICY, standing_indefinite: true, discovery: true })).toEqual({ ...NEW_ORG_POLICY, standing_indefinite: false, discovery: true });
  });
});

describe("SSH logins: don't ask again", () => {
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
      [req(), set("signer", 86400), 3600],
    ] as const) {
      await expect(vaultSignDecision(api, seal, s, r, "sign-approve", r.ttl_seconds, r.max_signatures, "rp", standing)).rejects.toThrow("Don't ask again");
    }
  });
});
