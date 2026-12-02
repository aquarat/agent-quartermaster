// Organisation requests (docs/API.md "Organisation requests"): the shared Go/TS canonical
// vectors, the plans the card builds (byte for byte what aqmasd re-derives), and the card in
// happy-dom: the words for each situation, the policy form's defaults, that the host's reason
// is only ever text, and the key step offered after "Create and admit".
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { describe as describeAction, mismatches, parseCanonical } from "../src/canonical";
import { NEW_ORG_POLICY, type Catalogue, type CatHost, type Org } from "../src/catalogue";
import type { ActionChoice, ActionTarget } from "../src/flows";
import { createProposal, denyProposal, orgKeyStep, orgRequestCard, orgRequestSettingsPanel, requestRecord, settingsDraft, settingsProposal, situation, titleSkeleton, type CardDraft, type OrgRequest } from "../src/orgRequests";
import { parseOrgRequestPlan, parseOrgRequestSettingsPlan } from "../src/orgplan";
import vectors from "./fixtures/org-request-vectors.json";
import { createECDH } from "node:crypto";
import { ApiError, type Api } from "../src/api";
import { canonicalJSON, NoPrfError, openChallenge } from "../src/buckets";
import { encode } from "../src/b64url";
import { afterFailure, NO_PRF_NOTE, noPrfHere, prepareAction } from "../src/flows";
import { prfAuth, rnd } from "./helpers";

const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];
const win = new Window({ url: "https://aqmas.example.net/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
beforeAll(() => {
  for (const k of GLOBALS) {
    saved[k] = G[k];
    G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
  }
});
afterAll(() => {
  for (const k of GLOBALS) G[k] = saved[k];
});

const OWNER = "0123456789abcdef0123456789abcdef";
const hostRow: CatHost = { row_id: 7, enrollment: "01KB2F7A0000000000000ENROL", name: "build-1", fingerprint: "3f2a9c0d1e2b3a4f5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d", class: "agent", active: false, generation: 0 };
const HOSTILE = 'for the <img src=x onerror="alert(1)"> ‮gnp.exe stack';
const req = (over: Partial<OrgRequest> = {}): OrgRequest => ({
  id: "01KB2F8Z6S0N4J6C1R9V7Y3QWX",
  ref: "7Y3QWX",
  host: "build-1",
  address: "192.0.2.21",
  slug: "acme",
  title: "Acme Corp",
  reason: HOSTILE,
  create: true,
  status: "pending",
  created_at: Date.now(),
  expires_at: Date.now() + 600_000,
  org: "",
  org_created: false,
  host_node: { ...hostRow },
  slug_archived: false,
  ...over,
});
const org = (slug: string, title: string, hosts: CatHost[]): Org => ({
  id: "c".repeat(32),
  slug,
  title,
  revision: 3,
  services: [],
  hosts,
  auto_access: [],
  policy: { ...NEW_ORG_POLICY },
  rules: [],
});
const catalogue = (...orgs: Org[]): Catalogue => ({ owner_id: OWNER, organisations: orgs });

describe("shared vectors (web/test/fixtures/org-request-vectors.json; internal/server/canon reads the same file)", () => {
  test("valid texts parse and are described from the signed plan", () => {
    expect(vectors.valid.length).toBeGreaterThanOrEqual(3);
    for (const v of vectors.valid) {
      const c = parseCanonical(v.text);
      expect(c.object).toBe("org_request");
      expect(c.action).toBe(v.action);
      const d = describeAction(c);
      expect(d.fields.length).toBeGreaterThan(5);
      if (v.action === "create") {
        expect(d.headline).toBe("Create the organisation Acme Corp (acme) and admit build-1.");
        expect(d.warnings.join(" ")).toContain(v.text.includes("scope_key") ? "also creates the organisation's encryption key" : "no encryption key yet");
      } else expect(d.headline).toStartWith("Deny build-1's");
    }
  });
  test("invalid texts are refused", () => {
    expect(vectors.invalid.length).toBeGreaterThanOrEqual(20);
    for (const v of vectors.invalid) expect(() => parseCanonical(v.text), v.why).toThrow();
  });
});

describe("plans the card builds", () => {
  test("Create and admit encodes exactly what aqmasd signs (the vector's plan)", () => {
    const r = req();
    const p = createProposal(catalogue(), r, { id: "fedcba9876543210fedcba9876543210", title: "Acme Corp" }, { ...NEW_ORG_POLICY });
    const signed = JSON.parse(vectors.valid[0]!.text).plan;
    expect(p.target.facts.plan).toBe(signed);
    expect(p.choice).toEqual({ action: "create" });
    expect(p.target).toMatchObject({ object: "org_request", id: r.id });
    expect(String(p.target.facts.plan)).not.toContain("onerror");
    parseOrgRequestPlan(String(p.target.facts.plan), "create", r.id);
  });
  test("Deny signs the record, never the reason", () => {
    const r = req({ slug: "client-a", title: "", create: false });
    const p = denyProposal(catalogue(), r);
    expect(p.target.facts.plan).toBe(JSON.parse(vectors.valid[2]!.text).plan);
    expect(requestRecord(r)).not.toHaveProperty("reason");
  });
  test("a canonical that names another plan is a mismatch", () => {
    const c = parseCanonical(vectors.valid[0]!.text);
    const other = createProposal(catalogue(), req(), { id: "fedcba9876543210fedcba9876543210", title: "Acme Corp" }, { ...NEW_ORG_POLICY, discovery: true });
    expect(mismatches(c, { action: "create", object: "org_request", id: c.id, plan: String(other.target.facts.plan) })).not.toEqual([]);
  });
});

describe("the card", () => {
  const signed: { t: ActionTarget; c: ActionChoice }[] = [];
  const sign = (t: ActionTarget, c: ActionChoice) => signed.push({ t, c });
  const click = (root: Element, text: string) => {
    const b = [...root.querySelectorAll("button")].find((x) => x.textContent === text);
    if (!b) throw Error("no button " + text + ": " + [...root.querySelectorAll("button")].map((x) => x.textContent).join("|"));
    (b as HTMLButtonElement).click();
  };
  const buttons = (el: Element) => [...el.querySelectorAll("button")].map((b) => b.textContent);
  const text = (el: Element) => el.textContent ?? "";

  test("join an organisation that exists: Admit is the ordinary admission", () => {
    const cat = catalogue(org("client-a", "Client A", [{ ...hostRow }]));
    const r = req({ slug: "client-a", title: "", create: false });
    expect(situation(r, cat).kind).toBe("join");
    const el = orgRequestCard(r, cat, sign);
    expect(el.querySelector("h3")!.textContent).toBe("build-1 (192.0.2.21) asks to join Client A (client-a).");
    expect(buttons(el)).toEqual(["Deny…", "Admit…"]);
    expect(el.querySelector("input")).toBeNull();
    signed.length = 0;
    click(el, "Admit…");
    expect(signed[0]!.t.object).toBe("org_host");
    expect(signed[0]!.t.id).toBe(hostRow.enrollment);
    expect(signed[0]!.c.action).toBe("admit");
  });
  test("proposal of a name that exists: says so, offers the admission", () => {
    const cat = catalogue(org("acme", "Acme Industries", [{ ...hostRow }]));
    const el = orgRequestCard(req(), cat, sign);
    expect(el.dataset["situation"]).toBe("propose-existing");
    expect(el.querySelector("h3")!.textContent).toBe("build-1 (192.0.2.21) proposes a new organisation acme; one with that name already exists: Acme Industries.");
    expect(buttons(el)).toEqual(["Deny…", "Admit…"]);
  });
  test("proposal of a new organisation: the policy form starts from Create organisation's defaults", () => {
    const cat = catalogue(org("client-a", "Client A", [{ ...hostRow }]));
    const el = orgRequestCard(req(), cat, sign);
    expect(el.dataset["situation"]).toBe("create");
    expect(el.querySelector("h3")!.textContent).toBe("build-1 (192.0.2.21) proposes a new organisation acme titled “Acme Corp”.");
    expect(buttons(el)).toEqual(["Deny…", "Create and admit…"]);
    const field = (k: string) => el.querySelector<HTMLInputElement>(`[data-policy="${k}"]`)!;
    expect(field("default_seconds").value).toBe(String(NEW_ORG_POLICY.default_seconds));
    expect(field("soft_cap_seconds").value).toBe(String(NEW_ORG_POLICY.soft_cap_seconds));
    expect(field("standing_default_seconds").value).toBe(String(NEW_ORG_POLICY.standing_default_seconds));
    expect(field("standing_soft_cap_seconds").value).toBe(String(NEW_ORG_POLICY.standing_soft_cap_seconds));
    expect(field("indefinite").checked).toBe(NEW_ORG_POLICY.indefinite);
    expect(field("discovery").checked).toBe(false);
    expect(field("get").checked).toBe(true);
    expect(el.querySelector<HTMLInputElement>("input[type=text]")!.value).toBe("Acme Corp");
    signed.length = 0;
    click(el, "Create and admit…");
    const s = signed[0]!;
    expect(s.c.action).toBe("create");
    const { plan } = parseOrgRequestPlan(String(s.t.facts.plan), "create", s.t.id);
    expect(plan).toMatchObject({ organisation: { slug: "acme", title: "Acme Corp", revision: 0 }, new_policy: NEW_ORG_POLICY, admission_generation: 1, auto_access: [] });
  });
  test("join of an organisation that does not exist: create it too, or deny", () => {
    const el = orgRequestCard(req({ slug: "nope", title: "", create: false }), catalogue(), sign);
    expect(el.dataset["situation"]).toBe("join-missing");
    expect(el.querySelector("h3")!.textContent).toBe("build-1 (192.0.2.21) asks to join nope, which does not exist.");
    expect(buttons(el)).toEqual(["Deny…", "Create and admit…"]);
    // The title starts as the name (a join carries none); a title like another organisation's is refused here.
    const cat = catalogue(org("client-a", "Client A", [{ ...hostRow }]));
    const el2 = orgRequestCard(req({ slug: "nope", title: "", create: false }), cat, sign);
    const title = el2.querySelector<HTMLInputElement>("input[type=text]")!;
    expect(title.value).toBe("nope");
    title.value = "CLIENT a";
    signed.length = 0;
    click(el2, "Create and admit…");
    expect(signed.length).toBe(0);
    expect(el2.querySelector(".error")!.textContent).toContain("Another organisation is titled Client A");
  });
  test("archived name, or a host that can no longer be admitted: only Deny", () => {
    expect(buttons(orgRequestCard(req({ slug_archived: true }), catalogue(), sign))).toEqual(["Deny…"]);
    expect(buttons(orgRequestCard(req({ host_node: null }), catalogue(), sign))).toEqual(["Deny…"]);
    signed.length = 0;
    click(orgRequestCard(req({ host_node: null }), catalogue(), sign), "Deny…");
    expect(signed[0]!.t.object).toBe("org_request");
    expect(signed[0]!.c.action).toBe("deny");
  });
  test("the reason is text, marked unverified", () => {
    const el = orgRequestCard(req(), catalogue(), sign);
    expect(el.querySelector("img")).toBeNull();
    // The same unverified box as every card.
    expect(text(el.querySelector(".agent")!)).toContain("Agent says, unverified");
    expect(text(el.querySelector(".agent .reason")!)).toContain("<img");
  });
});

describe("the key step after Create and admit", () => {
  const ORG = { id: "d".repeat(32), title: "Acme Corp", host: "build-1" };
  test("the key was made in the create tap: the card goes straight to the Test (one tap) and says why", async () => {
    const calls: string[] = [];
    let later = 0;
    const el = orgKeyStep(ORG, "untested", { test: async (scope) => void calls.push("test " + scope), create: async (scope) => void calls.push("create " + scope) }, () => later++, true);
    expect(el.querySelector("h3")!.textContent).toBe("Acme Corp: build-1 is admitted.");
    expect(el.textContent).toContain("One more tap: test Acme Corp's new encryption key");
    expect(el.textContent).toContain("nothing can be stored in Acme Corp");
    // The skip text: what happens and where to do it later.
    expect(el.textContent).toContain("If you skip it, nothing can be stored there until you do it: Security → Passkeys → Test, or this button.");
    await new Promise((r) => setTimeout(r, 0));
    expect(calls).toEqual(["test " + ORG.id]); // started by itself: no extra click before the passkey prompt
    [...el.querySelectorAll("button")].find((b) => b.textContent === "Later")!.click();
    expect(later).toBe(1);
  });
  test("no key yet (a remembered-browser passkey, or an admission to a keyless organisation): Create its key…", async () => {
    const calls: string[] = [];
    const el = orgKeyStep(ORG, "none", { create: async (scope) => void calls.push(scope) }, () => {});
    expect(el.textContent).toContain("has no encryption key yet, so nothing can be stored in it");
    expect(el.textContent).toContain("Security → Buckets → Create, or this button");
    expect(calls).toEqual([]); // not started by itself unless asked
    [...el.querySelectorAll("button")].find((b) => b.textContent === "Create its key…")!.click();
    await Promise.resolve();
    expect(calls).toEqual([ORG.id]);
  });
  test("without a way to do it here it says where", async () => {
    const el = orgKeyStep(ORG, "untested", {}, () => {});
    [...el.querySelectorAll("button")].find((b) => b.textContent === "Test its key…")!.click();
    await new Promise((r) => setTimeout(r, 0));
    expect(el.querySelector(".error")!.textContent).toContain("Security → Passkeys → Test");
  });
});

describe("Create and admit creates the scope key in the same tap", () => {
  const RP = "aqmas.example.net";
  const signed: { t: ActionTarget; c: ActionChoice; f?: { target: ActionTarget; choice: ActionChoice }; n?: string }[] = [];
  const sign = (t: ActionTarget, c: ActionChoice, f?: { target: ActionTarget; choice: ActionChoice }, n?: string) => signed.push({ t, c, f, n });
  const SEAL = { installation: encode(rnd(32)), epoch: encode(rnd(32)) };
  const key = (cred: string) => ({ credential_id: cred, salt: encode(rnd(32)), public: encode(new Uint8Array([4, ...rnd(64)])) });
  test("the card stages the key and puts it into the plan; a browser-key passkey gets none", async () => {
    const staged: string[] = [];
    const k = key(encode(rnd(16)));
    const el = orgRequestCard(req(), catalogue(), sign, undefined, undefined, { scopes: [], seal: SEAL, stage: async (r, org) => (staged.push(r.id + " " + org), k) });
    expect(el.textContent).toContain("Your passkey also creates its encryption key in this tap; one more tap right after (Test) lets values be stored in it. Two taps in all.");
    signed.length = 0;
    [...el.querySelectorAll("button")].find((b) => b.textContent === "Create and admit…")!.click();
    await new Promise((r) => setTimeout(r, 0));
    const { plan } = parseOrgRequestPlan(String(signed[0]!.t.facts.plan), "create", signed[0]!.t.id);
    expect((plan as { scope_key?: unknown }).scope_key).toEqual(k);
    expect(staged).toEqual([req().id + " " + (plan as { organisation: { id: string } }).organisation.id]);
    // The key tap must name this installation and epoch.
    expect(signed[0]!.t.seal).toEqual(SEAL);
    // The fallback, for a passkey that returns no PRF result here: the same organisation, no key.
    const fb = signed[0]!.f!;
    expect(fb).toBeDefined();
    expect(String(fb.target.facts.plan)).not.toContain("scope_key");
    expect(String(fb.target.facts.plan)).toBe(String(signed[0]!.t.facts.plan).replace(/,"scope_key":\{[^}]*\}/, ""));
    expect(fb.target.seal).toBeUndefined();
    // The remembered-browser path: no key in the plan (it is created right after, as Security → Buckets does).
    const el2 = orgRequestCard(req(), catalogue(), sign, undefined, undefined, { scopes: [], stage: async () => null });
    signed.length = 0;
    [...el2.querySelectorAll("button")].find((b) => b.textContent === "Create and admit…")!.click();
    await new Promise((r) => setTimeout(r, 0));
    expect(String(signed[0]!.t.facts.plan)).not.toContain("scope_key");
    // A failed staging (e.g. 409 staging in progress) is no dead end: the card says so and
    // signs the organisation without its key; its key step follows.
    const el3 = orgRequestCard(req(), catalogue(), sign, undefined, undefined, { scopes: [], stage: async () => Promise.reject(Error("too many organisations being created at once")) });
    signed.length = 0;
    [...el3.querySelectorAll("button")].find((b) => b.textContent === "Create and admit…")!.click();
    await new Promise((r) => setTimeout(r, 0));
    expect(signed.length).toBe(1);
    expect(String(signed[0]!.t.facts.plan)).not.toContain("scope_key");
    expect(signed[0]!.f).toBeUndefined();
    // The note goes to the sheet too, not only to the card behind it.
    expect(signed[0]!.n).toContain("Could not prepare the organisation's key (too many organisations being created at once)");
    expect(el3.querySelector(".error")!.textContent).toContain("Could not prepare the organisation's key (too many organisations being created at once): it is created without one, and its key step follows.");
  });
  test("admitting to an organisation without a key, or with an untested one, says so", () => {
    for (const [scopes, want] of [
      [[], "has no encryption key yet"],
      [[{ scope: "c".repeat(32), has_key: true, tested: false }], "encryption key has not been tested yet"],
    ] as const) {
      const cat = catalogue(org("client-a", "Client A", [{ ...hostRow }]));
      const el = orgRequestCard(req({ slug: "client-a", title: "", create: false }), cat, sign, undefined, undefined, { scopes: [...scopes] });
      expect(el.querySelector(".org-request-key")!.textContent).toContain(want);
    }
    const cat = catalogue(org("client-a", "Client A", [{ ...hostRow }]));
    const ready = orgRequestCard(req({ slug: "client-a", title: "", create: false }), cat, sign, undefined, undefined, { scopes: [{ scope: "c".repeat(32), has_key: true, tested: true }] });
    expect(ready.querySelector(".org-request-key")).toBeNull();
  });
  // The page's pre-signing checks (flows.ts prepareAction): the challenge must be a scope-enrol
  // tap of exactly the passkey, salt and organisation the plan names; the tap carries the KEK.
  async function offerTap(auth: ReturnType<typeof prfAuth>, mut: (d: Record<string, unknown>) => Record<string, unknown> = (d) => d, seal?: { installation: string; epoch: string }) {
    const k = key(auth.id);
    const p = createProposal(catalogue(), req(), { id: "e".repeat(32), title: "Acme Corp" }, { ...NEW_ORG_POLICY }, k, seal);
    const canonical = canonicalJSON({ action: "create", id: req().id, issued_at: "2026-12-02T10:00:00Z", nonce: encode(rnd(32)), object: "org_request", plan: p.target.facts.plan, v: 2 });
    const e = createECDH("prime256v1");
    e.generateKeys();
    const d = mut({ attempt_id: encode(rnd(32)), buckets: [], credential_id: k.credential_id, epoch: SEAL.epoch, installation: SEAL.installation, object: "scope-enrol", purpose: "enrol", recipient: encode(new Uint8Array(e.getPublicKey())), salts: [k.salt], scopes: ["e".repeat(32)], v: 1 });
    const text = canonicalJSON(d);
    const ch = await openChallenge(canonical, text);
    const res = { challenge_id: "c1", canonical, public_key: { publicKey: { challenge: encode(ch), rpId: RP, userVerification: "required", allowCredentials: [{ type: "public-key", id: auth.id }], extensions: { prf: { eval: { first: k.salt } } } } }, open: { descriptor: text } };
    const api = { challenge: async () => res } as unknown as Api;
    return { p, api };
  }
  test("one tap signs the plan and evaluates PRF at the plan's salt; the KEK goes in the packet", async () => {
    const auth = prfAuth(`https://${RP}`);
    const { p, api } = await offerTap(auth);
    const prepared = await prepareAction(api, p.target, p.choice);
    expect(prepared.description.warnings.join(" ")).toContain("also creates the organisation's encryption key");
    const out = await prepared.tap!.sign(auth);
    expect(out.open).toBeDefined();
    expect(auth.gets.length).toBe(1);
  });
  test("refused: a tap for another salt, passkey or organisation than the plan names", async () => {
    const auth = prfAuth(`https://${RP}`);
    for (const mut of [
      (d: Record<string, unknown>) => ({ ...d, salts: [encode(rnd(32))] }),
      (d: Record<string, unknown>) => ({ ...d, scopes: ["f".repeat(32)] }),
    ]) {
      const { p, api } = await offerTap(auth, mut);
      await expect(prepareAction(api, p.target, p.choice)).rejects.toThrow(/Not signing/);
    }
    const other = prfAuth(`https://${RP}`);
    const { p, api } = await offerTap(auth, (d) => ({ ...d, credential_id: other.id }));
    await expect(prepareAction(api, p.target, p.choice)).rejects.toThrow(/Not signing/);
    // Bound to this installation and epoch: a descriptor for another is refused, this one passes.
    for (const seal of [{ ...SEAL, installation: encode(rnd(32)) }, { ...SEAL, epoch: encode(rnd(32)) }]) {
      const x = await offerTap(auth, undefined, seal);
      await expect(prepareAction(x.api, x.p.target, x.p.choice)).rejects.toThrow(/Not signing/);
    }
    const ok = await offerTap(auth, undefined, SEAL);
    expect((await prepareAction(ok.api, ok.p.target, ok.p.choice)).tap).toBeDefined();
  });
  test("a passkey that returns no PRF result here: the tap stops before anything is sent, and the page signs the keyless fallback", async () => {
    const auth = prfAuth(`https://${RP}`, { prf: false });
    const { p, api } = await offerTap(auth, undefined, SEAL);
    const prepared = await prepareAction(api, p.target, p.choice);
    let err: unknown;
    try {
      await prepared.tap!.sign(auth);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(NoPrfError);
    expect(noPrfHere(err)).toBe(true);
    // The broker's answer for the same case (a decide without the KEK packet).
    expect(noPrfHere(new ApiError(423, "prf_missing", "this passkey returned no PRF result"))).toBe(true);
    // Only the broker's no-PRF answer: a closed bucket (423 locked) is not a reason to go keyless.
    expect(noPrfHere(new ApiError(423, "locked", "client-a is closed"))).toBe(false);
    // The sheet's next step: the keyless fallback with its note, and only for no PRF result.
    const fb = { target: { ...p.target, facts: { plan: "{}" } }, choice: p.choice };
    expect(afterFailure(fb, err)).toEqual({ next: fb, note: NO_PRF_NOTE });
    expect(afterFailure(fb, new ApiError(423, "prf_missing", "x"))!.next).toBe(fb);
    expect(afterFailure(fb, new ApiError(409, "conflict", "review again"))).toBeNull();
    expect(afterFailure(null, err)).toBeNull();
    expect(noPrfHere(new ApiError(409, "conflict", "review again"))).toBe(false);
    expect(noPrfHere(Error("cancelled"))).toBe(false);
  });
});

describe("organisation request settings", () => {
  test("shared vectors: valid parse and are described, invalid are refused", () => {
    for (const v of vectors.settings_valid) {
      const c = parseCanonical(v.text);
      expect(c.object).toBe("org_request_settings");
      expect(describeAction(c).headline).toStartWith("Organisation requests: replace the settings");
    }
    expect(describeAction(parseCanonical(vectors.settings_valid[0]!.text)).warnings.join(" ")).toContain("Organisation names ON: every enrolled host, admitted anywhere or not");
    expect(vectors.settings_invalid.length).toBeGreaterThanOrEqual(10);
    for (const v of vectors.settings_invalid) expect(() => parseCanonical(v.text), v.why).toThrow();
  });
  test("the page encodes a replacement exactly as aqmasd signs it (the vectors' plans)", () => {
    const cat = catalogue();
    const on = settingsProposal(cat, { revision: 0, hosts_see_org_names: false }, { hosts_see_org_names: true });
    expect(on.target.facts.plan).toBe(JSON.parse(vectors.settings_valid[0]!.text).plan);
    expect(on.target).toMatchObject({ object: "org_request_settings", id: "org-requests" });
    expect(on.choice).toEqual({ action: "replace" });
    const pol = { ...NEW_ORG_POLICY, default_seconds: 1800, discovery: true, deny_get: false };
    const two = settingsProposal(cat, { revision: 1, hosts_see_org_names: true }, { hosts_see_org_names: true, default_policy: pol });
    expect(two.target.facts.plan).toBe(JSON.parse(vectors.settings_valid[1]!.text).plan);
    parseOrgRequestSettingsPlan(String(two.target.facts.plan), "org-requests");
  });

  const signed: { t: ActionTarget; c: ActionChoice }[] = [];
  const sign = (t: ActionTarget, c: ActionChoice) => signed.push({ t, c });
  const press = (root: Element, text: string) => [...root.querySelectorAll("button")].find((b) => b.textContent === text)!.click();
  test("the panel: the switch says who sees what, and one review signs both", () => {
    const el = orgRequestSettingsPanel(catalogue(), { revision: 2, hosts_see_org_names: false }, sign);
    expect(el.textContent).toContain("every enrolled host, admitted to an organisation or not, can list the name and title of every organisation that is not archived");
    const names = el.querySelector<HTMLInputElement>('[data-setting="names"]')!;
    const use = el.querySelector<HTMLInputElement>('[data-setting="default"]')!;
    expect(names.checked).toBe(false);
    expect(use.checked).toBe(false);
    expect(el.querySelector<HTMLElement>(".org-request-default")!.hidden).toBe(true);
    signed.length = 0;
    press(el, "Review settings…");
    expect(signed.length).toBe(0);
    expect(el.querySelector(".error")!.textContent).toBe("Nothing changes.");
    names.checked = true;
    use.checked = true;
    use.dispatchEvent(new win.Event("change") as unknown as Event);
    const field = (k: string) => el.querySelector<HTMLInputElement>(`.org-request-default [data-policy="${k}"]`)!;
    expect(field("default_seconds").value).toBe(String(NEW_ORG_POLICY.default_seconds));
    field("default_seconds").value = "900";
    field("default_seconds").dispatchEvent(new win.Event("input") as unknown as Event);
    field("discovery").checked = true;
    field("discovery").dispatchEvent(new win.Event("change") as unknown as Event);
    press(el, "Review settings…");
    const { plan } = parseOrgRequestSettingsPlan(String(signed[0]!.t.facts.plan), signed[0]!.t.id);
    expect(plan).toEqual({ owner_id: OWNER, old: { hosts_see_org_names: false }, new: { hosts_see_org_names: true, default_policy: { ...NEW_ORG_POLICY, default_seconds: 900, discovery: true } }, result_revision: 3 });
  });
  test("the card of a proposed organisation starts from the default policy; the card's policy is signed", () => {
    const template = { ...NEW_ORG_POLICY, default_seconds: 900, soft_cap_seconds: 7200, discovery: true, deny_get: true };
    const el = orgRequestCard(req(), catalogue(), sign, template);
    const field = (k: string) => el.querySelector<HTMLInputElement>(`[data-policy="${k}"]`)!;
    expect(field("default_seconds").value).toBe("900");
    expect(field("soft_cap_seconds").value).toBe("7200");
    expect(field("discovery").checked).toBe(true);
    expect(field("get").checked).toBe(false);
    signed.length = 0;
    press(el, "Create and admit…");
    expect(parseOrgRequestPlan(String(signed[0]!.t.facts.plan), "create", signed[0]!.t.id).plan).toMatchObject({ new_policy: { default_seconds: 900, soft_cap_seconds: 7200, discovery: true, deny_get: true } });
    // Edited on the card: the card's policy is what is signed, not the template.
    const el2 = orgRequestCard(req(), catalogue(), sign, template);
    const d = el2.querySelector<HTMLInputElement>('[data-policy="default_seconds"]')!;
    d.value = "600";
    d.dispatchEvent(new win.Event("input") as unknown as Event);
    signed.length = 0;
    press(el2, "Create and admit…");
    expect(parseOrgRequestPlan(String(signed[0]!.t.facts.plan), "create", signed[0]!.t.id).plan).toMatchObject({ new_policy: { default_seconds: 600 } });
    expect(template.default_seconds).toBe(900);
  });
});

describe("review fixes", () => {
  const signed: { t: ActionTarget; c: ActionChoice }[] = [];
  const sign = (t: ActionTarget, c: ActionChoice) => signed.push({ t, c });
  const press = (root: Element, text: string) => [...root.querySelectorAll("button")].find((b) => b.textContent === text)!.click();
  const fire = (el: Element, type: string) => el.dispatchEvent(new win.Event(type) as unknown as Event);

  test("a host already admitted there is said so, not that its enrolment ended", () => {
    const cat = catalogue(org("client-a", "Client A", [{ ...hostRow, active: true, generation: 1 }]));
    const el = orgRequestCard(req({ slug: "client-a", title: "", create: false }), cat, sign);
    expect(el.dataset["situation"]).toBe("already");
    expect(el.querySelector("h3")!.textContent).toBe("build-1 (192.0.2.21) asks to join client-a; it is already admitted to Client A.");
    expect(el.textContent).not.toContain("enrolment");
    expect([...el.querySelectorAll("button")].map((b) => b.textContent)).toEqual(["Deny…"]);
  });
  test("the hint matches the prefilled form: no claim that indefinite is never preselected", () => {
    const el = orgRequestCard(req(), catalogue(), sign);
    expect(el.textContent).not.toContain("never preselected");
    expect(el.textContent).toContain("The policy starts from the defaults of Create organisation");
    expect(el.querySelector<HTMLInputElement>('[data-policy="indefinite"]')!.checked).toBe(NEW_ORG_POLICY.indefinite);
  });
  test("a title that reads like another organisation's is refused before the tap", () => {
    expect(titleSkeleton("C1ient-A")).toBe(titleSkeleton("Client A"));
    expect(titleSkeleton("PERS0NAL")).toBe(titleSkeleton("Personal"));
    expect(titleSkeleton("Acme")).not.toBe(titleSkeleton("Acne"));
    const el = orgRequestCard(req(), catalogue(org("client-a", "Client A", [])), sign);
    const title = el.querySelector<HTMLInputElement>("input[type=text]")!;
    title.value = "C1ient-A";
    fire(title, "input");
    signed.length = 0;
    press(el, "Create and admit…");
    expect(signed.length).toBe(0);
    expect(el.querySelector(".error")!.textContent).toContain("reads the same");
  });
  test("the owner's edits on a card survive a redraw (by request ID)", () => {
    const drafts = new Map<string, CardDraft>();
    const r = req();
    const first = orgRequestCard(r, catalogue(), sign, undefined, drafts);
    const title = first.querySelector<HTMLInputElement>("input[type=text]")!;
    title.value = "Acme Holdings";
    fire(title, "input");
    const d = first.querySelector<HTMLInputElement>('[data-policy="default_seconds"]')!;
    d.value = "1200";
    fire(d, "input");
    const lst = first.querySelector<HTMLInputElement>('[data-policy="discovery"]')!;
    lst.checked = true;
    fire(lst, "change");
    // Redrawn (a poll, another card arriving), even with a template now set.
    const again = orgRequestCard(r, catalogue(), sign, { ...NEW_ORG_POLICY, default_seconds: 60 }, drafts);
    expect(again.querySelector<HTMLInputElement>("input[type=text]")!.value).toBe("Acme Holdings");
    expect(again.querySelector<HTMLInputElement>('[data-policy="default_seconds"]')!.value).toBe("1200");
    expect(again.querySelector<HTMLInputElement>('[data-policy="discovery"]')!.checked).toBe(true);
    signed.length = 0;
    press(again, "Create and admit…");
    expect(parseOrgRequestPlan(String(signed[0]!.t.facts.plan), "create", r.id).plan).toMatchObject({ organisation: { title: "Acme Holdings" }, new_policy: { default_seconds: 1200, discovery: true } });
    // Another request starts from its own defaults.
    const other = orgRequestCard(req({ id: "01KB2F8Z6S0N4J6C1R9V7Y3QWY", ref: "7Y3QWY", title: "Beta" }), catalogue(), sign, undefined, drafts);
    expect(other.querySelector<HTMLInputElement>("input[type=text]")!.value).toBe("Beta");
  });
  test("the settings panel keeps its edits and stays open across redraws until the settings change", () => {
    const cur = { revision: 4, hosts_see_org_names: false };
    let draft = settingsDraft(cur);
    const first = orgRequestSettingsPanel(catalogue(), cur, sign, draft);
    (first as HTMLDetailsElement).open = true;
    fire(first, "toggle");
    const names = first.querySelector<HTMLInputElement>('[data-setting="names"]')!;
    names.checked = true;
    fire(names, "change");
    const use = first.querySelector<HTMLInputElement>('[data-setting="default"]')!;
    use.checked = true;
    fire(use, "change");
    const d = first.querySelector<HTMLInputElement>('.org-request-default [data-policy="default_seconds"]')!;
    d.value = "600";
    fire(d, "input");
    draft = settingsDraft(cur, draft);
    const again = orgRequestSettingsPanel(catalogue(), cur, sign, draft) as HTMLDetailsElement;
    expect(again.open).toBe(true);
    expect(again.querySelector<HTMLInputElement>('[data-setting="names"]')!.checked).toBe(true);
    expect(again.querySelector<HTMLInputElement>('[data-setting="default"]')!.checked).toBe(true);
    expect(again.querySelector<HTMLElement>(".org-request-default")!.hidden).toBe(false);
    expect(again.querySelector<HTMLInputElement>('.org-request-default [data-policy="default_seconds"]')!.value).toBe("600");
    // Saved (a new revision): the draft starts again from what is stored, still open.
    const fresh = settingsDraft({ revision: 5, hosts_see_org_names: true }, draft);
    expect(fresh).toMatchObject({ revision: 5, names: true, use: false, open: true });
  });
});
