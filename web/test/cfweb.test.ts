// Cloudflare from the web: the configuration's canonical form (the broker's normalCFWeb), the
// prefilled Cloudflare links, the simple checks, and the text the page expects before a tap.
import { describe, expect, test } from "bun:test";
import { ENDS_ALL, ENDS_NOTHING, PERMISSIONS, configName, configProblem, emptyConfig, expectedText, expiryNote, normalConfig, presetApplies, sameConfig, tokenTemplateURL, type CFPreview } from "../src/cfweb";
import { canonicalJSON } from "../src/vault";

const ACCT = "0123456789abcdef0123456789abcdef";

describe("the configuration's canonical form", () => {
  test("lists sorted, hostnames and addresses in lower case without duplicates, empty scope limits dropped (as internal/server/cfweb_test.go)", () => {
    const n = normalConfig({
      ...emptyConfig(ACCT),
      zones: [{ name: "b.example", id: "b".repeat(32) }, { name: " a.example ", id: "a".repeat(32) }],
      protected_access_hostnames: ["B.example.", "a.example", "a.example"],
      email_forward_allow: ["Owner@Example.net"],
      worker_bindings: [{ script: "z", pages_project: "", allow: ["r2:b", "r2:a"] }, { script: "", pages_project: "site", allow: [] }, { script: "a", pages_project: "", allow: [] }],
      scopes: { "cf.read": { disabled: false, max_ttl_seconds: 0, default_ttl_seconds: 0, no_auto_approve: false, no_standing: false, extra_deny: [] }, "cf.email": { disabled: false, max_ttl_seconds: 0, default_ttl_seconds: 0, no_auto_approve: false, no_standing: false, extra_deny: ["POST /zones/{x}", "POST /zones/{x}"] } },
    });
    expect(n.zones.map((z) => z.name)).toEqual(["a.example", "b.example"]);
    expect(n.protected_access_hostnames).toEqual(["a.example", "b.example"]);
    expect(n.email_forward_allow).toEqual(["owner@example.net"]);
    expect(n.worker_bindings.map((b) => b.script || b.pages_project)).toEqual(["site", "a", "z"]);
    expect(n.worker_bindings[2]!.allow).toEqual(["r2:a", "r2:b"]);
    expect(Object.keys(n.scopes)).toEqual(["cf.email"]);
    expect(n.scopes["cf.email"]!.extra_deny).toEqual(["POST /zones/{x}"]);
    expect(sameConfig(normalConfig(n), n)).toBe(true);
  });
  test("the deny-list fields are left out when empty, sorted when set (Forgejo #25, as normalCFWeb)", () => {
    const empty = normalConfig({ ...emptyConfig(ACCT), deny: [" "], deny_preset: "", exact_call_only: [], no_builtin_exact_call_only: false });
    expect(Object.keys(empty)).not.toContain("deny");
    expect(canonicalJSON(empty)).toBe(canonicalJSON(normalConfig(emptyConfig(ACCT))));
    const set = normalConfig({ ...emptyConfig(ACCT), deny: ["POST /zones", "GET /user/tokens", "POST /zones"], deny_preset: " off ", exact_call_only: ["POST /zones/{zone}/logpush"], no_builtin_exact_call_only: true });
    expect(set.deny).toEqual(["GET /user/tokens", "POST /zones"]);
    expect(set.deny_preset).toBe("off");
    expect(set.exact_call_only).toEqual(["POST /zones/{zone}/logpush"]);
    expect(set.no_builtin_exact_call_only).toBe(true);
    expect(sameConfig(normalConfig(set), set)).toBe(true);
  });
  test("the guard-rail fields: left out when not set, guard names sorted in lower case (as normalCFWeb)", () => {
    const off = normalConfig({ ...emptyConfig(ACCT), admin_guard_rails: false, exact_call_only_shapes: false, guards_not_requestable: [] });
    expect(canonicalJSON(off)).toBe(canonicalJSON(normalConfig(emptyConfig(ACCT))));
    const on = normalConfig({ ...emptyConfig(ACCT), admin_guard_rails: true, exact_call_only_shapes: true, guards_not_requestable: ["Redacted-Write", "*", "redacted-write"] });
    expect(on.admin_guard_rails).toBe(true);
    expect(on.exact_call_only_shapes).toBe(true);
    expect(on.guards_not_requestable).toEqual(["*", "redacted-write"]);
  });
  test("whether the preset applies", () => {
    const c = emptyConfig(ACCT);
    const lists = (legacy: boolean) => ({ legacy_preset: legacy, preset: [], exact_call_only: [] });
    expect(presetApplies(c, lists(false))).toBe(false);
    expect(presetApplies(c, lists(true))).toBe(true);
    expect(presetApplies({ ...c, deny_preset: "off" }, lists(true))).toBe(false);
    expect(presetApplies({ ...c, deny_preset: "on" }, lists(false))).toBe(true);
    expect(presetApplies(c, undefined)).toBe(false);
  });
  test("configuration names for discovered objects", () => {
    expect(configName("Home_Tunnel")).toBe("home-tunnel");
    expect(configName("--App DB--")).toBe("app-db");
    expect(configName("example.com")).toBe("example.com");
  });
  test("the simple checks say what the broker would refuse", () => {
    expect(configProblem(emptyConfig(""))).toContain("account");
    expect(configProblem({ ...emptyConfig(ACCT), zones: [{ name: "Example.com", id: "a".repeat(32) }] })).toContain("lower-case");
    expect(configProblem({ ...emptyConfig(ACCT), tunnels: [{ name: "home", id: "nope" }] })).toContain("invalid ID");
    expect(configProblem({ ...emptyConfig(ACCT), worker_bindings: [{ script: "x", pages_project: "", allow: ["d1:missing"] }] })).toContain("D1 database");
    expect(configProblem({ ...emptyConfig(ACCT), traefik_origin: "ftp://192.0.2.10" })).toContain("origin");
    expect(configProblem({ ...emptyConfig(ACCT), d1_databases: [{ name: "app-db", id: "99999999-8888-7777-6666-555555555555" }], worker_bindings: [{ script: "x", pages_project: "", allow: ["d1:app-db"] }] })).toBeNull();
  });
});

describe("Cloudflare's prefilled token forms", () => {
  test("only documented short keys go into the link; every permission is on the checklist", () => {
    for (const kind of ["user", "account"] as const) {
      const u = new URL(tokenTemplateURL(kind, "aqmas proxy parent, 2026-12-03"));
      expect(u.origin).toBe("https://dash.cloudflare.com");
      const keys = JSON.parse(u.searchParams.get("permissionGroupKeys")!) as { key: string; type: string }[];
      expect(keys.map((k) => k.key)).toEqual(PERMISSIONS.filter((p) => p.key).map((p) => p.key!));
      for (const k of keys) expect(["read", "edit", "purge"]).toContain(k.type);
      expect(keys.some((k) => /token|member|billing|ssl|logs/.test(k.key))).toBe(false);
      expect(u.searchParams.get("name")).toBe("aqmas proxy parent, 2026-12-03");
    }
    expect(new URL(tokenTemplateURL("user", "x")).searchParams.get("accountId")).toBe("*");
    expect(tokenTemplateURL("account", "x")).toContain("to=/:account/api-tokens");
  });
});

describe("the text the page expects", () => {
  const seal = { installation: "inst", epoch: "ep" };
  const cfg = normalConfig({ ...emptyConfig(ACCT), zones: [{ name: "example.com", id: "a".repeat(32) }] });
  const pasted = { attempt_id: "att", recipient: "rec", check: { kind: "user", token_id: "t1", digest: "d1", status: "active", not_before: "", expires_on: "", accounts: [{ name: "Example", id: ACCT }], dangerous: ["api-tokens"], warnings: [] } };
  const pv = (over: Partial<CFPreview>): CFPreview => ({ action: "setup", repin: true, pinned_sha256: "p0", config_sha256: "c1", old: null, new: cfg, review: "{}", ends: ENDS_NOTHING, counts: { grants: 0, standing: 0, requests: 0, windows: 0 }, warnings: [], ...over });
  test("setup: the token's facts, the account, the acknowledged findings, old and new as canonical JSON strings", () => {
    const m = expectedText(seal, { action: "setup", pinned_sha256: "p0", token_revision: 0, attempt_id: "att", account_id: ACCT, acknowledged: ["api-tokens"] }, pv({}), "set", pasted, { token_id: "", digest: "" });
    expect(m).toEqual({
      v: 3, object: "cloudflare", action: "setup", id: "c1", installation: "inst", epoch: "ep", attempt_id: "att", recipient: "rec",
      token: canonicalJSON({ kind: "user", token_id: "t1", digest: "d1", status: "active", not_before: "", expires_on: "" }), account: canonicalJSON({ id: ACCT, name: "Example" }),
      acknowledged: ["api-tokens"], token_revision: 1, ends: ENDS_NOTHING, pinned_sha256: "p0", config_sha256: "c1", review: "{}", old: "", new: canonicalJSON(cfg),
    });
  });
  test("configure names no token; lookup names the account and the token revision only", () => {
    const c = expectedText(seal, { action: "configure", pinned_sha256: "p0", token_revision: 3, config: cfg }, pv({ action: "configure", old: cfg, ends: ENDS_ALL }), "set", undefined, { token_id: "t1", digest: "d1" });
    expect(c.token_revision).toBeUndefined();
    expect(c.ends).toBe(ENDS_ALL);
    expect(c.old).toBe(canonicalJSON(cfg));
    const l = expectedText(seal, { action: "lookup", pinned_sha256: "p0", token_revision: 3, account_id: ACCT }, pv({ action: "lookup", repin: false, config_sha256: undefined, review: undefined, ends: undefined }), "set", undefined, { token_id: "t1", digest: "d1" });
    expect(l).toEqual({ v: 3, object: "cloudflare", action: "lookup", id: "set", installation: "inst", epoch: "ep", account_id: ACCT, token_revision: 3 });
  });
  test("confirm after a rollback names the pin, both counts, the anchor, the reason and the configuration", () => {
    const rb = { anchor_repins: 3, anchor_sha256: "f".repeat(64), repins: 2, pinned_sha256: "p0", reason: "why" };
    const m = expectedText(seal, { action: "confirm", pinned_sha256: "p0", token_revision: 1 }, pv({ action: "confirm", repin: false, old: cfg, new: null, ends: ENDS_ALL }), "set", undefined, { token_id: "t1", digest: "d1" }, rb);
    expect(m).toEqual({ v: 3, object: "cloudflare", action: "confirm", installation: "inst", epoch: "ep", id: "p0", pinned_sha256: "p0", repins: 2, anchor_repins: 3, anchor_sha256: "f".repeat(64), reason: "why", config: canonicalJSON(cfg), ends: ENDS_ALL });
  });
  test("expiry notes", () => {
    const now = Date.parse("2026-12-03T10:00:00Z");
    expect(expiryNote("", now)).toBeNull();
    expect(expiryNote("2027-01-01T00:00:00Z", now)).toBeNull();
    expect(expiryNote("2026-12-07T00:00:00Z", now)).toContain("4 days");
    expect(expiryNote("2026-12-01T00:00:00Z", now)).toContain("expired");
  });
});
