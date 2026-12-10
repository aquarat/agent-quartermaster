import { describe, expect, test } from "bun:test";
import { encode } from "../src/b64url";
import { CanonicalError, challengeCommitsTo, describe as describeAction, mismatches, parseCanonical } from "../src/canonical";
import { canonicalJSON } from "../mock/server";

const base = {
  v: 1,
  action: "approve",
  object: "request",
  id: "01JX",
  requesting_host: "web-1",
  kind: "ssh",
  target: "db-1",
  target_address:'192.0.2.10',target_port:22,
  address:'192.0.2.8',principal:'alice@db-1',
  login_user: "alice",
  key_fingerprint: "SHA256:abc",
  ttl_seconds: 1800,
  standing_hours: 0,
  nonce: "bm9uY2U",
  issued_at: "2026-11-20T10:00:00Z",
};

describe("canonical", () => {
  test('bastion updates bind every displayed digest and both identities',()=>{
    const fields={from_version:'0.1.0',from_commit:'a'.repeat(40),to_version:'0.1.1',to_commit:'b'.repeat(40),daemon_sha256:'1'.repeat(64),linux_arm64_sha256:'2'.repeat(64),linux_amd64_sha256:'3'.repeat(64),darwin_arm64_sha256:'4'.repeat(64)};
    const choice={...fields,id:fields.to_commit,action:'approve',object:'update'};
    const text=canonicalJSON({...choice,nonce:base.nonce,issued_at:base.issued_at,v:1});
    const c=parseCanonical(text);
    expect(mismatches(c,choice)).toEqual([]);
    for(const k of Object.keys(fields)) expect(mismatches(c,{...choice,[k]:'different'})).not.toEqual([]);
    expect(()=>parseCanonical(text.replace(/"daemon_sha256":"[^"]+",/,''))).toThrow();
  });
  test("parses sorted, compact JSON", () => {
    const c = parseCanonical(canonicalJSON(base));
    expect(c.action).toBe("approve");
  });

  test("accepts Go's HTML escaping and plain form", () => {
    const withLt = { ...base, key_fingerprint: "a<b>&c" };
    const goForm = canonicalJSON(withLt);
    expect(goForm).toContain("a\\u003cb\\u003e\\u0026c");
    expect(parseCanonical(goForm).key_fingerprint).toBe("a<b>&c");
    const plain = goForm.replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&");
    expect(parseCanonical(plain).key_fingerprint).toBe("a<b>&c");
  });

  test("rejects whitespace, unsorted and duplicate keys", () => {
    expect(() => parseCanonical(JSON.stringify(base, null, 1))).toThrow(CanonicalError);
    expect(() => parseCanonical(JSON.stringify(base))).toThrow(CanonicalError); // insertion order, not sorted
    const dup = canonicalJSON(base).replace('"action":"approve"', '"action":"deny","action":"approve"');
    expect(() => parseCanonical(dup)).toThrow(CanonicalError);
  });

  test("rejects wrong version, missing fields, bad numbers", () => {
    expect(() => parseCanonical(canonicalJSON({ ...base, v: 3 }))).toThrow(/version/);
    expect(() => parseCanonical(canonicalJSON({ ...base, id: "" }))).toThrow(/id/);
    expect(() => parseCanonical(canonicalJSON({ ...base, ttl_seconds: -5 }))).toThrow(/ttl_seconds/);
    expect(() => parseCanonical(canonicalJSON({ ...base, ttl_seconds: "1800" }))).toThrow(/ttl_seconds/);
    expect(() => parseCanonical("[1]")).toThrow(CanonicalError);
    expect(() => parseCanonical("nope")).toThrow(CanonicalError);
  });

  test("challenge must be SHA-256 of the exact canonical bytes", async () => {
    const text = canonicalJSON(base);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
    expect(await challengeCommitsTo(text, encode(digest))).toBe(true);
    expect(await challengeCommitsTo(canonicalJSON({ ...base, ttl_seconds: 28800 }), encode(digest))).toBe(false);
  });

  test("mismatches catch every field the owner relies on", () => {
    const c = parseCanonical(canonicalJSON(base));
    const want = { action: "approve", object: "request", id: "01JX", ttl_seconds: 1800, standing_hours: 0, requesting_host: "web-1", kind: "ssh", target: "db-1", login_user: "alice", key_fingerprint: "SHA256:abc" };
    expect(mismatches(c, want)).toEqual([]);
    for (const [k, v] of Object.entries({ action: "deny", id: "other", ttl_seconds: 3600, standing_hours: 4, requesting_host: "x", target: "y", login_user: "root", key_fingerprint: "SHA256:zzz" })) {
      expect(mismatches(c, { ...want, [k]: v }).length).toBeGreaterThan(0);
    }
    // A deny must not smuggle in a standing approval.
    const deny = parseCanonical(canonicalJSON({ ...base, action: "deny", standing_hours: 8 }));
    expect(mismatches(deny, { action: "deny", object: "request", id: "01JX" })).toHaveLength(1);
  });

  test("describe reads only canonical fields", () => {
    const d = describeAction(parseCanonical(canonicalJSON(base)));
    expect(d.headline).toBe("Approve SSH as alice@db-1 for 30 min, requested by web-1.");
    expect(d.standing).toBeUndefined();
    const s = describeAction(parseCanonical(canonicalJSON({ ...base, standing_hours: 4 })));
    expect(s.standing).toBe("Also auto-approve the same request (web-1 to alice@db-1) for the next 4 hours.");
    expect(describeAction(parseCanonical(canonicalJSON({ ...base, action: "deny", ttl_seconds: 0 }))).headline).toBe("Deny SSH as alice@db-1, requested by web-1.");
    expect(describeAction(parseCanonical(canonicalJSON({ v: 1, action: "revoke", object: "grant", id: "g", requesting_host: "laptop-2", kind: "ssh", target: "db-1", login_user: "alice",nonce:'n',issued_at:'t',ttl_seconds:0,standing_hours:0 }))).headline).toBe(
      "Revoke laptop-2's SSH access as alice@db-1.",
    );
    // Every field is listed, including the nonce.
    expect(d.fields.map(([k]) => k)).toContain("Nonce");
    expect(d.fields.length).toBe(Object.keys(base).length);
  });

  test("refuses fields and actions the page can't describe", () => {
    expect(() => parseCanonical(canonicalJSON({ ...base, force_command: "rm -rf /" }))).toThrow(/force_command/);
    expect(() => parseCanonical(canonicalJSON({ ...base, principals: ["root@x"] }))).toThrow(/principals/);
    expect(() => parseCanonical(canonicalJSON({ ...base, action: "revoke" }))).toThrow(/unknown action/);
    expect(() => parseCanonical(canonicalJSON({ ...base, object: "user" }))).toThrow(/unknown object/);
    expect(() => parseCanonical(canonicalJSON({ v: 1, action: "add", object: "passkey", id: "new", target: "x" }))).toThrow(/target/);
    expect(() => parseCanonical(canonicalJSON({ ...base, target: 5 }))).toThrow(/target/);
  });

  test("enrollment that replaces a host says so and must match the card", () => {
    const enr = { v: 1, action: "approve", object: "enrollment", id: "e1", requesting_host: "db-1", kind: "enrollment", key_fingerprint: "SHA256:k", replaces: true, nonce: "n", issued_at: "t",address:'192.0.2.10',class:'agent',ttl_seconds:0,standing_hours:0 };
    const c = parseCanonical(canonicalJSON({...enr,replaces_id:'old'}));
    expect(mismatches(c,{action:'approve',object:'enrollment',id:'e1',replaces:true,class:'owner-device'})).toHaveLength(1);
    const d = describeAction(c);
    expect(d.headline).toBe("Let db-1 join the fleet, replacing the existing host of that name.");
    expect(d.warnings.join(" ")).toMatch(/loses its client certificate/);
    expect(mismatches(c, { action: "approve", object: "enrollment", id: "e1", replaces: false })).toHaveLength(1);
    expect(mismatches(c, { action: "approve", object: "enrollment", id: "e1", replaces: true, key_fingerprint: "SHA256:other" })).toHaveLength(1);
  });

  test("values are separate parts (rendered isolated) and odd names are flagged", () => {
    const cyrillicA = String.fromCharCode(0x430);
    const d = describeAction(parseCanonical(canonicalJSON({ ...base, target: "b" + cyrillicA + "ckup" })));
    expect(d.headlineParts.filter((p) => typeof p !== "string").map((p) => (p as { value: string }).value)).toEqual(["SSH", "alice", "b" + cyrillicA + "ckup", "30 min", "web-1"]);
    expect(d.warnings.join(" ")).toMatch(/target host name contains unusual characters/);
    expect(describeAction(parseCanonical(canonicalJSON(base))).warnings).toEqual([]);
  });

  test("Go escapes U+2028/2029; both forms parse", () => {
    const ls = String.fromCharCode(0x2028);
    const text = canonicalJSON({ ...base, key_fingerprint: "a" + ls + "b" });
    expect(text).not.toContain(ls);
    expect(parseCanonical(text).key_fingerprint).toBe("a" + ls + "b");
  });
});

describe("0.10.0: the policy switches in a signed policy replacement", () => {
  const node = { id: "a".repeat(32), slug: "client-a", title: "Client A", revision: 1 };
  const pol = { default_seconds: 3600, soft_cap_seconds: 86400, indefinite: true, standing_default_seconds: 3600, standing_soft_cap_seconds: 86400, standing_indefinite: true };
  const canonical = (oldPolicy: object, newPolicy: object) => {
    const plan = JSON.stringify({ owner_id: "b".repeat(32), organisation: node, old_policy: oldPolicy, new_policy: newPolicy, old_rules: [], new_rules: [], result_revision: 2 });
    return JSON.stringify({ action: "replace", id: node.id, issued_at: "2026-11-25T10:00:00Z", nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", object: "org_policy", plan, v: 2 });
  };
  test("a plan without them parses and describes as before", () => {
    const d = describeAction(parseCanonical(canonical(pol, { ...pol, default_seconds: 1800 })));
    expect(d.warnings).toEqual(["Affected pending work expires; broker grants and standing approvals end. Issued SSH certificates can still work until expiry, and sessions can continue."]);
    expect(d.fields.some(([k]) => k.includes("discovery"))).toBe(false);
  });
  test("listing and aqmas get are named in plain words, from the signed plan", () => {
    const on = describeAction(parseCanonical(canonical(pol, { ...pol, discovery: true })));
    expect(on.warnings.some((w) => w.startsWith("Listing ON:"))).toBe(true);
    expect(on.fields).toContainEqual(["new_policy › discovery", "true"]);
    const off = describeAction(parseCanonical(canonical({ ...pol, discovery: true }, { ...pol, deny_get: true })));
    expect(off.warnings.some((w) => w.startsWith("Listing OFF:"))).toBe(true);
    expect(off.warnings.some((w) => w.startsWith("aqmas get OFF:"))).toBe(true);
  });
  test("a switch out of order, or an unknown one, is refused", () => {
    expect(() => parseCanonical(canonical(pol, { discovery: true, ...pol }))).toThrow();
    expect(() => parseCanonical(canonical(pol, { ...pol, deny_get: true, discovery: true }))).toThrow();
    expect(() => parseCanonical(canonical(pol, { ...pol, list_values: true }))).toThrow();
  });
});

describe("LLM vetting: the signed object vetting", () => {
  const scopeParams = '{"label":"personal","mode":"shadow","retention_days":365,"vetters":["anthropic","local","openai"],"withheld":[]}';
  const text = (action: string, id: string, params: unknown, extra: Record<string, unknown> = {}) =>
    canonicalJSON({ v: 1, action, object: "vetting", id, params, nonce: base.nonce, issued_at: base.issued_at, ...extra });

  test("accepts the four actions and describes them from the signed parameters", () => {
    const on = parseCanonical(text("set", "global", '{"enabled":true}'));
    expect(describeAction(on).headline).toBe("Turn LLM vetting back on.");
    const set = describeAction(parseCanonical(text("set", "installation", scopeParams)));
    expect(set.headline).toBe("Vetting for personal: shadow votes by anthropic, local, openai; nothing withheld; kept 365 days.");
    expect(set.warnings).toContain("Request metadata of this scope will be sent to the providers named (anthropic, openai).");
    expect(set.fields).toContainEqual(["Scope", "installation"]);
    expect(set.fields).toContainEqual(["Parameters", scopeParams]);
    const local = describeAction(parseCanonical(text("set", "01JAORG", '{"label":"Client A","mode":"shadow","retention_days":30,"vetters":["local"],"withheld":["key-names","paths"]}')));
    expect(local.headline).toBe("Vetting for Client A: shadow votes by local; withholding key-names, paths; kept 30 days.");
    expect(local.warnings).toContain("Request metadata of this scope is sent to the local vetter only.");
    expect(local.headlineParts).toContainEqual({ value: "Client A" });
    const off = describeAction(parseCanonical(text("set", "01JAORG", '{"label":"Client A","mode":"off","retention_days":1,"vetters":["openai"],"withheld":[]}')));
    expect(off.headline).toContain("off (nothing is sent)");
    expect(off.headline).toContain("kept 1 day.");
    expect(describeAction(parseCanonical(text("cap", "openai", '{"month_usd":50}'))).headline).toBe("Raise the openai spending cap to USD 50 a month.");
    expect(describeAction(parseCanonical(text("cap", "anthropic", '{"month_usd":0}'))).headline).toBe("Remove the anthropic spending cap.");
    expect(describeAction(parseCanonical(text("purge", "01JAORG", '{"before":"2026-06-01","label":"Client A"}'))).headline).toBe("Delete shadow data of Client A before 2026-06-01.");
    const all = describeAction(parseCanonical(text("purge", "all", '{"before":"","label":""}')));
    expect(all.headline).toBe("Delete all shadow data of every scope.");
    expect(all.warnings[0]).toMatch(/cannot be undone/);
  });

  test("mismatches compare the parameters exactly (Go's HTML escaping is the same text)", () => {
    const c = parseCanonical(text("set", "installation", scopeParams));
    expect(mismatches(c, { action: "set", object: "vetting", id: "installation", params: scopeParams })).toEqual([]);
    expect(mismatches(c, { action: "set", object: "vetting", id: "installation", params: scopeParams.replace("365", "366") })).toHaveLength(1);
    expect(mismatches(c, { action: "set", object: "vetting", id: "01JAORG", params: scopeParams })).toHaveLength(1);
    expect(mismatches(c, { action: "cap", object: "vetting", id: "installation", params: scopeParams })).toHaveLength(1);
    expect(mismatches(c, { action: "set", object: "vetting", id: "installation" })).toHaveLength(1);
    // A label with < and &: the server's json.Marshal escapes them inside params too.
    const want = '{"before":"","label":"R&D <lab>"}';
    const escaped = parseCanonical(text("purge", "01JAORG", want.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")));
    expect(mismatches(escaped, { action: "purge", object: "vetting", id: "01JAORG", params: want })).toEqual([]);
    const plain = parseCanonical(text("purge", "01JAORG", want));
    expect(mismatches(plain, { action: "purge", object: "vetting", id: "01JAORG", params: want })).toEqual([]);
    expect(describeAction(plain).headline).toBe("Delete all shadow data of R&D <lab>.");
  });

  test("refuses anything outside the schema", () => {
    const bad: [string, string, unknown, Record<string, unknown>?][] = [
      ["set", "global", '{"enabled":false}'],
      ["set", "global", '{"enabled":true,"x":1}'],
      ["set", "installation", scopeParams.replace('"mode":"shadow"', '"mode":"enforce"')],
      ["set", "installation", scopeParams.replace("365", "0")],
      ["set", "installation", scopeParams.replace("365", "3651")],
      ["set", "installation", scopeParams.replace("365", "36.5")],
      ["set", "installation", scopeParams.replace("365", '"365"')],
      ["set", "installation", scopeParams.replace('"anthropic","local","openai"', '"local","anthropic","openai"')], // not sorted
      ["set", "installation", scopeParams.replace('"anthropic","local","openai"', '"anthropic","anthropic"')],
      ["set", "installation", scopeParams.replace('"anthropic","local","openai"', '"gemini"')],
      ["set", "installation", scopeParams.replace('"withheld":[]', '"withheld":["values"]')],
      ["set", "installation", scopeParams.replace('"label":"personal"', '"label":7')],
      ["set", "installation", scopeParams.replace('"label":"personal",', "")],
      ["set", "installation", scopeParams.replace(",", ", ")], // whitespace
      ["set", "installation", '{"mode":"shadow","label":"personal","retention_days":365,"vetters":[],"withheld":[]}'], // unsorted keys
      ["set", "all", scopeParams],
      ["set", "../x", scopeParams],
      ["cap", "local", '{"month_usd":5}'],
      ["cap", "openai", '{"month_usd":-1}'],
      ["cap", "openai", '{"month_usd":100001}'],
      ["cap", "openai", '{"month_usd":1.5}'],
      ["purge", "all", '{"before":"2026-02-30","label":""}'],
      ["purge", "all", '{"before":"2026-6-1","label":""}'],
      ["purge", "global", '{"before":"","label":""}'],
      ["purge", "all", '{"before":""}'],
      ["revoke", "installation", scopeParams],
      ["set", "installation", JSON.parse(scopeParams)], // params as an object, not text
      ["set", "installation", "not json"],
      ["set", "installation", scopeParams, { v: 2 }],
      ["set", "installation", scopeParams, { kind: "ssh" }],
    ];
    for (const [action, id, params, extra] of bad) expect(() => parseCanonical(text(action, id, params, extra))).toThrow();
    expect(() => parseCanonical(canonicalJSON({ v: 1, action: "set", object: "vetting", id: "installation", nonce: base.nonce, issued_at: base.issued_at }))).toThrow(/lacks params/);
  });
});

describe("Cloudflare items: the confirmation leads with the signed path and account", () => {
  test("two items with the same titles in two organisations read differently", () => {
    const base = { v: 2, object: "request", action: "approve", id: "r1", kind: "cloudflare", requesting_host: "build-1", scope: "cf.read", scope_params: "", mode: "proxy", ttl_seconds: 3600, org_title: "Acme", service_title: "Cloudflare", set_title: "Main", service_slug: "cloudflare", set_slug: "main" };
    const a = describeAction({ ...base, org_slug: "client-a", account_id: "a".repeat(32) } as never);
    const b = describeAction({ ...base, org_slug: "client-b", account_id: "b".repeat(32) } as never);
    expect(a.headline).toContain(`client-a/cloudflare/main (Acme › Cloudflare › Main), account ${"a".repeat(32)}`);
    expect(b.headline).toContain("client-b/cloudflare/main");
    expect(a.headline).not.toBe(b.headline);
  });
});


// Joining and admitting in one signature (decision 261210-160000-01).
describe("an enrolment approval with its admission", () => {
  const plan = (extra: Record<string, unknown> = {}) =>
    JSON.stringify({ owner_id: "f".repeat(32), organisation: { id: "a".repeat(32), slug: "client-a", title: "Client A", revision: 3 }, ...extra, result_revision: 1, auto_access: [], admitted_services: [] });
  const text = (o: Record<string, unknown>) =>
    canonicalJSON({
      v: 2, action: "approve", object: "enrollment", id: "01JXENROLL", nonce: encode(new Uint8Array(32)), issued_at: "2026-12-10T12:00:00Z",
      requesting_host: "kiosk-3", kind: "enrollment", key_fingerprint: "SHA256:" + "k".repeat(43), replaces: false, replaces_id: "", address: "192.0.2.40", class: "agent", ttl_seconds: 0, standing_hours: 0, plan: plan(),
      ...o,
    });
  test("is read, and says it admits", () => {
    const c = parseCanonical(text({}));
    expect(c.plan).toBe(plan());
    expect(describeAction(c).headline).toBe("Let kiosk-3 join the fleet and admit it to Client A.");
  });
  test("an admission naming a host, another revision, a deny or an extra key is refused", () => {
    for (const bad of [{ plan: plan({ host: { enrollment: "01JXENROLL" } }) }, { plan: plan().replace('"result_revision":1', '"result_revision":2') }, { action: "deny" }, { extra: 1 }, { plan: "{" }])
      expect(() => parseCanonical(text(bad))).toThrow(CanonicalError);
  });
  test("signed only when it is exactly the admission the page asked for, and never added unasked", () => {
    const c = parseCanonical(text({}));
    const e = { action: "approve", object: "enrollment", id: "01JXENROLL", requesting_host: "kiosk-3", kind: "enrollment" } as const;
    expect(mismatches(c, { ...e, plan: plan() })).toEqual([]);
    expect(mismatches(c, { ...e, plan: plan().replace("Client A", "Client B") }).join()).toContain("plan");
    expect(mismatches(c, e).join()).toContain("v: expected 1");
  });
});
