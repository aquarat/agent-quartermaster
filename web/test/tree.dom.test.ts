// Hosts → agents reading and changing aqmas (docs/TREE.md): the signed records match the Go
// encoding byte for byte; a read card signs the owner's chosen lengths; a write card shows old
// → new and signs every change; a challenge for anything else is never signed.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createHash } from "node:crypto";
import type { Api } from "../src/api";
import { encode } from "../src/b64url";
import { CanonicalError, describe as describeAction, parseCanonical } from "../src/canonical";
import { TreePanel, grantChoices, prepareTree, ruleChoices } from "../src/tree";
import { createTitle, parseTreeParams, readParams, writeParams, type TreeRequest, type TreeView } from "../src/treeplan";
import { fakeAuth } from "./helpers";

const ID = "01JBBBBBBBBBBBBBBBBBBBBBBB";
const nonce = encode(new Uint8Array(32).fill(7));
const canonicalText = (action: string, id: string, params: string) => JSON.stringify({ action, id, issued_at: "2026-12-15T10:00:00Z", nonce, object: "tree", params, v: 1 });

const read: TreeRequest = {
  id: ID, ref: "BBBBBB", kind: "read", status: "pending", host: "web-01", enrollment: "E1", address: "192.0.2.7", reason: "find out why the macOS hosts do not upgrade",
  created: Date.now(), expires: Date.now() + 600_000, path: "fleet/hosts", ttl_seconds: 1800,
};
const write: TreeRequest = {
  id: "01JCCCCCCCCCCCCCCCCCCCCCCC", ref: "CCCCCC", kind: "write", status: "pending", host: "web-01", enrollment: "E1", address: "192.0.2.7", reason: "stop upgrades while investigating",
  created: Date.now(), expires: Date.now() + 600_000,
  writes: [
    { action: "org_policy:replace", new: 600, old: 3600, path: "catalogue/acme/policy/default_seconds", revision: 2 },
    { action: "fleet:off", new: "off", old: "follow", path: "fleet/autoupgrade", revision: 3 },
  ],
};

describe("tree canonical text", () => {
  test("records are Go's encoding, byte for byte (canon tree_test.go)", () => {
    expect(readParams({ ...read, host: "web-01", path: "fleet/hosts/web-01" }, 1800, 3600)).toBe(
      `{"address":"192.0.2.7","enrollment":"E1","host":"web-01","path":"fleet/hosts/web-01","request":"${ID}","standing_seconds":3600,"ttl_seconds":1800}`,
    );
    expect(writeParams(write)).toContain(`{"action":"fleet:off","new":"off","old":"follow","path":"fleet/autoupgrade","revision":3}`);
  });

  test("a read record describes the branch, the lengths and the rule; nothing else is accepted", () => {
    const params = readParams(read, 900, 7200);
    const d = describeAction(parseCanonical(canonicalText("read-approve", ID, params)));
    expect(d.headline).toBe("Let web-01 read fleet/hosts and everything below it for 15 min.");
    expect(d.warnings.join(" ")).toContain("without asking you");
    expect(params).not.toContain("macOS"); // the reason is not signed
    for (const bad of [
      readParams({ ...read, path: "fleet/../audit" }, 900, 0),
      readParams(read, 900, 720 * 3600 + 60),
      readParams(read, 0, 0),
      JSON.stringify({ ...JSON.parse(params), reason: "x" }),
      JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(params)).reverse())),
    ]) {
      expect(() => parseCanonical(canonicalText("read-approve", ID, bad))).toThrow(CanonicalError);
    }
    expect(() => parseCanonical(canonicalText("read-deny", ID, params))).toThrow(CanonicalError); // a refusal adds no rule
    expect(() => parseCanonical(canonicalText("read-approve", write.id, params))).toThrow(CanonicalError);
    expect(() => parseCanonical(canonicalText("write-approve", ID, params))).toThrow(CanonicalError);
  });

  test("a write record shows each old → new and what applying it does", () => {
    const params = writeParams(write);
    const d = describeAction(parseCanonical(canonicalText("write-approve", write.id, params)));
    expect(d.headline).toBe("Apply 2 changes proposed by web-01, all or none.");
    const rows = Object.fromEntries(d.fields);
    expect(rows["fleet/autoupgrade"]).toBe(`"follow" → "off" (revision 3, fleet:off)`);
    expect(rows["catalogue/acme/policy/default_seconds"]).toBe("3600 → 600 (revision 2, org_policy:replace)");
    expect(d.warnings.join(" ")).toContain("ENDS ITS LIVE GRANTS");
    for (const bad of [
      writeParams({ ...write, writes: [{ ...write.writes![0]!, action: "passkey:remove" }] }),
      writeParams({ ...write, writes: [{ ...write.writes![0]!, new: 3600 }] }),
      writeParams({ ...write, writes: [{ ...write.writes![0]!, new: "Free text" }] }),
      writeParams({ ...write, writes: [write.writes![0]!, write.writes![0]!] }),
      writeParams({ ...write, writes: [] }),
    ]) {
      expect(() => parseTreeParams(bad, "write-approve", write.id)).toThrow();
    }
  });

  test("every action of Stage 1 is a record the page signs; only a creation replaces nothing (null)", () => {
    const all: TreeRequest = {
      ...write,
      writes: [
        { action: "vault:policy", new: false, old: true, path: "catalogue/acme/vault/allow_reveal", revision: 2 },
        { action: "vault:standing-cap", new: 600, old: 3600, path: "catalogue/acme/services/app/prod/standing_cap_seconds", revision: 3 },
        { action: "vault:ssh-key-handout", new: false, old: true, path: "catalogue/acme/services/app/key/handout", revision: 1 },
        { action: "vault:github-bounds", new: false, old: true, path: "catalogue/acme/services/app/gh/bounds/levels/write", revision: 1 },
        { action: "vault:forgejo-bounds", new: false, old: true, path: "catalogue/acme/services/app/fj/bounds/issues", revision: 1 },
        { action: "window-policy:replace", new: 600, old: 1200, path: "catalogue/acme/windows/max_seconds", revision: 1 },
        { action: "grant:revoke", new: true, old: false, path: "approvals/grants/01JDDDDDDDDDDDDDDDDDDDDDDD/revoked", revision: 0 },
        { action: "standing:revoke", new: true, old: false, path: "approvals/standing/01JEEEEEEEEEEEEEEEEEEEEEEE/revoked", revision: 0 },
        { action: "workload_grant:revoke", new: true, old: false, path: "approvals/workload_grants/01JFFFFFFFFFFFFFFFFFFFFFFF/revoked", revision: 0 },
        { action: "workload:end", new: true, old: false, path: "approvals/workloads/01JGGGGGGGGGGGGGGGGGGGGGGG/revoked", revision: 0 },
        { action: "workload_principal:revoke", new: true, old: false, path: "approvals/workload_principals/01JHHHHHHHHHHHHHHHHHHHHHHH/revoked", revision: 0 },
        { action: "seal-control:close-all", new: true, old: false, path: "seal/buckets/close-all", revision: 0 },
        { action: "service:create", new: "billing", old: null, path: "catalogue/acme/services/billing/title", revision: 2 },
        { action: "credential_set:create", new: "invoices", old: null, path: "catalogue/acme/services/billing/invoices/title", revision: 2 },
      ],
    };
    const params = writeParams(all);
    // Go's encoding of a creation (canon tree_test.go): old is null, not omitted.
    expect(params).toContain(`{"action":"service:create","new":"billing","old":null,"path":"catalogue/acme/services/billing/title","revision":2}`);
    const d = describeAction(parseCanonical(canonicalText("write-approve", write.id, params)));
    const rows = Object.fromEntries(d.fields);
    expect(rows["catalogue/acme/services/billing/title"]).toBe(`null → "billing" (revision 2, service:create)`);
    expect(rows["seal/buckets/close-all"]).toBe("false → true (revision 0, seal-control:close-all)");
    expect(d.warnings.join(" ")).toContain("CLOSES EVERY OPEN BUCKET");
    const c0 = all.writes![0]!;
    for (const bad of [
      { ...c0, old: null }, // only a creation replaces nothing
      { ...c0, new: null }, // nothing is written as null
      { ...all.writes![12]!, old: "billing", new: "other" }, // a creation renames nothing
      { ...c0, action: "vault:reveal" },
    ]) {
      expect(() => parseTreeParams(writeParams({ ...write, writes: [bad] }), "write-approve", write.id)).toThrow();
    }
  });

  test("a new item's title is its name (canon.TreeCreateTitle)", () => {
    const one = (path: string, title: string, action: string) => writeParams({ ...write, writes: [{ action, new: title, old: null, path, revision: 1 }] });
    expect(createTitle("catalogue/acme/services/billing/a1/title")).toBe(`"a1"`);
    expect(createTitle("catalogue/acme/services/billing/title")).toBe(`"billing"`);
    // name a1, title production: refused on an approval, a refusal still possible.
    const named = one("catalogue/acme/services/billing/a1/title", "production", "credential_set:create");
    expect(() => parseTreeParams(named, "write-approve", write.id)).toThrow(/title is its name/);
    expect(parseTreeParams(named, "write-deny", write.id).kind).toBe("write");
    expect(() => parseTreeParams(one("catalogue/acme/services/billing/title", "invoicing", "service:create"), "write-approve", write.id)).toThrow(/title is its name/);
    expect(parseTreeParams(one("catalogue/acme/services/billing/a1/title", "a1", "credential_set:create"), "write-approve", write.id).kind).toBe("write");
  });

  test("lengths the owner may choose", () => {
    expect(grantChoices(1800)).toEqual([1800, 900, 300]);
    expect(ruleChoices(1800, 86400)).toEqual([0, 3600, 14400, 28800, 86400]);
    expect(ruleChoices(7200, 14400)).toEqual([0, 14400]);
  });
});

// A stub of the tree routes: it answers the challenge with the text it is told to, and records
// what was decided.
function stubApi(view: TreeView, canonical: (body: Record<string, unknown>) => string) {
  const posts: Array<{ path: string; body: Record<string, unknown> }> = [];
  const api = {
    tree: async () => view,
    treePost: async (path: string, body: Record<string, unknown>) => {
      posts.push({ path, body });
      if (path === "challenge") {
        const text = canonical(body);
        const challenge = encode(new Uint8Array(createHash("sha256").update(text).digest()));
        return { challenge_id: "ch1", canonical: text, public_key: { publicKey: { challenge, timeout: 60000 } } };
      }
      if (path === "decide") return { ...read, status: "approved" };
      return view;
    },
  } as unknown as Api;
  return { api, posts };
}

describe("Hosts → agents reading and changing aqmas", () => {
  const win = new Window({ url: "http://localhost/" });
  const G = globalThis as Record<string, unknown>;
  const saved: Record<string, unknown> = {};
  const GLOBALS = ["window", "document", "HTMLElement", "Node", "localStorage"];
  let doc: Document;
  beforeAll(() => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    doc = win.document as unknown as Document;
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    for (const k of GLOBALS) G[k] = saved[k];
  });
  const until = async (cond: () => boolean) => {
    const t0 = Date.now();
    while (!cond()) {
      if (Date.now() - t0 > 3000) throw new Error("timed out");
      await new Promise((r) => setTimeout(r, 5));
    }
  };
  const view: TreeView = { pending: [read, write], live: [], max_rule_seconds: 86400 };

  test("the read card signs the lengths the owner chose, after the review", async () => {
    const { api, posts } = stubApi(view, (b) => canonicalText(String(b["action"]), String(b["id"]), readParams(read, Number(b["ttl_seconds"]), Number(b["standing_seconds"] ?? 0))));
    const auth = fakeAuth();
    const p = new TreePanel(api, auth);
    doc.body.replaceChildren(p.el);
    await p.load();
    const card = p.el.querySelector<HTMLElement>(".tree-read.pending")!;
    for (const want of ["web-01", "fleet/hosts", "30 min", "not verified", "find out why"]) expect(card.textContent).toContain(want);
    const [grant, rule] = card.querySelectorAll("select");
    grant!.value = "900";
    grant!.dispatchEvent(new win.Event("change") as unknown as Event);
    const card2 = p.el.querySelector<HTMLElement>(".tree-read.pending")!;
    const rule2 = card2.querySelectorAll("select")[1]!;
    rule2.value = "3600";
    rule2.dispatchEvent(new win.Event("change") as unknown as Event);
    expect(rule).toBeDefined();
    p.el.querySelector<HTMLElement>(".tree-read.pending button[data-act=approve]")!.click();
    await until(() => !!p.el.querySelector(".tree-review"));
    expect(posts[0]!.body).toEqual({ action: "read-approve", id: ID, ttl_seconds: 900, standing_seconds: 3600 });
    expect(auth.gets.length).toBe(0);
    p.el.querySelector<HTMLElement>("button[data-act=confirm]")!.click();
    await until(() => posts.some((x) => x.path === "decide"));
    expect(auth.gets.length).toBe(1);
  });

  test("the write card shows old → new; a text that differs from the card is not signed", async () => {
    const p = new TreePanel(stubApi(view, () => "").api, fakeAuth());
    doc.body.replaceChildren(p.el);
    await p.load();
    const card = p.el.querySelector<HTMLElement>(".tree-write.pending")!;
    const rows = [...card.querySelectorAll("tbody tr")].map((r) => r.textContent);
    expect(rows).toContain(`fleet/autoupgrade"follow""off"`);
    expect(rows).toContain("catalogue/acme/policy/default_seconds3600600");
    expect(card.textContent).toContain("ENDS ITS LIVE GRANTS");
    // The server sends a batch with one more change than the card showed.
    const more = { ...write, writes: [...write.writes!, { action: "org_policy:replace", new: false, old: true, path: "catalogue/acme/policy/indefinite", revision: 2 }] };
    const { api } = stubApi(view, () => canonicalText("write-approve", write.id, writeParams(more)));
    await expect(prepareTree(api, "write-approve", write)).rejects.toThrow("differs from the card");
    const ok = stubApi(view, () => canonicalText("write-approve", write.id, writeParams(write)));
    const prepared = await prepareTree(ok.api, "write-approve", write);
    expect(prepared.description.headline).toContain("all or none");
  });

  test("a live rule says when it is paused (after a restart or Close all)", async () => {
    const now = Date.now();
    const live = { ...read, status: "approved", until: now + 600_000, standing_until: now + 3_600_000 };
    const armed = new TreePanel(stubApi({ pending: [], live: [live], max_rule_seconds: 86400 }, () => "").api, fakeAuth());
    await armed.load();
    expect(armed.el.querySelector(".tree-live")!.textContent).toContain("asks again without a card");
    const paused = new TreePanel(stubApi({ pending: [], live: [{ ...live, rule_paused: true }], max_rule_seconds: 86400 }, () => "").api, fakeAuth());
    await paused.load();
    const text = paused.el.querySelector(".tree-live")!.textContent!;
    expect(text).toContain("is paused");
    expect(text).not.toContain("asks again without a card");
  });
});
