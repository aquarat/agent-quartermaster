// The mock's Cloudflare items in any organisation (docs/API.md 5.9, decision 261205-093808-01):
// GET /api/ui/cloudflare/items and POST .../items/{token/check,discover,preview,challenge,finish}
// with the actions setup, configure, token-replace, remove, lookup and confirm, as aqmasd's
// cfitemweb.go does them for a simpler state. The texts are built here as the broker builds them
// (cfItemTextFields), not with the page's verifier, so the page's check is a real one.
//
// Seed: three items in two organisations. client-a/cloudflare/main and personal/cloudflare/acme-dns
// share the account "Acme" (and so its guard rails); client-a/cloudflare/staging is held (its
// chain is behind its anchor). A pasted token reaches the account its text names: "acme",
// "staging", "personal" (the personal item's account), "other"; anything else a fresh account;
// "multi" reaches two accounts (refused); "user" makes a user token; "admin" can read API tokens.
import { createHash, randomBytes } from "node:crypto";
import type { CFDiscovery, CFEndCounts, CFTokenCheck, CFTokenFacts, CFWebConfig } from "../src/cfweb";
import { type CFNamed, ENDS_NO_CHANGE, configName, normalConfig } from "../src/cfweb";
import { ITEM_ENDS_ACCOUNT, ITEM_ENDS_CONFIRM, ITEM_ENDS_ITEM, ITEM_ENDS_NEW, type CFItemPreview, type CFItemRef, type CFItemsView, type CFItemView } from "../src/cfitems";
import { canonicalJSON, type VaultSet } from "../src/vault";
import type { Attempt, MockVault } from "./vault";

/** The personal item's account (mock/vault.ts CF_ACCOUNT; not imported: the two modules import each other). */
const CF_ACCOUNT = "0123456789abcdef0123456789abcdef";

const b64url = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64url");
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const nowISO = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");
const id32 = (seed: string) => sha("mock-id:" + seed).slice(0, 32);
const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const TITLE = /^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/;

export const CF_ACME = "acce55acce55acce55acce55acce55ac";
export const CF_STAGING = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
export const CF_FRESH = "f2e5f2e5f2e5f2e5f2e5f2e5f2e5f2e5";
export const CF_OTHER = "0be20be20be20be20be20be20be20be2";
export const CF_ACCOUNT_NAMES: Record<string, string> = { [CF_ACCOUNT]: "Example account", [CF_ACME]: "Acme", [CF_STAGING]: "Client A staging", [CF_FRESH]: "Fresh account", [CF_OTHER]: "Other account" };

export interface MockCFItem {
  set_id: string;
  account_id: string;
  config: CFWebConfig;
  token: CFTokenFacts & { checked_at: number };
  revision: number;
  chain: { n: number; sha: string };
  held: string;
  held_kind: "" | "anchor" | "chain" | "token" | "rails";
  auto: string[];
  counts: CFEndCounts;
}

const RAILS = ["protected_access_hostnames", "protected_dns_names", "traefik_origin", "traefik_plain_origins", "email_forward_allow"] as const;
const railsOf = (c: CFWebConfig) => Object.fromEntries(RAILS.map((k) => [k, c[k]]));
const sameRails = (a: CFWebConfig, b: CFWebConfig) => canonicalJSON(railsOf(a)) === canonicalJSON(railsOf(b));
const withRails = (c: CFWebConfig, r: CFWebConfig) => normalConfig({ ...c, ...railsOf(r) } as CFWebConfig);
const zero = (): CFEndCounts => ({ grants: 0, standing: 0, requests: 0, windows: 0 });

interface Plan {
  p: CFItemPreview;
  fields: Record<string, unknown>;
  id: string;
  item?: MockCFItem;
  pasted?: Attempt;
  /** Chain rows the change appends, by set (the SSH CA opens for them). */
  rows: string[];
  ends: string[];
}

export class MockCFItems {
  items: MockCFItem[] = [];
  /** Tests: change the preview the page gets (a broker that lies about the change). */
  lie?: (p: CFItemPreview) => void;
  /** Tests: change the text the challenge signs (a broker whose text differs from the card). */
  tamper?: (fields: Record<string, unknown>) => void;
  /** Tests: zones a token gained after its item was set up, by account. */
  gained: Record<string, { name: string; id: string }[]> = {};
  private byNonce = new Map<string, Record<string, unknown>>();

  constructor(private v: MockVault) {}

  private fail(status: number, code: string, msg: string): never {
    return this.v.deps.fail(status, code, msg);
  }
  setOf(x: MockCFItem): VaultSet | undefined {
    return this.v.sets.find((s) => s.set_id === x.set_id);
  }
  pathOf(x: MockCFItem): string {
    const s = this.setOf(x);
    return s ? `${s.org_slug}/${s.service_slug}/${s.set_slug}` : "?";
  }
  private personal(): { account: string; path: string; config: CFWebConfig } | null {
    const c = this.v.cf;
    return c.mode !== "off" && c.config ? { account: c.config.account_id, path: "personal/dns-cdn/proxy", config: c.config } : null;
  }
  private on(account: string, except: string): MockCFItem[] {
    return this.items.filter((x) => x.account_id === account && x.set_id !== except);
  }
  private sharedWith(account: string, except: string): string[] {
    const out = this.on(account, except).map((x) => this.pathOf(x));
    if (this.personal()?.account === account) out.push("personal/dns-cdn/proxy");
    return out.sort();
  }

  /** Adds an item (and its set, service and bucket) to the seed. */
  add(org: string, service: string, serviceTitle: string, name: string, title: string, account: string, config: Partial<CFWebConfig>, over: Partial<MockCFItem> = {}): MockCFItem {
    const o = this.v.orgs.find((x) => x.slug === org)!;
    const svc = this.v.services.find((x) => x.org_id === o.id && x.slug === service) ?? { id: id32(`${org}/${service}`), org_id: o.id, slug: service, title: serviceTitle };
    if (!this.v.services.includes(svc)) this.v.services.push(svc);
    const set: VaultSet = { org_id: o.id, org_slug: o.slug, org_title: o.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: id32(`${org}/${service}/${name}`), set_slug: name, set_title: title, kind: "cloudflare-proxy", revision: 1, names: [], allow_reveal: o.allow_reveal, signatures: 0 };
    this.v.sets.push(set);
    const conf = normalConfig({ account_id: account, zones: [], tunnels: [], d1_databases: [], worker_bindings: [], protected_access_hostnames: [], protected_dns_names: [], traefik_origin: "", traefik_plain_origins: [], email_forward_allow: [], scopes: {}, ...config });
    const digest = sha("mock token " + set.set_id).slice(0, 16);
    const x: MockCFItem = { set_id: set.set_id, account_id: account, config: conf, token: { kind: "account", token_id: "tok" + digest.slice(0, 8), digest, status: "active", not_before: "", expires_on: "", checked_at: Date.now() - 3_600_000 }, revision: 1, chain: { n: 1, sha: sha(canonicalJSON(conf)) }, held: "", held_kind: "", auto: ["cf.cache.purge", "cf.read"], counts: zero(), ...over };
    this.items.push(x);
    // Its bucket comes with the others (MockBuckets.seed makes a cf-proxy bucket for the set).
    return x;
  }

  seed(): void {
    const acme: Partial<CFWebConfig> = { zones: [{ name: "acme.example", id: "ac".repeat(16) }], tunnels: [{ name: "edge", id: "acacacac-1111-2222-3333-444444444444" }], protected_access_hostnames: ["id.acme.example"], protected_dns_names: ["acme.example"], email_forward_allow: ["ops@acme.example"] };
    this.add("client-a", "cloudflare", "Cloudflare", "main", "Acme production", CF_ACME, acme, { counts: { grants: 2, standing: 1, requests: 1, windows: 0 } });
    this.add("personal", "cloudflare", "Cloudflare", "acme-dns", "Acme DNS", CF_ACME, { ...acme, tunnels: [] }, { auto: ["cf.read"], counts: { grants: 1, standing: 0, requests: 0, windows: 0 } });
    this.add("client-a", "cloudflare", "Cloudflare", "staging", "Staging", CF_STAGING, { zones: [{ name: "staging.example", id: "5a".repeat(16) }], protected_access_hostnames: ["id.staging.example"] }, { held: "its configuration history is at row 1, the record outside the database at row 2", held_kind: "anchor", chain: { n: 1, sha: sha("staging row 1") } });
  }
  view(): CFItemsView {
    const sealed = !!this.v.buckets?.enabled;
    const p = this.personal();
    const cat = this.v.catalogue();
    return {
      available: sealed,
      reason: sealed ? undefined : "Cloudflare items need a sealed broker (their tokens are kept in sealed buckets)",
      items: this.items.map((x) => this.itemView(x)).sort((a, b) => a.path.localeCompare(b.path)),
      organisations: cat.organisations.map((o) => {
        const sc = this.v.buckets?.scopes.find((s) => s.scope === o.id);
        return { id: o.id, slug: o.slug, title: o.title, scope: sc?.has_key ? "ready" : "missing", services: o.services.map((v) => ({ id: v.id, slug: v.slug, title: v.title })) };
      }),
      personal_account: p?.account ?? "",
      personal_path: p?.path ?? "",
      scopes: this.v.cfScopes(),
    };
  }
  itemView(x: MockCFItem): CFItemView {
    const s = this.setOf(x)!;
    const bucket = this.v.buckets?.buckets.find((b) => b.kind === "cf-proxy" && b.label === this.pathOf(x));
    return {
      set_id: x.set_id, path: this.pathOf(x), org_id: s.org_id, organisation: s.org_slug, service_id: s.service_id, service: s.service_slug, name: s.set_slug, title: s.set_title,
      account_id: x.account_id, account_name: CF_ACCOUNT_NAMES[x.account_id] ?? "", chain_n: x.chain.n, chain_sha256: x.chain.sha, config: x.config,
      token: { ...x.token, revision: x.revision, account_id: x.account_id, known: true }, token_revision: x.revision, bucket_open: !!bucket?.open,
      held: x.held, held_kind: x.held_kind, shared_with: this.sharedWith(x.account_id, x.set_id), rails_from: this.personal()?.account === x.account_id ? "personal/dns-cdn/proxy" : "",
      auto: [...x.auto], counts: { ...x.counts }, warnings: x.config.protected_access_hostnames.length ? [] : ["protected_access_hostnames is empty"],
    };
  }

  private accountOf(tok: string): string[] {
    if (tok.includes("multi")) return [CF_ACME, CF_OTHER];
    if (tok.includes("acme")) return [CF_ACME];
    if (tok.includes("staging")) return [CF_STAGING];
    if (tok.includes("personal")) return [CF_ACCOUNT];
    if (tok.includes("other")) return [CF_OTHER];
    return [CF_FRESH];
  }
  discovery(account: string, conf: CFWebConfig | null = null): CFDiscovery {
    const stem = (CF_ACCOUNT_NAMES[account] ?? "fresh").toLowerCase().split(" ")[0]!;
    const ok = (key: string, title: string, scopes: string[]) => ({ key, title, ok: true, status: 200, scopes });
    const ds = {
      zones: [{ name: `${stem}.example`, id: account }, { name: `${stem}.dev`, id: sha("zone " + account).slice(0, 32) }, ...(this.gained[account] ?? [])],
      tunnels: [{ name: `${stem} edge`, id: "e1e1e1e1-2222-3333-4444-" + account.slice(0, 12) }],
      d1_databases: [{ name: `${stem}-db`, id: "d1d1d1d1-2222-3333-4444-" + account.slice(0, 12) }],
    };
    return {
      account_id: account,
      ...ds,
      scripts: ["api"], pages_projects: ["site"], r2_buckets: [], kv_namespaces: [],
      probes: [ok("zones", "Zone: Zone Read", ["cf.read"]), ok("dns", "Zone: DNS", ["cf.dns.edit"]), { key: "kv", title: "Account: Workers KV Storage (optional)", ok: false, status: 403, scopes: [] }],
      notes: [],
      ...cfCompare(account, ds, conf),
    };
  }

  // ---- changes ----

  private pasted(session: string | undefined, b: Record<string, unknown>, set: string): Attempt {
    const a = this.v.live(session, b.attempt_id);
    if (a.purpose !== "cf-proxy" || a.target !== set || !a.cfCheck) this.fail(409, "conflict", "the token check expired; paste the token again");
    const c = a.cfCheck!;
    if (c.accounts.length !== 1 || c.accounts[0]!.id !== b.account_id) this.fail(400, "bad_request", "the token does not reach that account (alone)");
    if ([...((b.acknowledged as string[]) ?? [])].sort().join() !== [...c.dangerous].sort().join()) this.fail(400, "bad_request", "acknowledge exactly what the check found the token can do and should not");
    return a;
  }
  private conf(b: Record<string, unknown>, account: string): CFWebConfig {
    if (!b.config) this.fail(400, "bad_request", "the configuration is missing");
    const n = normalConfig(b.config as CFWebConfig);
    if (canonicalJSON(n) !== canonicalJSON(b.config)) this.fail(400, "bad_request", "send the configuration in the form the preview returned");
    if (n.account_id !== account) this.fail(400, "bad_request", "the configuration's account is not the item's");
    return n;
  }
  private counts(sets: string[]): CFEndCounts {
    const c = zero();
    for (const s of sets) {
      const x = this.items.find((i) => i.set_id === s);
      if (x) for (const k of ["grants", "standing", "requests", "windows"] as const) c[k] += x.counts[k];
    }
    return c;
  }

  derive(session: string | undefined, b: Record<string, unknown>): Plan {
    const action = String(b.action);
    const p: CFItemPreview = { action, set_id: "", path: "", org_id: "", service_id: "", new_service: false, service_title: "", title: "", chain_n: 0, chain_sha256: "", config_sha256: "", token_revision: 0, old: null, new: null, shared: [], shared_with: [], auto: [], hosts: [], items: [], ends: "", counts: zero(), warnings: [] };
    const plan: Plan = { p, fields: {}, id: "", rows: [], ends: [] };
    let item: MockCFItem | undefined;
    if (action !== "setup" && action !== "confirm") {
      item = this.items.find((x) => x.set_id === b.set_id) ?? this.fail(404, "not_found", "not found");
      const s = this.setOf(item)!;
      Object.assign(p, { set_id: item.set_id, path: this.pathOf(item), org_id: s.org_id, service_id: s.service_id, title: s.set_title, chain_n: item.chain.n, chain_sha256: item.chain.sha, old: item.config });
      plan.item = item;
      if ((action === "configure" || action === "remove") && b.chain_sha256 !== item.chain.sha) this.fail(409, "conflict", "the item's configuration changed since this page loaded it: reload and try again");
      if ((action === "token-replace" || action === "lookup") && Number(b.token_revision) !== item.revision) this.fail(409, "conflict", "the item's token changed since this page loaded it: reload and try again");
    }
    switch (action) {
      case "setup": {
        const set = String(b.set_id);
        if (!/^[0-9a-f]{32}$/.test(set) || this.v.sets.some((s) => s.set_id === set)) this.fail(400, "bad_request", "invalid set id");
        if (!SLUG.test(String(b.name)) || !TITLE.test(String(b.title))) this.fail(400, "bad_request", "the item needs a name (lower case letters, digits and -) and a title");
        const org = this.v.orgs.find((o) => o.id === b.org_id) ?? this.fail(400, "bad_request", "no such organisation");
        if (!this.v.buckets?.scopes.find((s) => s.scope === org.id)?.has_key) this.fail(409, "scope_missing", `${org.title} has no encryption key: create it first`);
        const svc = this.v.services.find((v) => v.org_id === org.id && v.slug === b.service);
        if (!SLUG.test(String(b.service))) this.fail(400, "bad_request", "the service is lower case letters, digits and -");
        if (svc && b.service_title) this.fail(400, "bad_request", "that service exists: leave its title out");
        if (!svc && !TITLE.test(String(b.service_title ?? ""))) this.fail(400, "bad_request", "a new service needs a title");
        if (org.slug === "personal" && b.service === "dns-cdn") this.fail(400, "bad_request", "personal/dns-cdn is the personal Cloudflare item's service: choose another");
        if (svc && this.v.sets.some((s) => s.service_id === svc.id && s.set_slug === b.name)) this.fail(409, "conflict", "that service already has an item of that name");
        plan.pasted = this.pasted(session, b, set);
        const c = this.conf(b, String(b.account_id));
        const pr = this.personal();
        const others = this.on(c.account_id, "");
        if (pr?.account === c.account_id && !sameRails(c, pr.config)) this.fail(400, "bad_request", "this account's guard rails are the personal item's (personal/dns-cdn/proxy): use them");
        if (pr?.account !== c.account_id && others.length && !sameRails(c, others[0]!.config)) this.fail(400, "bad_request", `this account's guard rails are those of ${this.pathOf(others[0]!)}: use them`);
        const auto = [...new Set((b.auto as string[]) ?? [])].sort();
        for (const a of auto) if (a !== "cf.read" && a !== "cf.cache.purge") this.fail(400, "bad_request", `${a} cannot be approved without a tap`);
        const hosts = auto.length ? this.v.hosts.filter((x) => !x.revoked_at && x.orgs.get(org.id)?.active).map((x) => x.name).sort() : [];
        Object.assign(p, { set_id: set, path: `${org.slug}/${b.service}/${b.name}`, org_id: org.id, service_id: svc ? svc.id : sha("aqmas-cf-item-service:" + set).slice(0, 32), new_service: !svc, service_title: svc ? "" : String(b.service_title), title: String(b.title), token_revision: 1, new: c, config_sha256: sha(canonicalJSON(c)), shared_with: this.sharedWith(c.account_id, ""), auto, hosts, ends: ITEM_ENDS_NEW });
        plan.rows = [set];
        break;
      }
      case "configure": {
        const x = item!;
        if (x.held_kind && x.held_kind !== "rails") this.fail(409, "conflict", "the item is held: confirm it first");
        const c = this.conf(b, x.account_id);
        if (canonicalJSON(c) === canonicalJSON(x.config)) this.fail(400, "bad_request", "nothing changes");
        Object.assign(p, { new: c, config_sha256: sha(canonicalJSON(c)), shared_with: this.sharedWith(x.account_id, x.set_id), ends: ITEM_ENDS_ITEM });
        plan.rows = [x.set_id];
        plan.ends = [x.set_id];
        if (!sameRails(c, x.config)) {
          if (this.personal()?.account === x.account_id) this.fail(400, "bad_request", "this account's guard rails are the personal item's: change them on personal/dns-cdn/proxy");
          for (const y of this.on(x.account_id, x.set_id)) {
            if (y.held_kind === "anchor" || y.held_kind === "chain") this.fail(409, "conflict", `${this.pathOf(y)} shares this account and is held: confirm or remove it first`);
            p.shared.push({ set_id: y.set_id, path: this.pathOf(y), chain_n: y.chain.n, chain_sha256: y.chain.sha, config_sha256: sha(canonicalJSON(withRails(y.config, c))) });
            plan.rows.push(y.set_id);
            plan.ends.push(y.set_id);
          }
          if (p.shared.length) p.ends = ITEM_ENDS_ACCOUNT;
        }
        p.counts = this.counts(plan.ends);
        break;
      }
      case "token-replace": {
        const x = item!;
        if (x.held_kind === "anchor" || x.held_kind === "chain") this.fail(409, "conflict", "the item is held: confirm or remove it first");
        plan.pasted = this.pasted(session, b, x.set_id);
        if (b.account_id !== x.account_id) this.fail(400, "bad_request", `a Replace takes a token of the item's account (${x.account_id}); for another account make another item`);
        if (plan.pasted.cfCheck!.digest === x.token.digest) this.fail(400, "bad_request", "that is the token the item already holds: make a new one");
        Object.assign(p, { token_revision: x.revision + 1, ends: ENDS_NO_CHANGE });
        break;
      }
      case "remove":
        Object.assign(p, { ends: ITEM_ENDS_ITEM, counts: this.counts([item!.set_id]) });
        plan.rows = [item!.set_id];
        plan.ends = [item!.set_id];
        break;
      case "lookup":
        if (b.account_id !== item!.account_id) this.fail(400, "bad_request", "a Look up names the item's account only");
        p.token_revision = item!.revision;
        break;
      case "confirm": {
        const sets = [...new Set([b.set_id, ...((b.set_ids as string[]) ?? [])].filter((s): s is string => typeof s === "string" && s !== ""))].sort();
        if (!sets.length) this.fail(400, "bad_request", "a confirmation names held items and nothing else");
        const pr = this.personal();
        for (const set of sets) {
          const x = this.items.find((i) => i.set_id === set) ?? this.fail(404, "not_found", "not found");
          if (x.held_kind !== "anchor" && x.held_kind !== "rails") this.fail(409, "conflict", `${this.pathOf(x)} cannot be confirmed`);
          const ref: CFItemRef = { set_id: x.set_id, path: this.pathOf(x), chain_n: x.chain.n, chain_sha256: x.chain.sha, config_sha256: "", reason: x.held };
          if (x.held_kind === "rails") {
            if (!pr || pr.account !== x.account_id) this.fail(409, "conflict", `${this.pathOf(x)}: change its guard rails with Configure`);
            ref.config_sha256 = sha(canonicalJSON(withRails(x.config, pr.config)));
            plan.rows.push(x.set_id);
          }
          p.items.push(ref);
          plan.ends.push(x.set_id);
        }
        Object.assign(p, { ends: ITEM_ENDS_CONFIRM, counts: this.counts(plan.ends) });
        break;
      }
      default:
        this.fail(400, "bad_request", "unknown Cloudflare item action");
    }
    // The signed fields, as cfItemTextFields.
    const f = plan.fields;
    const conf = (c: CFWebConfig | null) => (c ? canonicalJSON(c) : "");
    const tokenFields = () => {
      const ch = plan.pasted!.cfCheck!;
      const acct = ch.accounts[0]!;
      Object.assign(f, { attempt_id: b.attempt_id, recipient: plan.pasted!.recipient ?? "", token: canonicalJSON({ digest: ch.digest, expires_on: ch.expires_on, kind: ch.kind, not_before: ch.not_before, status: ch.status, token_id: ch.token_id }), account: canonicalJSON({ id: acct.id, name: acct.name }), acknowledged: [...ch.dangerous].sort() });
    };
    const oldToken = item ? canonicalJSON({ digest: item.token.digest, token_id: item.token.token_id }) : "";
    if (action === "confirm") {
      plan.id = "held-items";
      Object.assign(f, { items: canonicalJSON(p.items), ends: p.ends });
      return plan;
    }
    plan.id = p.set_id;
    Object.assign(f, { set_id: p.set_id, path: p.path, org_id: p.org_id, service_id: p.service_id });
    if (action === "setup") tokenFields(), Object.assign(f, { title: p.title, new_service: p.new_service, service_title: p.service_title, token_revision: p.token_revision, new: conf(p.new), config_sha256: p.config_sha256, shared_with: p.shared_with, auto: p.auto, hosts: p.hosts, ends: p.ends });
    if (action === "configure") Object.assign(f, { chain_n: p.chain_n, chain_sha256: p.chain_sha256, old: conf(p.old), new: conf(p.new), config_sha256: p.config_sha256, shared: canonicalJSON(p.shared), shared_with: p.shared_with, ends: p.ends });
    if (action === "token-replace") tokenFields(), Object.assign(f, { old_token: oldToken, token_revision: p.token_revision, ends: p.ends });
    if (action === "remove") Object.assign(f, { chain_n: p.chain_n, chain_sha256: p.chain_sha256, old: conf(p.old), old_token: oldToken, ends: p.ends });
    if (action === "lookup") Object.assign(f, { account_id: b.account_id, token_revision: p.token_revision });
    return plan;
  }

  private text(plan: Plan, issued: string, nonce: string): { canonical: Record<string, unknown>; text: string } {
    const canonical = { v: 3, object: "cloudflare-item", action: plan.p.action, id: plan.id, installation: this.v.installation, epoch: this.v.epoch, issued_at: issued, nonce, ...plan.fields };
    return { canonical, text: canonicalJSON(canonical) };
  }

  async handle(req: Request, p: string, body: Record<string, unknown>, session: string | undefined): Promise<unknown> {
    const post = req.method === "POST";
    if (p === "/api/ui/cloudflare/items" && !post) return this.view();
    if (!this.v.buckets?.enabled) this.fail(404, "not_found", "not found");
    if (p === "/api/ui/cloudflare/items/token/check" && post) {
      const set = typeof body.set_id === "string" && /^[0-9a-f]{32}$/.test(body.set_id) ? body.set_id : this.fail(400, "bad_request", "invalid set id");
      if (!this.items.some((x) => x.set_id === set) && this.v.sets.some((s) => s.set_id === set)) this.fail(400, "bad_request", "that set id is taken");
      const a = this.v.submit(session, body, "cf-proxy", set);
      const tok = JSON.parse((await this.v.open(a, "cf-proxy", body.attempt_id as string, set)).toString("utf8")).token as string;
      if (!/^cf-[A-Za-z0-9_-]{8,}$/.test(tok)) this.fail(400, "bad_request", "Cloudflare does not accept this token (it is not a valid user or account API token)");
      const accts = this.accountOf(tok);
      if (accts.length !== 1) this.fail(400, "bad_request", `the token reaches ${accts.length} Cloudflare accounts: an item is one account. Make an account-owned token (Manage Account → API Tokens), or a user token limited to the one account`);
      const digest = sha(tok).slice(0, 16);
      const check: CFTokenCheck = { kind: tok.includes("user") ? "user" : "account", token_id: "tok" + digest.slice(0, 8), digest, status: "active", not_before: "", expires_on: tok.includes("soon") ? new Date(Date.now() + 3 * 86400_000).toISOString().replace(/\.\d+Z$/, "Z") : "", accounts: accts.map((id) => ({ id, name: CF_ACCOUNT_NAMES[id]! })), dangerous: tok.includes("admin") ? ["api-tokens"] : [], warnings: tok.includes("admin") ? ["the token can read API tokens (API Tokens permission): leave API Tokens out of the proxy parent"] : [] };
      a.cfCheck = check;
      return check;
    }
    if (p === "/api/ui/cloudflare/items/discover" && post) {
      const a = this.v.live(session, body.attempt_id);
      if (a.target !== body.set_id || !a.cfCheck?.accounts.some((x) => x.id === body.account_id)) this.fail(400, "bad_request", "the token does not reach that account");
      return this.discovery(String(body.account_id));
    }
    if (p === "/api/ui/cloudflare/items/preview" && post) {
      if (body.config) body = { ...body, config: normalConfig(body.config as CFWebConfig) };
      const out = structuredClone(this.derive(session, body).p);
      this.lie?.(out);
      return out;
    }
    if (p === "/api/ui/cloudflare/items/challenge" && post) {
      const plan = this.derive(session, body);
      this.tamper?.(plan.fields);
      const { canonical, text } = this.text(plan, nowISO(), b64url(randomBytes(32)));
      this.byNonce.set(String(canonical.nonce), body);
      const kind = plan.rows.length ? "ssh-ca" : plan.p.action === "lookup" ? "cf-proxy" : "";
      const bucket = kind === "ssh-ca" ? this.v.buckets!.buckets.find((x) => x.kind === "ssh-ca") : kind ? this.v.buckets!.buckets.find((x) => x.kind === "cf-proxy" && x.label === plan.p.path) : undefined;
      if (bucket) return this.v.buckets!.bucketOffer(req, text, { ...canonical, text }, session, { buckets: [{ id: bucket.id, hold: "instant", until: "" }] });
      const ch = this.v.deps.issue(text, { ...canonical, text }, session);
      return { canonical: text, challenge_id: ch.id, public_key: this.v.deps.requestOptions(req, ch.challenge) };
    }
    if (p === "/api/ui/cloudflare/items/finish" && post) {
      const signed = (await this.v.buckets!.finish(body, session)).canonical;
      if (signed.object !== "cloudflare-item") this.fail(409, "conflict", "wrong ceremony");
      const change = this.byNonce.get(String(signed.nonce)) ?? this.fail(409, "conflict", "unknown change");
      this.byNonce.delete(String(signed.nonce));
      const plan = this.derive(session, change);
      if (this.text(plan, String(signed.issued_at), String(signed.nonce)).text !== signed.text) this.fail(409, "conflict", "the Cloudflare item changed since the review: reload and try again");
      return this.apply(plan, change);
    }
    return this.fail(404, "not_found", "not found");
  }

  private bump(x: MockCFItem, c: CFWebConfig): void {
    x.config = c;
    x.chain = { n: x.chain.n + 1, sha: sha(canonicalJSON(c)) };
    x.counts = zero();
    const s = this.setOf(x);
    if (s) s.revision++;
  }

  private apply(plan: Plan, b: Record<string, unknown>) {
    const p = plan.p;
    const facts = plan.pasted?.cfCheck;
    const out: Record<string, unknown> = { ok: true, action: p.action, set_id: p.set_id, path: p.path, chain_sha256: "" };
    switch (p.action) {
      case "setup": {
        const org = this.v.orgs.find((o) => o.id === p.org_id)!;
        const [, svcSlug, name] = p.path.split("/") as [string, string, string];
        let svc = this.v.services.find((v) => v.org_id === org.id && v.slug === svcSlug);
        if (!svc) this.v.services.push((svc = { id: p.service_id, org_id: org.id, slug: svcSlug, title: p.service_title }));
        this.v.sets.push({ org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: svc.id, service_slug: svc.slug, service_title: svc.title, set_id: p.set_id, set_slug: name, set_title: p.title, kind: "cloudflare-proxy", revision: 1, names: [], allow_reveal: org.allow_reveal, signatures: 0 });
        const x: MockCFItem = { set_id: p.set_id, account_id: p.new!.account_id, config: p.new!, token: { kind: facts!.kind, token_id: facts!.token_id, digest: facts!.digest, status: facts!.status, not_before: facts!.not_before, expires_on: facts!.expires_on, checked_at: Date.now() }, revision: 1, chain: { n: 1, sha: p.config_sha256 }, held: "", held_kind: "", auto: [...p.auto], counts: zero() };
        this.items.push(x);
        this.v.buckets!.buckets.push({ id: b64url(createHash("sha256").update("mock-bucket:cf-proxy" + x.set_id).digest()), kind: "cf-proxy", label: p.path, scope: org.id, open: false, holds: [], paused: [] });
        out.chain_sha256 = x.chain.sha;
        break;
      }
      case "configure":
        this.bump(plan.item!, p.new!);
        if (plan.item!.held_kind === "rails") (plan.item!.held = ""), (plan.item!.held_kind = "");
        for (const r of p.shared) {
          const y = this.items.find((i) => i.set_id === r.set_id)!;
          this.bump(y, withRails(y.config, p.new!));
        }
        out.chain_sha256 = plan.item!.chain.sha;
        break;
      case "token-replace": {
        const x = plan.item!;
        x.token = { kind: facts!.kind, token_id: facts!.token_id, digest: facts!.digest, status: facts!.status, not_before: facts!.not_before, expires_on: facts!.expires_on, checked_at: Date.now() };
        x.revision++;
        if (x.held_kind === "token") (x.held = ""), (x.held_kind = "");
        out.token = { kind: facts!.kind, token_id: facts!.token_id, digest: facts!.digest, status: facts!.status, not_before: facts!.not_before, expires_on: facts!.expires_on };
        break;
      }
      case "remove": {
        const x = plan.item!;
        this.items = this.items.filter((i) => i !== x);
        this.v.sets = this.v.sets.filter((s) => s.set_id !== x.set_id);
        if (this.v.buckets) this.v.buckets.buckets = this.v.buckets.buckets.filter((bk) => !(bk.kind === "cf-proxy" && bk.label === p.path));
        break;
      }
      case "lookup": {
        const x = plan.item!;
        x.token.checked_at = Date.now();
        out.lookup = this.discovery(x.account_id, x.config);
        out.token = { kind: x.token.kind, token_id: x.token.token_id, digest: x.token.digest, status: x.token.status, not_before: x.token.not_before, expires_on: x.token.expires_on };
        break;
      }
      case "confirm": {
        const pr = this.personal();
        for (const r of p.items) {
          const x = this.items.find((i) => i.set_id === r.set_id)!;
          if (x.held_kind === "rails" && pr) this.bump(x, withRails(x.config, pr.config));
          else x.counts = zero();
          x.held = "";
          x.held_kind = "";
        }
        out.set_id = "";
        out.path = "";
        break;
      }
    }
    if (typeof b.attempt_id === "string") this.v.attempts.delete(b.attempt_id);
    this.v.deps.audit("cf_" + p.action.replace("-", "_"), "set:" + (p.set_id || "held-items"), `path=${p.path}`);
    return out;
  }
}

/** Zones, tunnels and D1 databases (the discovery's lists). */
type Objects = { zones: CFNamed[]; tunnels: CFNamed[]; d1_databases: CFNamed[] };

/** What the broker's cfCompare does (internal/server/cfdiscover.go): what Cloudflare lists that
 * conf does not name, under a proposed name, and what conf names that it no longer lists. */
export function cfCompare(account: string, listed: Objects, conf: CFWebConfig | null): Pick<CFDiscovery, "new" | "gone" | "partial"> {
  const c = conf && conf.account_id === account ? conf : null;
  const propose = (kind: string, xs: CFNamed[], named: CFNamed[]) => {
    const taken = new Set(named.map((o) => o.name)),
      have = new Set(named.map((o) => o.id));
    const out: CFNamed[] = [];
    for (const o of xs) {
      if (have.has(o.id)) continue;
      have.add(o.id);
      const short = o.id.slice(0, 8);
      const base = configName(o.name) || `${kind}-${short}`;
      const n = [base, `${base}-${short}`, `${base}-${o.id}`].find((x) => !taken.has(x));
      if (n) taken.add(n), out.push({ name: n, id: o.id });
    }
    return out;
  };
  const missing = (named: CFNamed[], xs: CFNamed[]) => named.filter((o) => !xs.some((x) => x.id === o.id));
  return {
    new: { zones: propose("zone", listed.zones, c?.zones ?? []), tunnels: propose("tunnel", listed.tunnels, c?.tunnels ?? []), d1_databases: propose("db", listed.d1_databases, c?.d1_databases ?? []) },
    gone: { zones: missing(c?.zones ?? [], listed.zones), tunnels: missing(c?.tunnels ?? [], listed.tunnels), d1_databases: missing(c?.d1_databases ?? [], listed.d1_databases) },
    partial: [],
  };
}
