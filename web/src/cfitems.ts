// Cloudflare items outside the personal organisation (decision 261205-093808-01, docs/API.md
// 5.9): the wire types of /api/ui/cloudflare/items and the text the page expects before a tap
// (the broker's cfItemTextFields; web/test/fixtures/cf-item-vectors.json is shared with
// internal/server/cfitems_vector_test.go), plus the page's own helpers for items: the token
// check, Cloudflare's prefilled links naming one account, the account's shared guard rails, the
// words the Vault searches. Drawing is in cfItemsPage.ts.
import type { Api } from "./api";
import type { CFDenyLists, CFDiscovery, CFEndCounts, CFNamed, CFScopeDefault, CFStoredToken, CFTokenCheck, CFTokenFacts, CFWebConfig, CFWebView } from "./cfweb";
import { PERMISSIONS, normalConfig, sameConfig } from "./cfweb";
import { checkTap } from "./review";
import type { SealView } from "./sealPanel";
import { canonicalJSON, upload } from "./vault";
import type { Authenticator } from "./webauthn";

export const ITEM_OBJECT = "cloudflare-item";
export const ITEM_CONFIRM_ID = "held-items";
/** What an item change ends, in the broker's words (cfitemweb.go). */
export const ITEM_ENDS_NEW = "nothing: the item is new";
export const ITEM_ENDS_ITEM = 'every grant, every "approve similar" rule, every pending request and every open approval window of this item end';
export const ITEM_ENDS_ACCOUNT = 'every grant, every "approve similar" rule, every pending request and every open approval window of every item listed in shared end, and this item\'s';
export const ITEM_ENDS_CONFIRM = 'every grant, every "approve similar" rule, every pending request and every open approval window of every item listed end';
export const ITEM_ENDS_NO_CHANGE = "nothing: grants continue, and the broker's calls use the new token";

export interface CFItemService {
  id: string;
  slug: string;
  title: string;
}
export interface CFItemOrg {
  id: string;
  slug: string;
  title: string;
  scope: "ready" | "untested" | "missing";
  services: CFItemService[];
}
export interface CFItemView {
  set_id: string;
  path: string;
  org_id: string;
  organisation: string;
  service_id: string;
  service: string;
  name: string;
  title: string;
  account_id: string;
  account_name: string;
  chain_n: number;
  chain_sha256: string;
  config: CFWebConfig | null;
  token: CFStoredToken | null;
  token_revision: number;
  bucket_open: boolean;
  held: string;
  held_kind: "" | "anchor" | "chain" | "token" | "rails";
  shared_with: string[];
  rails_from: string;
  auto: string[];
  counts: CFEndCounts;
  warnings: string[];
}
export interface CFItemsView {
  available: boolean;
  reason?: string;
  items: CFItemView[];
  organisations: CFItemOrg[];
  personal_account: string;
  personal_path: string;
  scopes: CFScopeDefault[];
  /** The built-in lists the deny-list settings refer to (as in CFWebView). */
  lists?: CFDenyLists;
}
export interface CFItemChange {
  action: "setup" | "configure" | "token-replace" | "remove" | "lookup" | "confirm";
  set_id: string;
  chain_sha256: string;
  token_revision: number;
  attempt_id?: string;
  account_id?: string;
  config?: CFWebConfig;
  acknowledged?: string[];
  org_id?: string;
  service?: string;
  service_title?: string;
  name?: string;
  title?: string;
  auto?: string[];
  set_ids?: string[];
}
export interface CFItemRef {
  set_id: string;
  path: string;
  chain_n: number;
  chain_sha256: string;
  config_sha256: string;
  reason?: string;
}
export interface CFItemPreview {
  action: string;
  set_id: string;
  path: string;
  org_id: string;
  service_id: string;
  new_service: boolean;
  service_title: string;
  title: string;
  chain_n: number;
  chain_sha256: string;
  config_sha256: string;
  token_revision: number;
  old: CFWebConfig | null;
  new: CFWebConfig | null;
  shared: CFItemRef[];
  shared_with: string[];
  auto: string[];
  hosts: string[];
  items: CFItemRef[];
  ends: string;
  counts: CFEndCounts;
  warnings: string[];
}
export interface CFItemApplied {
  ok: boolean;
  action: string;
  set_id: string;
  path: string;
  chain_sha256: string;
  lookup?: CFDiscovery;
  token?: CFTokenFacts;
}
export interface ItemPasted {
  attempt_id: string;
  recipient: string;
  check: CFTokenCheck;
}

const factsOf = (c: CFTokenFacts): CFTokenFacts => ({ kind: c.kind, token_id: c.token_id, digest: c.digest, status: c.status, not_before: c.not_before, expires_on: c.expires_on });

/** The text the page expects for an item change, before issued_at and nonce. */
export function expectedItemText(v: { installation: string; epoch: string }, ch: CFItemChange, p: CFItemPreview, pasted: ItemPasted | undefined, old: { token_id: string; digest: string }): Record<string, unknown> {
  const m: Record<string, unknown> = { v: 3, object: ITEM_OBJECT, action: ch.action, installation: v.installation, epoch: v.epoch };
  if (ch.action === "confirm") return { ...m, id: ITEM_CONFIRM_ID, items: canonicalJSON(p.items), ends: p.ends };
  Object.assign(m, { id: p.set_id, set_id: p.set_id, path: p.path, org_id: p.org_id, service_id: p.service_id });
  const conf = (c: CFWebConfig | null) => (c ? canonicalJSON(c) : "");
  const paste = () => {
    if (!pasted) throw Error("The token check is missing");
    const acct = pasted.check.accounts.find((a: CFNamed) => a.id === ch.account_id);
    if (!acct) throw Error("The token does not reach that account");
    Object.assign(m, { attempt_id: pasted.attempt_id, recipient: pasted.recipient, token: canonicalJSON(factsOf(pasted.check)), account: canonicalJSON({ id: acct.id, name: acct.name }), acknowledged: [...(ch.acknowledged ?? [])].sort() });
  };
  const oldToken = canonicalJSON({ digest: old.digest, token_id: old.token_id });
  switch (ch.action) {
    case "setup":
      paste();
      return { ...m, title: p.title, new_service: p.new_service, service_title: p.service_title, token_revision: p.token_revision, new: conf(p.new), config_sha256: p.config_sha256, shared_with: p.shared_with, auto: p.auto, hosts: p.hosts, ends: p.ends };
    case "configure":
      return { ...m, chain_n: p.chain_n, chain_sha256: p.chain_sha256, old: conf(p.old), new: conf(p.new), config_sha256: p.config_sha256, shared: canonicalJSON(p.shared), shared_with: p.shared_with, ends: p.ends };
    case "token-replace":
      paste();
      return { ...m, old_token: oldToken, token_revision: p.token_revision, ends: p.ends };
    case "remove":
      return { ...m, chain_n: p.chain_n, chain_sha256: p.chain_sha256, old: conf(p.old), old_token: oldToken, ends: p.ends };
    case "lookup":
      return { ...m, account_id: ch.account_id ?? "", token_revision: p.token_revision };
  }
  throw Error("Unknown item change");
}

/** The consequences this page expects for a change (the broker's words). */
export function expectedItemEnds(ch: CFItemChange, p: CFItemPreview): string | undefined {
  switch (ch.action) {
    case "setup":
      return ITEM_ENDS_NEW;
    case "configure":
      return p.shared.length ? ITEM_ENDS_ACCOUNT : ITEM_ENDS_ITEM;
    case "token-replace":
      return ITEM_ENDS_NO_CHANGE;
    case "remove":
      return ITEM_ENDS_ITEM;
    case "confirm":
      return ITEM_ENDS_CONFIRM;
  }
  return undefined;
}

/** What the page knows besides the change itself, so the expected text is built from the
 * owner's own choices and the page's own view rather than copied from the server's preview. */
export interface ItemExpect {
  /** setup: the path the owner chose (organisation slug / service slug / name), and the
   * service's ID when it exists already (a new one's is derived from the set ID). */
  path?: string;
  serviceId?: string;
  /** The items as the page loaded them (with the personal item's account): the other items on
   * an account, a configure's shared items and a confirm's items are derived from it. */
  view?: CFItemsView;
  /** The personal item's configuration while it is set up: its guard rails are its account's. */
  personal?: CFWebConfig | null;
}

/** The personal item's path, as the broker names it in shared lists (cfProxyPath). */
export const PERSONAL_PATH = "personal/dns-cdn/proxy";

/** The other items on an account as the page sees them, by path (the broker's cfSharedWith):
 * items with a configuration on that account, and the personal item when it is on it. */
export function sharedWithOf(view: CFItemsView, account: string, except: string): string[] {
  const out = view.items.filter((x) => x.set_id !== except && x.config?.account_id === account).map((x) => x.path);
  if (account && view.personal_account === account) out.push(PERSONAL_PATH);
  return out.sort();
}

const sha256hex = async (s: string) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))].map((b) => b.toString(16).padStart(2, "0")).join("");
/** The ID the broker gives a service a setup makes (cfItemSetupDerive). */
export const newServiceId = async (setId: string) => (await sha256hex("aqmas-cf-item-service:" + setId)).slice(0, 32);

/** The preview as this page expects it: what the owner chose and what the page itself shows
 * replace the server's words; only what the owner cannot know (the hosts admitted, the other
 * items on the account, the chain rows a change appends) is taken from the server, checked
 * against the page's view where it can be, and shown on the card. */
export async function expectedPreview(ch: CFItemChange, p: CFItemPreview, item: CFItemView | undefined, ex: ItemExpect): Promise<CFItemPreview> {
  const q: CFItemPreview = { ...p, action: ch.action };
  const conf = ch.config ? normalConfig(ch.config) : null;
  const view = ex.view;
  const needView = () => {
    if (!view) throw Error("The page has not loaded the items: reload");
    return view;
  };
  const same = (a: string[], b: string[]) => canonicalJSON(a) === canonicalJSON(b);
  switch (ch.action) {
    case "setup": {
      if (!ex.path || !conf || !ch.org_id || !ch.name || !ch.service || !ch.title) throw Error("The change is incomplete");
      const [, svc, name] = ex.path.split("/");
      if (svc !== ch.service || name !== ch.name) throw Error("The change does not match its path");
      Object.assign(q, { set_id: ch.set_id, path: ex.path, org_id: ch.org_id, service_id: ch.service_title ? await newServiceId(ch.set_id) : (ex.serviceId ?? ""), new_service: !!ch.service_title, service_title: ch.service_title ?? "", title: ch.title, token_revision: 1, new: conf, config_sha256: await sha256hex(canonicalJSON(conf)), auto: [...(ch.auto ?? [])].sort() });
      if (!q.service_id) throw Error("The service is unknown");
      // The other items on the account, from the page's own view (signed as shared_with).
      q.shared_with = sharedWithOf(needView(), conf.account_id, "");
      // The hosts admitted are the broker's to know; the card shows exactly the signed list,
      // and there is none without a scope approved without a tap.
      if (!q.auto.length && p.hosts.length) throw Error("The server listed hosts for scopes that need a tap");
      break;
    }
    case "confirm": {
      const want = [...new Set([ch.set_id, ...(ch.set_ids ?? [])].filter(Boolean))].sort();
      if (p.items.map((x) => x.set_id).sort().join() !== want.join()) throw Error("The server described other items than the ones you chose");
      // Each item as the page shows it; a rails hold appends a row with the personal item's
      // guard rails, whose hash the page computes itself (cfItemConfirmDerive).
      const v = needView();
      const items: CFItemRef[] = [];
      for (const set of want) {
        const x = v.items.find((i) => i.set_id === set);
        if (!x?.config || !confirmableIn(v, x)) throw Error("An item chosen cannot be confirmed: reload");
        const ref: CFItemRef = { set_id: x.set_id, path: x.path, chain_n: x.chain_n, chain_sha256: x.chain_sha256, config_sha256: "", reason: x.held };
        if (x.held_kind === "rails") {
          if (!ex.personal || ex.personal.account_id !== x.config.account_id) throw Error("The page does not know the account's guard rails: reload");
          ref.config_sha256 = await sha256hex(canonicalJSON(withRails(x.config, railsOf(ex.personal))));
        }
        if (!ref.reason) delete ref.reason;
        items.push(ref);
      }
      if (canonicalJSON(p.items) !== canonicalJSON(items)) throw Error("The server described the items to confirm otherwise than this page shows them: reload");
      q.items = items;
      break;
    }
    default: {
      if (!item || ch.set_id !== item.set_id) throw Error("The change names no item");
      Object.assign(q, { set_id: item.set_id, path: item.path, org_id: item.org_id, service_id: item.service_id });
      if (ch.action === "configure" || ch.action === "remove") Object.assign(q, { chain_n: item.chain_n, chain_sha256: item.chain_sha256, old: item.config });
      if (ch.action === "configure") {
        if (!conf) throw Error("The change is incomplete");
        Object.assign(q, { new: conf, config_sha256: await sha256hex(canonicalJSON(conf)) });
        const v = needView();
        q.shared_with = sharedWithOf(v, conf.account_id, item.set_id);
        // Whether the guard rails change is the owner's own edit; when they do, every other item
        // on the account (as the page shows them) gets a row with the new rails.
        const shared: CFItemRef[] = [];
        if (item.config && !sameRails(conf, item.config))
          for (const y of v.items.filter((i) => i.set_id !== item.set_id && i.config?.account_id === conf.account_id).sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)))
            shared.push({ set_id: y.set_id, path: y.path, chain_n: y.chain_n, chain_sha256: y.chain_sha256, config_sha256: await sha256hex(canonicalJSON(withRails(y.config!, railsOf(conf)))) });
        if (canonicalJSON(p.shared) !== canonicalJSON(shared)) throw Error("The server listed other items whose guard rails change than this page shows: reload");
        q.shared = shared;
      }
      if (ch.action === "token-replace") q.token_revision = item.token_revision + 1;
      if (ch.action === "lookup") q.token_revision = item.token_revision;
    }
  }
  const ends = expectedItemEnds(ch, q);
  if (ends !== undefined) q.ends = ends;
  return q;
}

/** The fields of a preview the owner chose or the page shows; any difference is refused. */
const CHOSEN: (keyof CFItemPreview)[] = ["set_id", "path", "org_id", "service_id", "new_service", "service_title", "title", "chain_n", "chain_sha256", "config_sha256", "token_revision", "old", "new", "auto", "shared_with", "ends"];

/** One item change: preview (checked against what the owner chose and what the page shows),
 * challenge (the text built from those, checked byte for byte before the tap), finish. */
export async function itemChange(api: Api, v: SealView, item: CFItemView | undefined, ch: CFItemChange, pasted: ItemPasted | undefined, rp: string, ex: ItemExpect = {}) {
  if (!api.cloudflareItemsPost) throw Error("This page cannot change Cloudflare items");
  const p = await api.cloudflareItemsPost<CFItemPreview>("preview", ch);
  if (!p || p.action !== ch.action) throw Error("Invalid preview from the server");
  if (ch.config && !sameConfig(p.new ?? undefined, normalConfig(ch.config))) throw Error("The server described another configuration than the one you edited");
  if (item && (ch.action === "configure" || ch.action === "remove") && !sameConfig(p.old ?? undefined, item.config ?? undefined)) throw Error("The server described another current configuration: reload");
  const q = await expectedPreview(ch, p, item, ex);
  if (ch.action !== "lookup" && p.ends !== q.ends) throw Error("The server described other consequences than this page expects");
  for (const k of CHOSEN) {
    if (ch.action === "confirm" || (ch.action === "lookup" && k === "ends")) break;
    if (k === "shared_with" && ch.action !== "setup" && ch.action !== "configure") continue;
    if (canonicalJSON(p[k] ?? null) !== canonicalJSON(q[k] ?? null) && !(k === "old" || k === "new" ? sameConfig(p[k] ?? undefined, q[k] ?? undefined) : false)) throw Error(`The server described another ${String(k).replace(/_/g, " ")} than this page expects`);
  }
  const body: CFItemChange = { ...ch, config: (ch.action === "setup" || ch.action === "configure") && q.new ? q.new : undefined };
  const b = await api.cloudflareItemsPost<{ canonical: string; challenge_id: string; public_key: unknown; open?: { descriptor: string } }>("challenge", body);
  const old = { token_id: item?.token?.token_id ?? "", digest: item?.token?.digest ?? "" };
  const tap = await checkTap(b, expectedItemText(v, ch, q, pasted, old), rp, { allowOpen: ch.action !== "token-replace" });
  let used = false;
  return {
    preview: q,
    opens: tap.lines,
    async tap(auth: Authenticator): Promise<CFItemApplied> {
      if (used) throw Error("Ceremony already used");
      used = true;
      const out = await api.cloudflareItemsPost!<CFItemApplied>("finish", { challenge_id: b.challenge_id, ...(await tap.sign(auth)) });
      if (!out?.ok || out.action !== ch.action) throw Error("The broker applied something else");
      return out;
    },
  };
}

// ---- the page's helpers ----

/** Seal the pasted token to a fresh broker key for the item (or the new item's ID) and ask
 * Cloudflare about it through the broker, which also applies the one-account rule. The
 * plaintext buffer is zeroed after sealing. */
export async function cfItemCheck(api: Api, v: SealView, setId: string, token: string): Promise<ItemPasted> {
  const t = token.trim();
  if (!t) throw Error("Paste the token");
  if (/\s/.test(t)) throw Error("A token is one word: no spaces or line breaks");
  if (!/^[0-9a-f]{32}$/.test(setId)) throw Error("Invalid set ID");
  if (!api.cloudflareItemsPost) throw Error("This page cannot check Cloudflare tokens");
  const { sent, recipient } = await upload(api, v, "cf-proxy", setId, new TextEncoder().encode(JSON.stringify({ token: t })));
  const c = await api.cloudflareItemsPost<CFTokenCheck>("token/check", { set_id: setId, ...sent });
  if (!c || typeof c.digest !== "string" || !Array.isArray(c.accounts) || !Array.isArray(c.dangerous)) throw Error("Invalid answer from the server");
  if (c.accounts.length !== 1) throw Error(`The token reaches ${c.accounts.length} Cloudflare accounts: an item is one account`);
  return { attempt_id: sent.attempt_id, recipient, check: c };
}

/** Cloudflare's prefilled token form for an item. An account-owned token (recommended) is made
 * under the account itself; a user token's link names the account instead of every account
 * (`accountId=*`), and leaves the zones for the owner to limit to that account. */
export function itemTokenURL(kind: "user" | "account", name: string, account = ""): string {
  const keys = PERMISSIONS.filter((p) => p.key).map((p) => ({ key: p.key, type: p.type }));
  const q = "permissionGroupKeys=" + encodeURIComponent(JSON.stringify(keys));
  const n = "&name=" + encodeURIComponent(name);
  const acct = /^[0-9a-f]{32}$/.test(account) ? account : "";
  if (kind === "account") return `https://dash.cloudflare.com/?to=/${acct || ":account"}/api-tokens&${q}${n}`;
  return `https://dash.cloudflare.com/profile/api-tokens?${q}&accountId=${acct || "*"}${acct ? "" : "&zoneId=all"}${n}`;
}

/** The guard rails: one setting of the account, shared by every item on it (design item 2). */
export interface CFRails {
  protected_access_hostnames: string[];
  protected_dns_names: string[];
  traefik_origin: string;
  traefik_plain_origins: string[];
  email_forward_allow: string[];
}
export const railsOf = (c: CFWebConfig): CFRails => ({ protected_access_hostnames: [...c.protected_access_hostnames], protected_dns_names: [...c.protected_dns_names], traefik_origin: c.traefik_origin, traefik_plain_origins: [...c.traefik_plain_origins], email_forward_allow: [...c.email_forward_allow] });
export const sameRails = (a: CFWebConfig, b: CFWebConfig) => canonicalJSON(railsOf(normalConfig(a))) === canonicalJSON(railsOf(normalConfig(b)));
export const withRails = (c: CFWebConfig, r: CFRails): CFWebConfig => normalConfig({ ...c, ...railsOf({ ...c, ...r }) });

/** Where an account's guard rails come from: the personal item's configuration when it is on
 * the account (read-only everywhere else), else the items already on it. null: a new account. */
export function accountRails(view: CFItemsView, personal: CFWebView | null | undefined, account: string, except = ""): { rails: CFRails; from: string[]; personal: boolean } | null {
  if (account && view.personal_account === account && personal?.config) return { rails: railsOf(personal.config), from: [view.personal_path], personal: true };
  const on = view.items.filter((x) => x.account_id === account && x.set_id !== except && x.config);
  return on.length ? { rails: railsOf(on[0]!.config!), from: on.map((x) => x.path), personal: false } : null;
}

/** The accounts aqmas already knows (to prefill Cloudflare's links), with the items on each. */
export function knownAccounts(view: CFItemsView): { id: string; name: string; paths: string[] }[] {
  const out = new Map<string, { id: string; name: string; paths: string[] }>();
  if (view.personal_account) out.set(view.personal_account, { id: view.personal_account, name: "", paths: [view.personal_path] });
  for (const x of view.items) {
    const a = out.get(x.account_id) ?? { id: x.account_id, name: "", paths: [] };
    a.name ||= x.account_name;
    a.paths.push(x.path);
    out.set(x.account_id, a);
  }
  return [...out.values()].sort((a, b) => (a.name || a.id).localeCompare(b.name || b.id));
}

/** The organisation a path is in, by title where the view knows it. */
export function orgTitleOf(view: CFItemsView, path: string): string {
  const slug = path.split("/")[0] ?? "";
  return view.organisations.find((o) => o.slug === slug)?.title ?? slug;
}

/** What the Vault's search finds an item by besides its title and path: the account's name
 * and ID, and the names of the zones, tunnels and D1 databases agents may name. */
export function itemWords(account: string, accountName: string, c: CFWebConfig | null | undefined): string[] {
  return [accountName, account, ...(c ? [...c.zones, ...c.tunnels, ...c.d1_databases].map((o) => o.name) : [])].filter(Boolean);
}

/** A held item that one tap can confirm, as the broker accepts it (cfItemConfirmDerive): an
 * anchor hold (the anchor moves), or a rails hold on the personal item's account (it takes the
 * personal item's rails), and only with a configuration. A chain that does not verify, a
 * token hold or rails the account's items disagree about cannot be confirmed. */
export const confirmableIn = (view: CFItemsView, x: CFItemView) => !!x.config && (x.held_kind === "anchor" || (x.held_kind === "rails" && !!view.personal_account && view.personal_account === x.config.account_id));

/** One line per field that differs between two configurations, for the review card. */
export function configChanges(old: CFWebConfig | null, next: CFWebConfig | null): { label: string; old: string; next: string }[] {
  const names = (xs: CFNamed[]) => xs.map((o) => `${o.name} (${o.id})`).join(", ");
  const list = (xs: string[]) => xs.join(", ");
  const scopes = (c: CFWebConfig) => Object.entries(c.scopes).map(([n, o]) => `${n}: ${[o.disabled && "off", o.no_auto_approve && "no auto", o.no_standing && "no approve-similar", o.max_ttl_seconds && `≤ ${o.max_ttl_seconds / 60} min`, o.extra_deny.length && `deny ${o.extra_deny.join(" ")}`].filter(Boolean).join(", ")}`).join("; ");
  const fields: [string, (c: CFWebConfig) => string][] = [
    ["Account", (c) => c.account_id],
    ["Zones", (c) => names(c.zones)],
    ["Tunnels", (c) => names(c.tunnels)],
    ["D1 databases", (c) => names(c.d1_databases)],
    ["Worker and Pages bindings", (c) => c.worker_bindings.map((b) => `${b.script ? "worker " + b.script : "pages " + b.pages_project}: ${b.allow.join(" ")}`).join("; ")],
    ["Protected Access hostnames", (c) => list(c.protected_access_hostnames)],
    ["Protected DNS names", (c) => list(c.protected_dns_names)],
    ["Reverse-proxy origin", (c) => c.traefik_origin],
    ["Plain origins", (c) => list(c.traefik_plain_origins)],
    ["Email forwarding allowed to", (c) => list(c.email_forward_allow)],
    ["Scope limits", scopes],
  ];
  const out: { label: string; old: string; next: string }[] = [];
  for (const [label, f] of fields) {
    const a = old ? f(old) : "", b = next ? f(next) : "";
    if (a !== b) out.push({ label, old: a, next: b });
  }
  return out;
}

/** What a change ends, in the words the card shows above the tap. */
export function itemEndsWords(p: CFItemPreview): string {
  const c = p.counts;
  const n = (k: number, one: string) => `${k} ${one}${k === 1 ? "" : "s"}`;
  if (p.action === "setup" || p.action === "token-replace" || p.action === "lookup") return p.ends ? "Ends " + p.ends : "";
  return `Ends ${p.ends}. Now: ${n(c.grants, "grant")}, ${n(c.standing, "rule")}, ${n(c.requests, "pending request")}, ${n(c.windows, "open window")}.`;
}
