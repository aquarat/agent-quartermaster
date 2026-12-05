// Cloudflare items outside the personal organisation (decision 261205-093808-01, docs/API.md
// 5.9): the wire types of /api/ui/cloudflare/items and the text the page expects before a tap
// (the broker's cfItemTextFields; web/test/fixtures/cf-item-vectors.json is shared with
// internal/server/cfitems_vector_test.go). The pages that draw items come in a later step.
import type { Api } from "./api";
import type { CFDiscovery, CFEndCounts, CFNamed, CFStoredToken, CFTokenCheck, CFTokenFacts, CFWebConfig } from "./cfweb";
import { normalConfig, sameConfig } from "./cfweb";
import { checkTap } from "./review";
import type { SealView } from "./sealPanel";
import { canonicalJSON } from "./vault";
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
  scopes: unknown[];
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

/** One item change: preview (checked against what the owner chose), challenge (the text checked
 * against the preview before the tap), finish. */
export async function itemChange(api: Api, v: SealView, item: CFItemView | undefined, ch: CFItemChange, pasted: ItemPasted | undefined, rp: string) {
  if (!api.cloudflareItemsPost) throw Error("This page cannot change Cloudflare items");
  const p = await api.cloudflareItemsPost<CFItemPreview>("preview", ch);
  if (!p || p.action !== ch.action) throw Error("Invalid preview from the server");
  if (ch.config && !sameConfig(p.new ?? undefined, normalConfig(ch.config))) throw Error("The server described another configuration than the one you edited");
  if (item && ch.action !== "confirm" && (p.set_id !== item.set_id || p.path !== item.path)) throw Error("The server described another item");
  if (item && (ch.action === "configure" || ch.action === "remove") && !sameConfig(p.old ?? undefined, item.config ?? undefined)) throw Error("The server described another current configuration: reload");
  if (p.ends !== expectedItemEnds(ch, p) && ch.action !== "lookup") throw Error("The server described other consequences than this page expects");
  const body: CFItemChange = { ...ch, config: (ch.action === "setup" || ch.action === "configure") && p.new ? p.new : undefined };
  const b = await api.cloudflareItemsPost<{ canonical: string; challenge_id: string; public_key: unknown; open?: { descriptor: string } }>("challenge", body);
  const old = { token_id: item?.token?.token_id ?? "", digest: item?.token?.digest ?? "" };
  const tap = await checkTap(b, expectedItemText(v, ch, p, pasted, old), rp, { allowOpen: ch.action !== "token-replace" });
  let used = false;
  return {
    preview: p,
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
