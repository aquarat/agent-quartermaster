// Descriptions on Vault items (docs/API.md "Descriptions on Vault items"; decision
// 261205-093808-01 items 10 and 11). A description says what an item is for: a text, at most
// one link and a few labelled facts. It decides nothing in the broker. Owners write it with
// one passkey tap over a v3 Vault text (`describe`); hosts propose one and the owner accepts
// (`describe-accept`, possibly edited) or discards (`describe-discard`).
//
// The checks mirror internal/describe (the same problem strings); test/vectors/describe.json
// keeps the two in step. Everything shown from a description is text the owner, a host or an
// agent wrote: callers put it through visibleText and inside <bdi>, like every free text.
import { type Api } from "./api";
import { h, type Child } from "./dom";
import { visibleText as vt } from "./format";
import { type SealView } from "./sealPanel";
import { canonicalJSON, review } from "./vault";
import { type Authenticator } from "./webauthn";

export const MAX_TEXT = 1000;
export const MAX_URL = 300;
export const MAX_FACTS = 12;
export const MAX_LABEL = 40;
export const MAX_VALUE = 200;

export interface Fact {
  label: string;
  value: string;
}
export interface Description {
  text: string;
  url: string;
  facts: Fact[];
}
/** A description as the owner sees it: revision 0 = never described; `host` "" = the owner
 * wrote it, else the host whose proposal the owner accepted (`edited`: changed first). */
export interface ItemDescription extends Description {
  revision: number;
  host: string;
  edited: boolean;
  accepted_at: number;
}
export type DescribeKind = "env-set" | "secret" | "signer" | "ssh-key" | "github" | "ssh-target" | "cloudflare-proxy" | "cloudflare-mint";
/** One live item of `state.descriptions`: the target fields the signed text carries. */
export interface DescribeItem {
  org_id: string;
  org_slug: string;
  org_title: string;
  service_id: string;
  service_slug: string;
  service_title: string;
  set_id: string;
  set_slug: string;
  set_title: string;
  kind: DescribeKind | string;
  revision: number;
  path: string;
  description: ItemDescription | null;
}
/** A pending proposal as the owner sees it. */
export interface DescribeProposal {
  id: string;
  ref: string;
  path: string;
  title: string;
  kind: string;
  host: string;
  address: string;
  reason: string;
  proposed: Description;
  base_revision: number;
  status: string;
  end_note: string;
  created_at: number;
  expires_at: number;
  result_revision: number;
  edited: boolean;
  org_id: string;
  org_title: string;
  set_id: string;
  enrollment: string;
  old: Description;
  old_revision: number;
  /** The parts the host sent (absent ones keep the current); `proposed` is the result. */
  sent?: { text?: string; url?: string; facts?: Fact[] };
  /** Why `proposed` fails today's rules (a stored part written before them), or "". */
  problem?: string;
}

export const EMPTY: Description = { text: "", url: "", facts: [] };

/** Exactly the three parts, facts copied (what a signed text carries). */
export function normal(d: Partial<Description> | null | undefined): Description {
  return { text: d?.text ?? "", url: d?.url ?? "", facts: (d?.facts ?? []).map((f) => ({ label: f.label, value: f.value })) };
}
export function isEmpty(d: Description): boolean {
  return d.text === "" && d.url === "" && d.facts.length === 0;
}
export function sameDescription(a: Description, b: Description): boolean {
  return a.text === b.text && a.url === b.url && a.facts.length === b.facts.length && a.facts.every((f, i) => f.label === b.facts[i]!.label && f.value === b.facts[i]!.value);
}

// ---- the checks (internal/describe) ----

function badChar(cp: number, allowNewline: boolean): boolean {
  return (cp < 0x20 && !(allowNewline && cp === 0x0a)) || cp === 0x7f || (cp >= 0x80 && cp < 0xa0) || cp === 0x2028 || cp === 0x2029 || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
}
/** Valid UTF-16 (no lone surrogate: Go's ValidString of its UTF-8) and no refused character. */
function clean(s: string, allowNewline: boolean): boolean {
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xd800 && cp <= 0xdfff) return false;
    if (badChar(cp, allowNewline)) return false;
  }
  return true;
}
const padded = (s: string) => s !== "" && (s[0] === " " || s[0] === "\n" || s[s.length - 1] === " " || s[s.length - 1] === "\n");
const chars = (s: string) => [...s].length;

export const TEXT_PROBLEM = "text: plain text (line breaks allowed), no control or direction characters, no space or blank line at either end";
export const LINK_PROBLEM = "link: one http:// or https:// address of at most 300 characters, without spaces or a password";

/** The one rule for a link (internal/describe LinkRE, the same expression): lower-case http
 * or https, a DNS name, dotted IPv4 or bracketed IPv6 host (no "%", no user), an optional
 * port, then ASCII URI characters with every "%" a two-digit hex escape. */
export const LINK_RE = /^https?:\/\/(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?(?:\/(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})*)*(?:\?(?:[A-Za-z0-9._~!$&'()*+,;=:@\/?-]|%[0-9A-Fa-f]{2})*)?(?:#(?:[A-Za-z0-9._~!$&'()*+,;=:@\/?-]|%[0-9A-Fa-f]{2})*)?$/;

/** Why a link is refused (null = fine): at most 300 characters matching LINK_RE, a given
 * port 1 to 65535. */
export function linkProblem(link: string): string | null {
  if (link === "") return null;
  const m = LINK_RE.exec(link);
  if (link.length > MAX_URL || !m) return LINK_PROBLEM;
  if (m[1] !== undefined) {
    const port = Number(m[1]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return LINK_PROBLEM;
  }
  return null;
}

/** Why a description is refused, in the broker's words (null = fine). */
export function descriptionProblem(d: Description): string | null {
  if (!clean(d.text, true) || padded(d.text)) return TEXT_PROBLEM;
  if (chars(d.text) > MAX_TEXT) return "text: at most 1000 characters";
  const l = linkProblem(d.url);
  if (l) return l;
  if (d.facts.length > MAX_FACTS) return "facts: at most 12";
  const seen = new Set<string>();
  for (const f of d.facts) {
    if (f.label === "" || chars(f.label) > MAX_LABEL || !clean(f.label, false) || padded(f.label) || f.label.includes("=")) return 'fact label: 1 to 40 characters on one line, without "=" or a space at either end';
    if (f.value === "" || chars(f.value) > MAX_VALUE || !clean(f.value, false) || padded(f.value)) return "fact value: 1 to 200 characters on one line, without a space at either end";
    if (seen.has(f.label)) return "facts: each label at most once";
    seen.add(f.label);
  }
  return null;
}

/** Labels the page suggests for a kind (free text: any label is fine). */
export function suggestedLabels(kind: string): string[] {
  if (kind.startsWith("cloudflare")) return ["Cloudflare login", "Used for"];
  if (kind === "env-set" || kind === "secret") return ["Environment", "Owner"];
  if (kind === "ssh-key") return ["Where the public key is installed"];
  if (kind === "ssh-target") return ["Used for", "Owner"];
  if (kind === "github") return ["Used for"];
  return ["Used for"];
}

// ---- signed metadata (docs/API.md, Vault actions `describe`, `describe-accept`, `describe-discard`) ----

export type Target = Pick<DescribeItem, "org_id" | "org_slug" | "org_title" | "service_id" | "service_slug" | "service_title" | "set_id" | "set_slug" | "set_title" | "kind" | "revision">;
export function targetOf(i: Target): Target {
  return { org_id: i.org_id, org_slug: i.org_slug, org_title: i.org_title, service_id: i.service_id, service_slug: i.service_slug, service_title: i.service_title, set_id: i.set_id, set_slug: i.set_slug, set_title: i.set_title, kind: i.kind, revision: i.revision };
}
export interface MetadataInput {
  action: "describe" | "describe-accept" | "describe-discard";
  target: Target;
  path: string;
  old: Description;
  old_revision: number;
  new?: Description;
  proposed?: Description;
  host?: string;
  enrollment?: string;
  address?: string;
}
/** The metadata object a describe action signs (before canonicalJSON). */
export function describeMetadataObject(m: MetadataInput): Record<string, unknown> {
  const base: Record<string, unknown> = { ...targetOf(m.target), path: m.path, old: normal(m.old), old_revision: m.old_revision };
  if (m.action === "describe") return { ...base, new: normal(m.new), result_revision: m.old_revision + 1 };
  const from = { host: m.host ?? "", enrollment: m.enrollment ?? "", address: m.address ?? "", proposed: normal(m.proposed) };
  if (m.action === "describe-discard") return { ...base, ...from };
  return { ...base, ...from, new: normal(m.new), edited: !sameDescription(normal(m.new), normal(m.proposed)), result_revision: m.old_revision + 1 };
}
/** The exact metadata string a describe action signs. */
export function describeMetadata(m: MetadataInput): string {
  return canonicalJSON(describeMetadataObject(m));
}

/** The item a proposal is about, from `state.descriptions` (its target fields). */
export function itemOf(items: DescribeItem[] | undefined, setId: string): DescribeItem | undefined {
  return items?.find((i) => i.set_id === setId);
}

// ---- ceremonies ----

/** The owner's own edit: one tap, no bucket opened, nothing ends but other proposals. */
export async function vaultDescribe(api: Api, v: SealView, item: DescribeItem, next: Description, rp: string) {
  const d = normal(next);
  const p = descriptionProblem(d);
  if (p) throw Error(p);
  const old = normal(item.description);
  const oldRev = item.description?.revision ?? 0;
  if (sameDescription(old, d)) throw Error("The description is unchanged");
  const r = await review(api, v, "describe", item.set_id, { description_revision: oldRev, ...d }, () => JSON.parse(describeMetadata({ action: "describe", target: item, path: item.path, old, old_revision: oldRev, new: d })), rp);
  return {
    detail: isEmpty(d) ? `Remove the description of ${item.path}` : `Describe ${item.path} (revision ${oldRev + 1})`,
    tap: (auth: Authenticator) => r.finish<{ ok: boolean; revision?: number }>(auth),
  };
}

function proposalTarget(items: DescribeItem[] | undefined, p: DescribeProposal): DescribeItem {
  const it = itemOf(items, p.set_id);
  if (!it || it.path !== p.path || it.org_id !== p.org_id) throw Error("This page does not know that item; reload");
  return it;
}

/** Accept a proposal, as proposed or as the owner edited it: the text signed is `accepted`. */
export async function vaultDescribeAccept(api: Api, v: SealView, items: DescribeItem[] | undefined, p: DescribeProposal, accepted: Description, rp: string) {
  const d = normal(accepted);
  const prob = descriptionProblem(d);
  if (prob) throw Error(prob);
  const it = proposalTarget(items, p);
  const meta = { action: "describe-accept" as const, target: it, path: p.path, old: p.old, old_revision: p.old_revision, proposed: p.proposed, new: d, host: p.host, enrollment: p.enrollment, address: p.address };
  const r = await review(api, v, "describe-accept", p.id, { ...d }, () => JSON.parse(describeMetadata(meta)), rp);
  const edited = !sameDescription(d, normal(p.proposed));
  return {
    canonical: r.canonical,
    detail: `${edited ? "Accept, as you edited it," : "Accept"} the description ${p.host} proposed for ${p.path}`,
    tap: (auth: Authenticator) => r.finish<{ ok: boolean; revision?: number }>(auth),
  };
}

export async function vaultDescribeDiscard(api: Api, v: SealView, items: DescribeItem[] | undefined, p: DescribeProposal, rp: string) {
  const it = proposalTarget(items, p);
  const r = await review(api, v, "describe-discard", p.id, {}, () => JSON.parse(describeMetadata({ action: "describe-discard", target: it, path: p.path, old: p.old, old_revision: p.old_revision, proposed: p.proposed, host: p.host, enrollment: p.enrollment, address: p.address })), rp);
  return { detail: `Discard the description ${p.host} proposed for ${p.path}`, tap: (auth: Authenticator, note?: string) => r.finish<unknown>(auth, note) };
}

/** The batch item for an unedited accept: the expected v3 vault object (checkReviewText). */
export function batchExpectation(items: DescribeItem[] | undefined, p: DescribeProposal, v: SealView): Record<string, unknown> {
  const it = proposalTarget(items, p);
  return { v: 3, object: "vault", action: "describe-accept", id: p.id, installation: v.installation, epoch: v.epoch, metadata: describeMetadata({ action: "describe-accept", target: it, path: p.path, old: p.old, old_revision: p.old_revision, proposed: p.proposed, new: p.proposed, host: p.host, enrollment: p.enrollment, address: p.address }) };
}

// ---- words and drawing ----

function dayMonth(ms: number, now = Date.now()): string {
  const d = new Date(ms);
  if (!Number.isFinite(d.getTime())) return "?";
  return d.toLocaleDateString("en-GB", d.getFullYear() === new Date(now).getFullYear() ? { day: "numeric", month: "short" } : { day: "numeric", month: "short", year: "numeric" });
}
/** Who wrote it: "you", "build-1, accepted by you on 5 Dec", "build-1, edited and accepted by you". */
export function writtenBy(d: Pick<ItemDescription, "host" | "edited" | "accepted_at">, now = Date.now()): string {
  if (!d.host) return "you";
  if (d.edited) return `${d.host}, edited and accepted by you`;
  return `${d.host}, accepted by you on ${dayMonth(d.accepted_at, now)}`;
}

/** Text with its line breaks kept (each line its own text node; no HTML). */
export function lines(text: string): Child[] {
  const out: Child[] = [];
  text.split("\n").forEach((l, i) => {
    if (i) out.push(h("br"));
    out.push(vt(l));
  });
  return out;
}

/** The parts as a block. `link`: a real link (the item page) or text (cards). */
export function descriptionBody(d: Description, link: boolean): HTMLElement {
  let url: Child = null;
  if (d.url) {
    if (link && /^https?:\/\//.test(d.url) && !linkProblem(d.url)) {
      const a = h("a", { class: "describe-link" }, vt(d.url));
      a.href = d.url;
      a.rel = "noopener noreferrer";
      a.target = "_blank";
      url = a;
    } else url = h("span", { class: "mono describe-link-text" }, vt(d.url));
  }
  return h(
    "div",
    { class: "describe-body" },
    d.text ? h("p", { class: "describe-text", dir: "auto" }, h("bdi", null, ...lines(d.text))) : null,
    url ? h("p", { class: "describe-url" }, "Link: ", h("bdi", null, url)) : null,
    d.facts.length ? h("dl", { class: "facts describe-facts" }, d.facts.map((f) => [h("dt", null, h("bdi", null, vt(f.label))), h("dd", null, h("bdi", null, vt(f.value)))])) : null,
  );
}

// ---- unsigned context on approval cards ----

const known = new Map<string, DescribeItem>();
/** The Vault state's descriptions, for the cards (called whenever the state is loaded). */
export function setDescriptions(items: DescribeItem[] | undefined): void {
  known.clear();
  for (const i of items ?? []) known.set(i.set_id, i);
}
/** A key that changes when any description changes (cards redraw then). */
export function descriptionsKey(items: DescribeItem[] | undefined): string {
  return JSON.stringify((items ?? []).filter((i) => i.description).map((i) => [i.set_id, i.description!.revision]));
}
/** The item's description as unsigned context for a card, or null when it has none. */
export function describedContext(setId: string | undefined | null): HTMLElement | null {
  if (!setId) return null;
  const d = known.get(setId)?.description;
  if (!d || isEmpty(normal(d))) return null;
  return h(
    "div",
    { class: "describe-context", role: "group", "aria-label": "About this item (context, not part of what you approve)" },
    h("p", { class: "agent-label" }, "About this item", h("span", { class: "muted" }, ", context only, not signed · written by ", h("bdi", null, vt(writtenBy(d))))),
    descriptionBody(normal(d), false),
  );
}
