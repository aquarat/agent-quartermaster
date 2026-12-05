// One approval card for every kind of request (decision 261202-003000-01-env-groups,
// "Consistent approval cards"). Every card the owner decides from is built here, so they
// read alike: the same top line (kind badge, high-risk badge, the host and its address, the
// Ref, the countdown), the "what" sentence in the same place, the same details block, the
// host's reason in the same unverified box, controls (duration, "don't ask again", ticks)
// just above the same button row (Deny… first, the approval last). A high-risk card is red
// and says so in words, never colour alone.

import { h, type Child } from "./dom";
import { visibleText as vt } from "./format";
import { describedContext } from "./describe";

export interface CardSpec {
  /** The kind badge: what is asked for ("SSH", "Env sets", "GitHub request", …). */
  kind: string;
  /** High risk: the badge's words. The card is marked red (class `high`). */
  high?: string;
  /** More badges after the kind (a risk element, a status). */
  badges?: Child[];
  /** The requesting host and its address, as the broker recorded them. */
  host?: string;
  address?: string;
  /** The Ref the CLI printed (six characters). */
  ref?: string;
  /** A countdown element: "Expires in …". */
  expires?: Child;
  /** Extra classes (the card's own, e.g. `cloudflare`, `github-card`). */
  className?: string;
  attrs?: Record<`data-${string}` | `aria-${string}`, string>;
  /** Above the top line: the organisation › service › item heading, a red band. */
  above?: Child[];
  /** The "what" sentence: an element with class `target`, or content for an h3.target. */
  what: Child;
  /** Warnings and notes, right under the what. */
  warnings?: Child[];
  /** The details block: dt/dd pairs (see fact). */
  facts?: Child[];
  /** What follows the details: lists, digests, token boxes. */
  more?: Child[];
  /** The item the card is about: its description (if any) is shown as unsigned context,
   * just above the host's reason. */
  setId?: string;
  /** The host's own words: reasonBox or agentSays. */
  reason?: Child;
  /** Duration, "don't ask again", ticks: just above the buttons. */
  controls?: Child[];
  /** The button row (Deny… first, the approval last); empty when a step of its own (in
   * `after`) holds the buttons. */
  actions: Child[];
  /** After the buttons: the confirmation slot, a status line. */
  after?: Child[];
}

/** One details row. */
export function fact(label: string, ...value: Child[]): Child[] {
  return [h("dt", null, label), h("dd", null, ...value)];
}

/** The host's own words: written by the requester, never checked. */
export function reasonBox(reason: string, meta: Child[] = []): HTMLElement {
  return h(
    "div",
    { class: "agent", role: "group", "aria-label": "Agent says (unverified, written by the requester)" },
    h("p", { class: "agent-label" }, "Agent says", h("span", { class: "muted" }, ", unverified")),
    reason ? h("p", { class: "reason", dir: "auto" }, vt(reason)) : h("p", { class: "reason muted" }, "(no reason given)"),
    meta.length ? h("dl", { class: "agent-meta" }, meta) : null,
  );
}

/** The top line every card starts with. */
export function cardTop(c: Pick<CardSpec, "kind" | "high" | "badges" | "host" | "address" | "ref" | "expires">): HTMLElement {
  return h(
    "div",
    { class: "card-top" },
    h("span", { class: "kind" }, vt(c.kind)),
    c.high ? h("span", { class: "risk" }, vt(c.high)) : null,
    c.badges ?? null,
    c.host !== undefined ? h("span", { class: "card-from" }, h("bdi", { class: "host-name" }, vt(c.host)), c.address ? [" ", h("span", { class: "addr" }, vt(c.address))] : null) : null,
    c.ref ? h("span", { class: "card-ref muted" }, "Ref ", h("span", { class: "mono" }, vt(c.ref))) : null,
    c.expires ? h("span", { class: "expires" }, "Expires in ", c.expires) : null,
  );
}

export function approvalCard(c: CardSpec): HTMLElement {
  const what = c.what instanceof HTMLElement && c.what.classList.contains("target") ? c.what : h("h3", { class: "target" }, c.what);
  const el = h(
    "article",
    { class: `card request${c.high ? " high" : ""}${c.className ? " " + c.className : ""}` },
    c.above ?? null,
    cardTop(c),
    what,
    c.warnings ?? null,
    c.facts?.length ? h("dl", { class: "facts" }, c.facts) : null,
    c.more ?? null,
    describedContext(c.setId),
    c.reason ?? null,
    c.controls?.length ? h("div", { class: "card-controls" }, c.controls) : null,
    c.actions.length ? h("div", { class: "actions" }, c.actions) : null,
    c.after ?? null,
  );
  for (const [k, v] of Object.entries(c.attrs ?? {})) el.setAttribute(k, v);
  return el;
}
