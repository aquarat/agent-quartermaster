// Descriptions on the page: the item's Description card (Vault) with its "Description…" form,
// and the proposal cards on Approvals (docs/API.md "Descriptions"). Logic and the canonical
// checks are in describe.ts; every tap goes through the same ceremony as the other Vault
// forms. Everything a description holds was written by a person or an agent: it goes in as
// text nodes through visibleText, inside <bdi>, and a link is a real link on the item page only.
import { readyCeremony } from "./readyCard";
import { approvalCard, reasonBox } from "./card";
import {
  type Description,
  type DescribeItem,
  type DescribeProposal,
  EMPTY,
  MAX_FACTS,
  descriptionBody,
  descriptionProblem,
  isEmpty,
  normal,
  sameDescription,
  suggestedLabels,
  vaultDescribe,
  vaultDescribeAccept,
  vaultDescribeDiscard,
  writtenBy,
} from "./describe";
import { type Child, h, replace } from "./dom";
import { countdown, visibleText as vt } from "./format";
import { type SealView } from "./sealPanel";
import { btn, ceremony, type VaultHost } from "./vaultPage";

const KIND_WORDS: Record<string, string> = {
  "env-set": "env set",
  secret: "secret",
  signer: "signing key",
  "ssh-key": "SSH key",
  github: "GitHub item",
  "ssh-target": "SSH target",
  "cloudflare-proxy": "Cloudflare item",
  "cloudflare-mint": "Cloudflare token item",
};
export const kindWord = (k: string) => KIND_WORDS[k] ?? k;

let formSeq = 0;
/** The edit form: text, link and facts. `value()` is what the owner typed (trimmed at the
 * ends, line breaks as LF); `problem()` is the broker's reason to refuse it, or null. */
export function descriptionForm(initial: Description, kind: string): { el: HTMLElement; value(): Description; problem(): string | null; changed(cb: () => void): void } {
  const id = `describe-${++formSeq}`;
  const listeners: (() => void)[] = [];
  const fire = () => listeners.forEach((f) => f());
  const text = h("textarea", { class: "text describe-text-input", id: `${id}-text`, maxlength: "1000", spellcheck: "true", placeholder: "What this item is for, where it came from, who to ask" });
  text.rows = 4;
  text.value = initial.text;
  const url = h("input", { type: "url", class: "text describe-url-input", id: `${id}-url`, maxlength: "300", autocomplete: "off", spellcheck: "false", placeholder: "https://example.com/where-it-was-made" });
  url.value = initial.url;
  const rows = h("div", { class: "describe-facts-rows" });
  const error = h("p", { class: "error describe-problem", role: "alert" });
  const facts: { label: HTMLInputElement; value: HTMLInputElement; row: HTMLElement }[] = [];
  const suggest = h("p", { class: "hint muted describe-suggest" });
  const add = btn("Add a fact", "small describe-add-fact", () => (addRow("", ""), fire()));
  const refreshSuggest = () => {
    const have = new Set(facts.map((f) => f.label.value.trim()));
    const left = suggestedLabels(kind).filter((l) => !have.has(l));
    add.disabled = facts.length >= MAX_FACTS;
    replace(suggest, left.length && facts.length < MAX_FACTS ? ["Suggested: ", ...left.map((l) => btn(l, "small describe-suggested", () => (addRow(l, ""), fire())))] : null);
  };
  const addRow = (l: string, v: string) => {
    const n = facts.length + 1;
    const label = h("input", { type: "text", class: "text describe-fact-label", maxlength: "40", autocomplete: "off", "aria-label": `Fact ${n} label`, placeholder: "Label" });
    const value = h("input", { type: "text", class: "text describe-fact-value", maxlength: "200", autocomplete: "off", "aria-label": `Fact ${n} value`, placeholder: "Value" });
    label.value = l;
    value.value = v;
    const f = { label, value, row: h("div", { class: "describe-fact-row" }) };
    const remove = btn("Remove", "small describe-remove-fact", () => {
      facts.splice(facts.indexOf(f), 1);
      f.row.remove();
      refreshSuggest();
      fire();
    });
    f.row.append(label, value, remove);
    for (const x of [label, value]) x.addEventListener("input", () => (refreshSuggest(), fire()));
    facts.push(f);
    rows.append(f.row);
    refreshSuggest();
  };
  for (const f of initial.facts) addRow(f.label, f.value);
  // Only what the broker itself refuses at the ends (a space or a line break) is trimmed, so
  // opening the form and accepting changes nothing the host wrote.
  const ends = (s: string) => s.replace(/^[ \n]+|[ \n]+$/g, "");
  const value = (): Description => ({
    text: ends(text.value.replace(/\r\n?/g, "\n")),
    url: ends(url.value),
    facts: facts.map((f) => ({ label: ends(f.label.value), value: ends(f.value.value) })).filter((f) => f.label !== "" || f.value !== ""),
  });
  const problem = () => descriptionProblem(value());
  for (const x of [text, url]) x.addEventListener("input", fire);
  listeners.push(() => (error.textContent = problem() ?? ""));
  refreshSuggest();
  const el = h(
    "div",
    { class: "describe-form" },
    h("div", { class: "field" }, h("label", { for: text.id }, "Text"), text, h("p", { class: "hint muted" }, "Plain text, up to 1000 characters; line breaks are kept.")),
    h("div", { class: "field" }, h("label", { for: url.id }, "Link"), url),
    h("div", { class: "field" }, h("p", { class: "describe-facts-label" }, "Facts"), rows, suggest, add),
    error,
  );
  return { el, value, problem, changed: (cb) => listeners.push(cb) };
}

/** The item page's Description card: what it says, who wrote it, and "Description…". */
export function descriptionCard(host: VaultHost, seal: SealView, item: DescribeItem): HTMLElement {
  const d = item.description;
  const card = h("article", { class: "card vault-describe", "data-describe-item": item.set_id });
  const slot = h("div", { class: "vault-slot" });
  const body = h("div", { class: "describe-current" });
  const shown = normal(d);
  if (!d || isEmpty(shown)) replace(body, h("p", { class: "muted describe-none" }, "No description. Say what this item is for, where it was made, who to ask: you, and agents that list this organisation, see it here."));
  else replace(body, descriptionBody(shown, true), h("p", { class: "hint muted describe-by" }, "Written by ", h("bdi", null, vt(writtenBy(d))), ` · revision ${d.revision}`));
  // A description stored before today's rules (a secret's old note or link): say what to fix.
  const stale = d && !isEmpty(shown) ? descriptionProblem(shown) : null;
  if (stale) body.append(h("p", { class: "warn describe-stale" }, "Stored before today's rules, so it must be changed before it can be saved again: ", vt(stale)));
  const open = btn("Description…", "small describe-open", () => {
    open.hidden = true;
    const form = descriptionForm(shown, item.kind);
    const save = btn("Review…", "approve describe-save", () => {
      const next = form.value();
      ceremony(
        slot,
        host.auth,
        isEmpty(next) ? "Remove with passkey" : "Save with passkey",
        "approve",
        () => vaultDescribe(host.api, seal, item, next, location.hostname),
        () => [h("p", null, isEmpty(next) ? "Remove the description of " : "Save this description for ", h("span", { class: "mono" }, vt(item.path)), ". It decides nothing: it is shown to you here and on this item's cards, and to the agents of hosts that may list this organisation, marked as untrusted text. Waiting proposals for this item end.")],
        () => host.changed(),
        undefined,
        editor,
      );
    });
    const sync = () => {
      const v = form.value();
      save.disabled = form.problem() !== null || sameDescription(v, shown);
    };
    form.changed(sync);
    sync();
    const editor = h("div", { class: "describe-edit" }, form.el, h("div", { class: "actions" }, btn("Cancel", "describe-cancel", () => (editor.remove(), replace(slot), (open.hidden = false))), save));
    card.insertBefore(editor, slot);
  });
  replace(card, h("h4", null, "Description"), body, h("p", { class: "hint muted" }, "Information, not instructions: aqmas never reads it to decide anything."), h("div", { class: "actions" }, open), slot);
  return card;
}

const when = (ms: number) => h("time", { class: "countdown", "data-until": String(ms), datetime: Number.isFinite(ms) ? new Date(ms).toISOString() : "" }, countdown(ms));

/** Old → new for each part that changes (and the unchanged ones, for the whole picture). */
function changesList(old: Description, next: Description): HTMLElement {
  const part = (label: string, cls: string, a: Child, b: Child, same: boolean) =>
    h(
      "div",
      { class: `describe-change describe-change-${cls}${same ? " same" : ""}` },
      h("p", { class: "describe-part" }, label, same ? h("span", { class: "muted" }, " (unchanged)") : null),
      same ? h("div", { class: "describe-new" }, b) : [h("div", { class: "describe-old" }, h("span", { class: "muted" }, "Now: "), a), h("div", { class: "describe-new" }, h("span", { class: "muted" }, "Proposed: "), b)],
    );
  const textOf = (s: string) => (s ? h("p", { class: "describe-text", dir: "auto" }, h("bdi", null, ...s.split("\n").flatMap((l, i) => (i ? [h("br"), vt(l)] : [vt(l)])))) : h("span", { class: "muted" }, "none"));
  const linkOf = (s: string) => (s ? h("bdi", { class: "mono describe-link-text" }, vt(s)) : h("span", { class: "muted" }, "none"));
  const factsOf = (f: Description["facts"]) => (f.length ? h("dl", { class: "facts describe-facts" }, f.map((x) => [h("dt", null, h("bdi", null, vt(x.label))), h("dd", null, h("bdi", null, vt(x.value)))])) : h("span", { class: "muted" }, "none"));
  const sameFacts = sameDescription({ ...EMPTY, facts: old.facts }, { ...EMPTY, facts: next.facts });
  return h("div", { class: "describe-changes" }, part("Text", "text", textOf(old.text), textOf(next.text), old.text === next.text), part("Link", "url", linkOf(old.url), linkOf(next.url), old.url === next.url), part("Facts", "facts", factsOf(old.facts), factsOf(next.facts), sameFacts));
}

/** A host's description proposal: old → new, the host's reason (unverified), Accept (the owner
 * may edit first; then the edited text is what is signed) or Discard. */
export function describeProposalCard(host: VaultHost, seal: SealView, items: DescribeItem[] | undefined, p: DescribeProposal): HTMLElement {
  const slot = h("div", { class: "vault-slot" });
  const proposed = normal(p.proposed);
  const old = normal(p.old);
  const known = items?.some((i) => i.set_id === p.set_id && i.path === p.path);
  const editBox = h("div", { class: "describe-proposal-edit" });
  let form: ReturnType<typeof descriptionForm> | null = null;
  const accepted = () => (form ? form.value() : proposed);
  const accept = btn("Accept…", "approve describe-accept", () => {
    const d = accepted();
    const prob = descriptionProblem(d);
    if (prob) return replace(slot, h("p", { class: "error", role: "alert" }, vt(prob)));
    const edited = !sameDescription(d, proposed);
    ceremony(
      slot,
      host.auth,
      edited ? "Accept as edited with passkey" : "Accept with passkey",
      "approve",
      () => vaultDescribeAccept(host.api, seal, items, p, d, location.hostname),
      () => [h("p", null, edited ? "Accept your edited version of what " : "Accept what ", h("bdi", { class: "host-name" }, vt(p.host)), " proposed as the description of ", h("span", { class: "mono" }, vt(p.path)), ". It is then shown to the agents of hosts that may list this organisation, marked as untrusted text. Other waiting proposals for this item end.")],
      () => host.changed(),
      undefined,
      card,
    );
  });
  const discard = btn("Discard…", "deny describe-discard", () =>
    ceremony(
      slot,
      host.auth,
      "Discard with passkey",
      "deny",
      () => vaultDescribeDiscard(host.api, seal, items, p, location.hostname),
      () => [h("p", null, "Discard this proposal: the description stays as it is.")],
      () => host.changed(),
      undefined,
      card,
      true,
    ),
  );
  // Accept is ready on the card (decision 261210-140000-01): the text for the description as it
  // stands (as proposed, or as edited below) is prepared before the click.
  const rc = known
    ? readyCeremony({
        auth: host.auth,
        label: "Accept with passkey",
        cls: "describe-accept",
        prepare: async () => {
          const d = accepted();
          const prob = descriptionProblem(d);
          if (prob) throw Error(prob);
          return vaultDescribeAccept(host.api, seal, items, p, d, location.hostname);
        },
        before: () => [h("p", null, "Once accepted it is shown to the agents of hosts that may list this organisation, marked as untrusted text. Other waiting proposals for this item end.")],
        done: () => host.changed(),
      })
    : null;
  const edit = btn("Edit before accepting…", "small describe-edit-open", () => {
    edit.hidden = true;
    form = descriptionForm(proposed, p.kind);
    const sync = () => {
      accept.disabled = form!.problem() !== null;
      card.setAttribute("data-chosen", "");
      rc?.ready.invalidate();
    };
    form.changed(sync);
    sync();
    replace(editBox, h("div", { class: "describe-edit" }, h("p", { class: "hint muted" }, "What you accept is what is saved, recorded as edited by you."), form.el));
  });
  if (!known) accept.disabled = discard.disabled = edit.disabled = true;
  const card = approvalCard({
    kind: "Describe item",
    host: p.host,
    address: p.address,
    ref: p.ref,
    expires: when(p.expires_at),
    className: "describe-proposal",
    attrs: { "data-id": p.id, "data-describe-proposal": p.id },
    above: [h("p", { class: "mono" }, vt(p.path))],
    what: h("h3", { class: "target describe-proposal-who" }, h("bdi", { class: "host-name" }, vt(p.host)), " proposes a description for ", h("bdi", null, vt(p.title)), ` (${kindWord(p.kind)}, `, h("bdi", null, vt(p.org_title)), ")"),
    warnings: [
      h("p", { class: "warn describe-proposal-untrusted" }, "Written by ", h("bdi", { class: "host-name" }, vt(p.host)), ", not checked by aqmas. Once accepted it is shown to the agents of hosts that may list this organisation, marked as untrusted text; it never decides anything."),
      known ? null : h("p", { class: "error" }, "This page does not know that item. Reload; do not decide."),
      // A part the host kept fails today's rules (stored before them): edit it before accepting.
      p.problem ? h("p", { class: "warn describe-proposal-stale" }, "Part of the current description was stored before today's rules; edit it before accepting: ", vt(p.problem)) : null,
    ],
    more: [changesList(old, proposed)],
    reason: reasonBox(p.reason),
    controls: [edit, editBox],
    actions: [discard, rc ? rc.ready.button : accept],
    after: rc ? [rc.ready.alerts, rc.ready.status, rc.error, rc.ready.details, slot] : [slot],
  });
  return card;
}
