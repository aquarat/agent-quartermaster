// Agents reading and changing aqmas (docs/TREE.md) on the Approvals page (issue #17: every
// approval is there), like any other request: the same card, the same place in the one list,
// the same countdown. Approving or refusing is the Hosts panel's ceremony (tree.ts): the
// broker's challenge is checked against exactly the record the card shows, shown, and only
// then signed with a passkey. Never under an approval window or in a batch. Hosts keeps its
// own cards, and the live read grants with End.
import { ApiError } from "./api";
import { approvalCard, fact, reasonBox } from "./card";
import { h, replace, type Child } from "./dom";
import { explainError } from "./flows";
import { duration, visibleText as vt } from "./format";
import { askedAt, type QueueItem } from "./queue";
import type { KindDeps, QueueKind } from "./queueKinds";
import { reasonField } from "./reason";
import { completeTree, grantChoices, prepareTree, ruleChoices } from "./tree";
import { TREE_WRITE_ACTIONS, valueText, type TreeAction, type TreeRequest, type TreeView } from "./treeplan";
import { sinceEl, untilEl } from "./workloadCards";

/** The owner's grant length and "don't ask again" choice per read request, kept across the
 * page's redraws (a card is drawn again on every change to its record) until the request is
 * no longer waiting. */
const choices = new Map<string, { ttl: number; standing: number }>();

function chosen(r: TreeRequest): { ttl: number; standing: number } {
  return choices.get(r.id) ?? { ttl: r.ttl_seconds ?? 0, standing: 0 };
}

/** Review, then the tap, in the card's own slot. While the review is open or loading, or the
 * passkey prompt is up, the card is held as it is (QueueKind.busy). */
function decide(deps: KindDeps, card: () => HTMLElement | null, slot: HTMLElement, action: TreeAction, r: TreeRequest) {
  return async (ev: MouseEvent) => {
    const b = ev.currentTarget as HTMLButtonElement;
    b.disabled = true;
    replace(slot, h("p", { class: "muted" }, "Preparing…"));
    try {
      const c = chosen(r);
      const p = await prepareTree(deps.api, action, r, c.ttl, c.standing);
      const deny = action.endsWith("-deny");
      const why = deny ? reasonField() : null;
      const d = p.description;
      const label = deny ? "Refuse with passkey" : action === "write-approve" ? "Apply with passkey" : "Approve with passkey";
      const go = h("button", { type: "button", class: `btn ${deny ? "deny" : "approve"}`, "data-act": "confirm" }, label);
      const cancel = h("button", { type: "button", class: "btn", "data-act": "cancel", on: { click: () => replace(slot) } }, "Cancel");
      go.onclick = async () => {
        if (Date.now() > p.validUntil) {
          replace(slot, h("p", { class: "error" }, "That review has expired. Start again."));
          return;
        }
        go.disabled = cancel.disabled = true;
        card()?.classList.add("is-tapping");
        try {
          // The passkey prompt starts inside the tap, before any other await.
          await completeTree(deps.api, deps.auth, p, why?.value() ?? "");
          choices.delete(r.id);
          replace(slot, h("p", null, deny ? "Refused." : action === "write-approve" ? "Applied." : "Approved."));
          deps.changed();
        } catch (e) {
          if (e instanceof ApiError && e.code === "unauthenticated") return deps.signedOut();
          // The challenge is spent either way: the next try starts with a fresh review.
          replace(slot, h("p", { class: "error" }, vt(explainError(e))));
        } finally {
          card()?.classList.remove("is-tapping");
        }
      };
      replace(
        slot,
        h("p", { class: "headline pos" }, d.headlineParts.map((x) => (typeof x === "string" ? x : h("bdi", { class: "val" }, vt(x.value))))),
        d.warnings.map((w) => h("p", { class: "warn" }, vt(w))),
        h("details", { class: "tree-signed" }, h("summary", null, "Exactly what the passkey signs"), h("dl", { class: "facts" }, d.fields.map(([k, v]) => fact(k, h("bdi", { class: "mono" }, vt(v)))))),
        why?.el ?? null,
        h("div", { class: "actions" }, cancel, go),
      );
    } catch (e) {
      if (e instanceof ApiError && e.code === "unauthenticated") return deps.signedOut();
      replace(slot, h("p", { class: "error" }, vt(explainError(e))));
    } finally {
      b.disabled = false;
    }
  };
}

function buttons(deps: KindDeps, card: () => HTMLElement | null, slot: HTMLElement, r: TreeRequest): Child[] {
  const write = r.kind === "write";
  return [
    h("button", { type: "button", class: "btn deny", "data-act": "deny", on: { click: decide(deps, card, slot, write ? "write-deny" : "read-deny", r) } }, "Refuse…"),
    h("button", { type: "button", class: "btn approve", "data-act": "approve", on: { click: decide(deps, card, slot, write ? "write-approve" : "read-approve", r) } }, write ? "Apply…" : "Approve…"),
  ];
}

const NEVER_BATCHED = "The review shows exactly what your passkey signs. Never approved by an approval window or a batch.";

function options(sel: HTMLSelectElement, values: number[], current: number, label: (n: number) => string): void {
  replace(sel, values.map((n) => h("option", { value: String(n) }, label(n))));
  sel.value = String(current);
}

const ruleLabel = (n: number) => (n === 0 ? "no" : `for ${duration(n)}`);

/** A host asks to read a branch of aqmas's own data. The owner picks the grant's length and
 * "don't ask again"; the choice is what the review signs. */
export function treeReadCard(r: TreeRequest, maxRule: number, deps: KindDeps): HTMLElement {
  const slot = h("div", { class: "tree-card-review" });
  let el: HTMLElement | null = null;
  const asked = r.ttl_seconds ?? 0;
  const c = chosen(r);
  const grant = h("select", { "data-choice": "ttl" }) as HTMLSelectElement;
  const rule = h("select", { "data-choice": "standing" }) as HTMLSelectElement;
  options(grant, grantChoices(asked), c.ttl, duration);
  options(rule, ruleChoices(c.ttl, maxRule), c.standing, ruleLabel);
  grant.onchange = () => {
    const now = chosen(r);
    const ttl = Number(grant.value);
    // A rule shorter than the grant would end first: none then.
    const standing = now.standing > 0 && now.standing < ttl ? 0 : now.standing;
    choices.set(r.id, { ttl, standing });
    options(rule, ruleChoices(ttl, maxRule), standing, ruleLabel);
    replace(slot);
  };
  rule.onchange = () => {
    choices.set(r.id, { ttl: chosen(r).ttl, standing: Number(rule.value) });
    replace(slot);
  };
  el = approvalCard({
    kind: "Read aqmas data",
    host: r.host,
    address: r.address,
    ref: r.ref,
    expires: untilEl(r.expires),
    className: "tree-read-card",
    attrs: { "data-id": r.id, "data-tree-read": r.id, "aria-label": `Request from ${vt(r.host)} to read aqmas's own data` },
    what: h("h3", { class: "target" }, "Read ", h("bdi", null, vt(r.path ?? "")), " and everything below it"),
    facts: [
      fact("Branch", "within the organisations that admit ", h("bdi", null, vt(r.host)), "; never secrets"),
      fact("Asked for", duration(asked)),
      fact("Asked", sinceEl(r.created)),
    ],
    reason: reasonBox(r.reason),
    controls: [h("label", null, "Grant ", grant), " ", h("label", null, "Don't ask again ", rule), h("p", { class: "muted" }, NEVER_BATCHED)],
    actions: buttons(deps, () => el, slot, r),
    after: [slot],
  });
  return el;
}

/** A host proposes a batch of setting changes: each old → new, and what applying it does. */
export function treeWriteCard(r: TreeRequest, deps: KindDeps): HTMLElement {
  const slot = h("div", { class: "tree-card-review" });
  let el: HTMLElement | null = null;
  const writes = r.writes ?? [];
  const actions = [...new Set(writes.map((w) => w.action))];
  el = approvalCard({
    kind: "Change aqmas settings",
    high: "Changes settings",
    host: r.host,
    address: r.address,
    ref: r.ref,
    expires: untilEl(r.expires),
    className: "tree-write-card",
    attrs: { "data-id": r.id, "data-tree-write": r.id, "aria-label": `Changes to aqmas settings proposed by ${vt(r.host)}` },
    what: h("h3", { class: "target" }, `Apply ${writes.length} change${writes.length === 1 ? "" : "s"} to aqmas settings, all or none`),
    warnings: actions.map((a) => h("p", { class: "warn" }, vt(TREE_WRITE_ACTIONS[a] ?? a))),
    more: [
      h(
        "table",
        { class: "tree-changes" },
        h("thead", null, h("tr", null, h("th", null, "Setting"), h("th", null, "Now"), h("th", null, "Change to"))),
        h(
          "tbody",
          null,
          writes.map((w) => h("tr", { "data-path": w.path }, h("td", null, h("bdi", null, vt(w.path))), h("td", null, vt(valueText(w.old) ?? "?")), h("td", null, h("strong", null, vt(valueText(w.new) ?? "?"))))),
        ),
      ),
      h("p", { class: "muted" }, "If any setting is no longer the value shown under Now when you tap, nothing is applied."),
    ],
    facts: [fact("Asked", sinceEl(r.created))],
    reason: reasonBox(r.reason),
    controls: [h("p", { class: "muted" }, NEVER_BATCHED)],
    actions: buttons(deps, () => el, slot, r),
    after: [slot],
  });
  return el;
}

/** Tree reads and write batches: waiting cards on the Approvals page. The broker's view is
 * empty while it does not serve the tree (before organisations, in maintenance), exactly
 * when its push count leaves them out (push.go asListed); a broker before the tree has no
 * route (404: none). */
export const treeQueue: QueueKind<TreeView> = {
  q: "tree",
  busy: ".tree-card-review > .actions, .tree-card-review > p.muted, .is-tapping",
  load: (api) => (api.tree ? api.tree() : undefined),
  items(v, deps): QueueItem[] {
    const waiting = v.pending.filter((r) => r.status === "pending");
    for (const id of choices.keys()) if (!waiting.some((r) => r.id === id)) choices.delete(id);
    return waiting.map((r) => ({
      id: r.id,
      at: askedAt(r.id, r.created),
      waiting: true,
      data: r,
      card: () => (r.kind === "write" ? treeWriteCard(r, deps) : treeReadCard(r, v.max_rule_seconds, deps)),
    }));
  },
  context: (v) => v.max_rule_seconds,
};
