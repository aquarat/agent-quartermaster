// Workload proposals and grant requests on the Approvals page (issue #17), like any other
// request: the same card, the same place in the one list, the same countdown. Approving or
// denying is the Workloads panel's ceremony (workloads.ts, docs/WORKLOADS.md): the broker's
// challenge is checked against exactly the record the card shows, shown, and only then signed
// with a passkey. Never under an approval window or in a batch. Hosts → Workloads keeps its
// own cards, and what is live (grants, launchers, workloads) with Revoke.
import { ApiError } from "./api";
import { approvalCard, fact, reasonBox } from "./card";
import { h, replace, type Child } from "./dom";
import { explainError } from "./flows";
import { ago, countdown, duration, visibleText as vt } from "./format";
import { askedAt, type QueueItem } from "./queue";
import type { KindDeps, QueueKind } from "./queueKinds";
import { reasonField } from "./reason";
import { completeWorkload, prepareWorkload } from "./workloads";
import type { WorkloadAction, WorkloadGrant, WorkloadPrincipal, WorkloadView } from "./workloadplan";

/** A countdown the page's tick keeps current (class and attribute as its own). */
export function untilEl(ms: number): HTMLElement {
  return h("time", { class: "countdown", "data-until": String(ms), datetime: Number.isFinite(ms) ? new Date(ms).toISOString() : "" }, countdown(ms));
}

export function sinceEl(ms: number): HTMLElement {
  return h("time", { "data-since": String(ms), datetime: Number.isFinite(ms) ? new Date(ms).toISOString() : "" }, ago(ms));
}

const list = (xs: string[]) => h("bdi", null, vt(xs.join(", ")));

/** Review, then the tap, in the card's own slot. While the review is open or loading, or the
 * passkey prompt is up, the card is held as it is (QueueKind.busy). */
function decide(deps: KindDeps, card: () => HTMLElement | null, slot: HTMLElement, action: WorkloadAction, item: WorkloadPrincipal | WorkloadGrant) {
  return async (ev: MouseEvent) => {
    const b = ev.currentTarget as HTMLButtonElement;
    b.disabled = true;
    replace(slot, h("p", { class: "muted" }, "Preparing…"));
    try {
      const p = await prepareWorkload(deps.api, action, item);
      const deny = action.endsWith("-deny");
      const why = deny ? reasonField() : null;
      const d = p.description;
      const go = h("button", { type: "button", class: `btn ${deny ? "deny" : "approve"}`, "data-act": "confirm" }, deny ? "Deny with passkey" : "Approve with passkey");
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
          await completeWorkload(deps.api, deps.auth, p, why?.value() ?? "");
          replace(slot, h("p", null, deny ? "Denied." : "Approved."));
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
        h("details", { class: "workload-signed" }, h("summary", null, "Exactly what the passkey signs"), h("dl", { class: "facts" }, d.fields.map(([k, v]) => fact(k, h("bdi", { class: "mono" }, vt(v)))))),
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

function buttons(deps: KindDeps, card: () => HTMLElement | null, slot: HTMLElement, kind: "principal" | "grant", item: WorkloadPrincipal | WorkloadGrant): Child[] {
  return [
    h("button", { type: "button", class: "btn deny", "data-act": "deny", on: { click: decide(deps, card, slot, `${kind}-deny`, item) } }, "Deny…"),
    h("button", { type: "button", class: "btn approve", "data-act": "approve", on: { click: decide(deps, card, slot, `${kind}-approve`, item) } }, "Approve…"),
  ];
}

const NEVER_BATCHED = "Approve… shows exactly what your passkey signs. Never approved by an approval window or a batch.";

/** A launcher or a resource service a host proposes. */
export function workloadPrincipalCard(p: WorkloadPrincipal, deps: KindDeps): HTMLElement {
  const slot = h("div", { class: "workload-review" });
  let el: HTMLElement | null = null;
  const launcher = p.role === "launcher";
  const c = p.ceiling;
  const facts: Child[] = [fact("Key", h("span", { class: "mono" }, vt(p.key_fingerprint)))];
  if (c) {
    facts.push(
      fact("Organisations", list(c.organisations)),
      fact("Projects", list(c.projects)),
      fact("Audiences", list(c.audiences)),
      fact("Resources", list(c.resources)),
      fact("Operations", list(c.operations)),
      fact("Longest grant", duration(c.max_ttl_seconds)),
      fact("Most uses a grant", String(c.max_uses)),
    );
  } else facts.push(fact("Audience", h("bdi", null, vt(p.audience ?? ""))));
  facts.push(fact("Asked", sinceEl(p.created)));
  el = approvalCard({
    kind: launcher ? "Workload launcher" : "Workload resource",
    host: p.host,
    address: p.address,
    ref: p.ref,
    expires: untilEl(p.expires),
    className: "workload-principal-card",
    attrs: { "data-id": p.id, "data-workload-principal": p.id, "aria-label": `Workload ${launcher ? "launcher" : "resource service"} proposed by ${vt(p.host)}` },
    what: h("h3", { class: "target" }, "Accept ", h("bdi", null, vt(p.name)), launcher ? " as a workload launcher" : [" as the resource service for ", h("bdi", null, vt(p.audience ?? ""))]),
    facts,
    reason: reasonBox(p.reason),
    controls: [h("p", { class: "muted" }, NEVER_BATCHED)],
    actions: buttons(deps, () => el, slot, "principal", p),
    after: [slot],
  });
  return el;
}

/** A launcher's request for a grant for one workload. */
export function workloadGrantCard(g: WorkloadGrant, deps: KindDeps): HTMLElement {
  const slot = h("div", { class: "workload-review" });
  let el: HTMLElement | null = null;
  el = approvalCard({
    kind: "Workload grant",
    host: g.host,
    address: g.address,
    ref: g.ref,
    expires: untilEl(g.deadline),
    className: "workload-grant-card",
    attrs: { "data-id": g.id, "data-workload-grant": g.id, "aria-label": `Workload grant request from ${vt(g.host)}` },
    what: h("h3", { class: "target" }, h("bdi", null, vt(g.operation)), " on ", h("bdi", null, vt(g.resource)), " at ", h("bdi", null, vt(g.audience)), " for one workload of ", h("bdi", null, vt(g.launcher))),
    facts: [
      fact("Workload", h("bdi", { class: "mono" }, vt(g.workload)), " ", h("span", { class: "muted" }, "label “", h("bdi", null, vt(g.label)), "”, not verified")),
      fact("Organisation and project", h("bdi", null, vt(`${g.organisation} / ${g.project}`))),
      fact("Uses", String(g.max_uses)),
      fact("Expires", `${duration(g.ttl_seconds)} after approval`),
      fact("Proof key", h("span", { class: "mono" }, vt(g.proof_key_fingerprint))),
      fact("Launcher key", h("span", { class: "mono" }, vt(g.launcher_key))),
      fact("Asked", sinceEl(g.created)),
    ],
    reason: reasonBox(g.reason),
    controls: [h("p", { class: "muted" }, NEVER_BATCHED)],
    actions: buttons(deps, () => el, slot, "grant", g),
    after: [slot],
  });
  return el;
}

/** Workload proposals and grant requests: waiting cards on the Approvals page. Loaded once
 * organisations are on (a broker before them, or without workloads, has none). */
export const workloadQueue: QueueKind<WorkloadView> = {
  q: "workload",
  busy: ".workload-review > .actions, .workload-review > p.muted, .is-tapping",
  load: (api, s) => (s.catalogue_enabled && api.workloads ? api.workloads() : undefined),
  items(v, deps): QueueItem[] {
    return [
      ...v.principals.filter((p) => p.status === "pending").map((p) => ({ id: p.id, at: askedAt(p.id, p.created), waiting: true, data: p, card: () => workloadPrincipalCard(p, deps) })),
      ...v.grants.filter((g) => g.status === "pending").map((g) => ({ id: g.id, at: askedAt(g.id, g.created), waiting: true, data: g, card: () => workloadGrantCard(g, deps) })),
    ];
  },
};
