// A host's request to delete a whole Vault item (docs/API.md "Item deletion requests",
// decision 261213-210811-01): the card on the Approvals page and its two vault actions,
// item-delete-approve and item-delete-deny. The record the passkey signs is built here from the
// item as this page lists it and as the request pinned it (set ID and revision); a request
// about an item that changed since the host asked is refused here before any tap, and again by
// the broker. Approval is the Vault's own Delete: the item goes to the bin, restorable for
// seven days.
import type { Api } from "./api";
import { type Authenticator } from "./webauthn";
import { approvalCard, fact, reasonBox } from "./card";
import { type Child, h, replace } from "./dom";
import { absoluteTime, ago, countdown, visibleText as vt } from "./format";
import { askedAt, type QueueItem } from "./queue";
import { type SealView } from "./sealPanel";
import type { ItemDeletionOwner, ItemUse } from "./types";
import { BIN_SECONDS, type DeleteResult, type VaultSet, type VaultState, review, targetFields } from "./vault";
import { btn, ceremony, type VaultHost } from "./vaultPage";

export type ItemDeleteDecision = "item-delete-approve" | "item-delete-deny";

const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
const heading = (o: string, s: string, i: string) => h("h3", { class: "vault-scope" }, h("bdi", null, vt(o)), " › ", h("bdi", null, vt(s)), " › ", h("bdi", null, vt(i)));
const when = (t: number) => h("time", { "data-since": String(t), datetime: new Date(t).toISOString(), title: absoluteTime(t) }, ago(t));

/** The kinds a host may ask to delete (the broker refuses any other). */
export const DELETABLE_ON_REQUEST = ["env-set", "secret", "signer", "ssh-key", "github", "forgejo", "linear"];

/** An item kind in the owner's words. */
export function kindWords(kind: string): string {
  return ({ "env-set": "env set", secret: "secret", signer: "signing key", "ssh-key": "SSH key", github: "GitHub item", forgejo: "Forgejo item", linear: "Linear item" } as Record<string, string>)[kind] ?? kind;
}

/** The fingerprint the broker signs for an item: a signer's or an SSH key's, else "". */
const fingerprintOf = (set: VaultSet) => (set.kind === "signer" || set.kind === "ssh-key" ? (set.fingerprint ?? "") : "");

/** Why this request cannot be approved as this page shows it (null = it can). */
export function staleProblem(set: VaultSet | undefined, req: ItemDeletionOwner): string | null {
  if (req.stale) return `the broker says ${req.stale}`;
  if (!set) return "this page does not list the item any more";
  if (set.set_id !== req.set_id) return "the item at that path is another one now";
  if (pathOf(set) !== req.path || set.kind !== req.item_kind) return "the item was renamed or changed kind";
  if (set.revision !== req.revision) return `the item changed since the host asked (revision ${set.revision}, asked about ${req.revision})`;
  if (!DELETABLE_ON_REQUEST.includes(set.kind)) return `a ${set.kind} item cannot be deleted on request`;
  if ((req.fingerprint ?? "") !== fingerprintOf(set)) return "the key's fingerprint is not the one this page shows";
  return null;
}

/** The record this page signs for a decision about a deletion request: the item as pinned
 * (its target fields carry the set ID and revision) and who asked. */
export function itemDeleteRecord(set: VaultSet, req: ItemDeletionOwner, action: ItemDeleteDecision): Record<string, unknown> {
  if (action !== "item-delete-approve" && action !== "item-delete-deny") throw Error("Unknown decision");
  if (req.status !== "pending") throw Error("This request is no longer waiting");
  const p = staleProblem(set, req);
  if (p) throw Error("Not as asked: " + p);
  const rec: Record<string, unknown> = {
    ...targetFields(set),
    request_id: req.id, host: req.host, enrollment: req.enrollment, address: req.address, admission_generation: req.admission_generation,
    path: req.path, fingerprint: fingerprintOf(set),
  };
  if (action === "item-delete-approve") rec.bin_seconds = BIN_SECONDS;
  return rec;
}

/** Plain words for a decision. */
export function itemDeleteWords(req: ItemDeletionOwner, action: ItemDeleteDecision): string {
  const who = `${req.host} (${req.address})`;
  if (action === "item-delete-deny") return `Deny ${who} deleting the ${kindWords(req.item_kind)} ${req.path}. Nothing changes.`;
  return `DELETE the ${kindWords(req.item_kind)} ${req.path} (“${req.title}”, revision ${req.revision}), as ${who} asked: its grants and “don't ask again” rules end now and no host can use it; restorable from Vault → Deleted for 7 days, then destroyed.`;
}

/** Approve (delete) or deny as the card shows it. */
export async function itemDeleteDecision(api: Api, v: SealView, set: VaultSet, req: ItemDeletionOwner, action: ItemDeleteDecision, rp: string) {
  const rec = itemDeleteRecord(set, req, action);
  const r = await review(api, v, action, req.id, {}, () => rec, rp);
  return {
    canonical: r.canonical,
    opens: r.opens,
    record: rec,
    detail: itemDeleteWords(req, action),
    async tap(auth: Authenticator, note?: string): Promise<(DeleteResult & { path: string }) | null> {
      const out = await r.finish<(DeleteResult & { path: string }) | { ok: boolean }>(auth, note);
      if (action === "item-delete-deny") return null;
      const d = out as DeleteResult & { path: string };
      if (d?.ok !== true || d.path !== req.path || typeof d.purge_at !== "number" || !d.ended) throw Error("The broker did not confirm the deletion");
      return d;
    },
  };
}

/** One live use, in words. */
function useLine(u: ItemUse): HTMLElement {
  const what = ({ signing: "signing", "ssh-login": "SSH logins", "ssh-handout": "a key hand-out", github: "GitHub", forgejo: "Forgejo", linear: "Linear", env: "env values" } as Record<string, string>)[u.what] ?? u.what;
  const kind = u.kind === "rule" ? "“don't ask again” rule" : u.kind === "release" ? "release not collected yet" : "grant";
  return h("li", null, h("bdi", { class: "host-name" }, vt(u.host)), `: ${what} ${kind}, until `, h("time", { datetime: new Date(u.until).toISOString(), title: absoluteTime(u.until) }, absoluteTime(u.until)));
}

/** What the last item of a kind means for the commands that use it. */
function kindNote(req: ItemDeletionOwner): HTMLElement | null {
  const cmd = req.item_kind === "github" ? "aqmas gh" : req.item_kind === "forgejo" ? "aqmas fj" : req.item_kind === "linear" ? "aqmas linear" : "";
  if (!cmd) return null;
  const name = kindWords(req.item_kind);
  // Counted in the item's organisation: a host sees only the organisations that admit it.
  if (req.others_of_kind === 0) return h("p", { class: "warn item-delete-last" }, `This is the last ${name} in its organisation: ${cmd} stops working for the organisation's hosts until you add another (unless another organisation that admits a host has one).`);
  if (req.others_of_kind === 1) return h("p", { class: "muted item-delete-left" }, `One other ${name} is left in its organisation: ${cmd} without --item uses it for a host that sees no other.`);
  return h("p", { class: "muted item-delete-left" }, `${req.others_of_kind} other ${name}s are left in its organisation: hosts name one with --item.`);
}

function itemDeleteCard(host: VaultHost, seal: SealView, state: VaultState, req: ItemDeletionOwner): HTMLElement {
  const set = state.sets.find((s) => s.set_id === req.set_id);
  const slot = h("div", { class: "vault-slot" });
  const result = h("div", { class: "item-delete-result" });
  const problem = staleProblem(set, req);
  const warnings: Child[] = [];
  if (problem) warnings.push(h("p", { class: "error" }, "Not as asked: ", vt(problem), ". It can no longer be approved or denied (the broker refuses both): it ends when it expires."));
  const note = kindNote(req);
  if (note) warnings.push(note);
  const facts = [
    ...fact("Kind", vt(kindWords(req.item_kind))),
    ...fact("Item", h("bdi", null, vt(req.title)), " ", h("span", { class: "mono" }, vt(req.path))),
    ...fact("Revision", String(req.revision)),
    ...(req.acts_as ? fact("Acts as", h("span", { class: "mono" }, vt(req.acts_as))) : []),
    ...(req.fingerprint ? fact("Fingerprint", h("span", { class: "mono" }, vt(req.fingerprint))) : []),
    ...fact("Item ID", h("span", { class: "mono" }, vt(req.set_id))),
    ...fact("Class", vt(req.class)),
  ];
  const ends = req.uses.length || req.pending
    ? h("ul", { class: "item-delete-uses" }, req.uses.map(useLine), req.pending ? h("li", null, `${req.pending} request(s) about it that wait for you expire`) : null)
    : h("p", { class: "muted item-delete-uses" }, "No live grant, rule or release uses it.");
  const recent = req.recent.length
    ? h("ul", { class: "item-delete-recent" }, req.recent.map((x) => h("li", null, h("bdi", { class: "host-name" }, vt(x.host)), ", ", when(x.at))))
    : h("p", { class: "muted item-delete-recent" }, "No host asked for or used it in the last 30 days.");
  const more = [h("h4", null, "Ends at the tap"), ends, h("h4", null, "Used lately (30 days)"), recent, h("p", { class: "hint muted" }, "Approving moves it to Vault → Deleted: no host can use it from the tap. You can restore it there for 7 days (its grants and rules do not come back); then it is destroyed.")];
  const decide = (action: ItemDeleteDecision, label: string, cls: string) => {
    let canonical = "";
    ceremony<(DeleteResult & { path: string }) | null>(
      slot,
      host.auth,
      label,
      cls,
      async () => {
        const p = await itemDeleteDecision(host.api, seal, set!, req, action, location.hostname);
        canonical = p.canonical;
        return p;
      },
      (detail) => [h("p", { class: action === "item-delete-approve" ? "error" : "warn" }, vt(detail)), h("details", { class: "signed" }, h("summary", null, "Exactly what your passkey signs"), h("pre", { class: "cmd" }, vt(canonical)))],
      (out) => {
        el.querySelector<HTMLElement>(".actions")!.hidden = true;
        if (out) {
          const e = out.ended;
          replace(result, h("p", { class: "muted", role: "status" }, `Deleted ${req.path}: ended ${e.grants} grant(s), ${e.standing} “don't ask again” rule(s), ${e.releases} release(s) and ${e.pending} waiting request(s). Restorable from Vault → Deleted until ${absoluteTime(out.purge_at)}.`));
        } else replace(result, h("p", { class: "muted", role: "status" }, "Denied: nothing was deleted."));
        host.changed();
      },
      () => (el.querySelector<HTMLElement>(".actions")!.hidden = false),
      el,
      action === "item-delete-deny",
    );
  };
  const hide = () => (el.querySelector<HTMLElement>(".actions")!.hidden = true);
  const approve = btn("Delete…", "approve", () => (hide(), decide("item-delete-approve", "Delete with passkey", "approve")));
  approve.disabled = !!problem;
  const deny = btn("Deny…", "deny", () => (hide(), decide("item-delete-deny", "Deny with passkey", "deny")));
  deny.disabled = !set || !!problem;
  const el: HTMLElement = approvalCard({
    kind: "Delete item",
    high: "Deletes an item",
    host: req.host,
    address: req.address,
    ref: req.id.slice(-6).toUpperCase(),
    expires: h("time", { class: "countdown", "data-until": String(req.expires_at), datetime: new Date(req.expires_at).toISOString() }, countdown(req.expires_at)),
    className: "item-delete-card",
    setId: req.set_id,
    attrs: { "data-id": req.id },
    above: set ? [heading(set.org_title, set.service_title, set.set_title)] : undefined,
    what: h("p", { class: "target item-delete-what" }, "Delete the ", h("strong", null, vt(kindWords(req.item_kind))), " ", h("span", { class: "mono" }, vt(req.path)), ". Nothing has changed yet."),
    warnings,
    facts,
    more,
    reason: reasonBox(req.reason),
    actions: [deny, approve],
    after: [slot, result],
  });
  return el;
}

/** Deletion requests as Approvals page items. */
export function itemDeleteItems(host: VaultHost, seal: SealView, state: VaultState): QueueItem[] {
  return (state.item_deletions ?? []).filter((x) => x.status === "pending").map((x) => ({ id: x.id, at: askedAt(x.id), waiting: true, data: x, card: () => itemDeleteCard(host, seal, state, x) }));
}
