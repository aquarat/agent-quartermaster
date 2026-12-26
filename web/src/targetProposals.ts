// SSH targets hosts propose (docs/API.md "SSH target proposals", decision 261206-130000-01).
// A host admitted to the personal organisation proposes a machine it prepared; the card shows
// what it proposes, and "Review…" has the broker read the machine's host key itself and show
// the exact configuration change. Approving is one passkey tap over that change (on a sealed
// broker it opens the SSH CA for an instant: it signs the re-pin); the target is served at
// once. Deny is a tap too. Settings → Configuration lists the targets added this way, each
// with Remove…. Never a window, batch or "don't ask again".
import type { Api } from "./api";
import { approvalCard, fact, reasonBox } from "./card";
import { type ConfigReview, reviewTargets } from "./configReview";
import { h, replace } from "./dom";
import { reasonField } from "./reason";
import { explainError } from "./flows";
import { visibleText as vt } from "./format";
import { checkTap, type Review } from "./review";
import { btn } from "./vaultPage";
import type { Authenticator } from "./webauthn";

export interface ProposedTarget {
  name: string;
  address: string;
  port: number;
  users: string[];
  aliases?: string[];
  host_key?: string;
  exec_helper?: string;
  high_risk?: boolean;
  max_ttl_seconds?: number;
}
export interface TargetProposal {
  id: string;
  ref: string;
  host: string;
  address: string;
  target: ProposedTarget;
  reason: string;
  status: string;
  created: number;
  expires: number;
}
export interface WebTarget extends ProposedTarget {
  host_key_fingerprint?: string;
}
/** GET /api/ui/targets. */
export interface OwnerTargets {
  proposals: TargetProposal[];
  web: WebTarget[];
  pinned_sha256: string;
  /** Why nothing can be added or removed here now. */
  reason?: string;
}
export interface KeyCheck {
  scanned?: string;
  scanned_fingerprint?: string;
  scan_error?: string;
  /** How the broker's own reading failed (absent from an earlier broker): nothing answered, a
   * machine answered without a key the broker could read, or the address is one the broker
   * does not connect to. */
  scan_result?: "no_answer" | "answered" | "address";
  supplied?: string;
  supplied_fingerprint?: string;
  match: "match" | "mismatch" | "scanned" | "supplied" | "none";
  pinned?: string;
  pinned_fingerprint?: string;
}
/** POST /api/ui/targets/preview. */
export interface TargetPreview {
  action: "add" | "deny" | "remove";
  key?: KeyCheck;
  pinned_sha256: string;
  config_sha256?: string;
  review?: string;
  proposal_text?: string;
  target_text?: string;
  problems: string[];
  warnings: string[];
}

export interface TargetDeps {
  api: Api;
  auth: Authenticator;
  /** The sealed broker's installation and epoch (absent on an unsealed broker). */
  seal?: { installation: string; epoch: string } | null;
  /** The pin the page read (GET /api/ui/targets). */
  pinned: string;
  refresh(): void;
  rp?: string;
}

type Change = { action: "add" | "deny" | "remove"; id?: string; name?: string; pinned_sha256: string };

/** The canonical the page expects for a change, before issued_at and nonce: built from the
 * preview's own strings, which are what the card shows. */
export function expectedTargetText(ch: Change, pv: TargetPreview, seal?: { installation: string; epoch: string } | null): Record<string, unknown> {
  const m: Record<string, unknown> = { v: 3, object: "target", action: ch.action, id: ch.action === "remove" ? ch.name : ch.id };
  if (seal) Object.assign(m, { installation: seal.installation, epoch: seal.epoch });
  if (ch.action !== "remove") m.proposal = pv.proposal_text ?? "";
  if (ch.action === "add") Object.assign(m, { host_key: pv.key?.pinned ?? "", host_key_check: pv.key?.match ?? "" });
  if (ch.action === "remove") m.target = pv.target_text ?? "";
  if (ch.action !== "deny") Object.assign(m, { pinned_sha256: pv.pinned_sha256, config_sha256: pv.config_sha256 ?? "", review: pv.review ?? "" });
  return m;
}

const fp = (s?: string) => (s ? h("code", { class: "fp" }, vt(s)) : h("span", { class: "muted" }, "none"));

/** What the broker found about the host key, in words. */
function keyBox(k: KeyCheck): HTMLElement {
  const words: Record<KeyCheck["match"], string> = {
    match: "The broker read the machine's host key itself, and it is the key the agent gave.",
    mismatch: "The key the broker read is NOT the key the agent gave. Someone may be in the middle, or the agent read another machine. This cannot be approved.",
    scanned: "The agent gave no key; the broker read this one itself. Compare it with the machine (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) if you can.",
    supplied: "The broker could not reach the machine to read its key: approving pins the key the agent gave, unchecked.",
    none: "The broker could not read the key and the agent gave none: there is nothing to pin.",
  };
  // The agent's key alone has two causes, and an address the broker does not connect to is
  // never approvable: say which.
  const refused = k.scan_result === "address";
  let say = words[k.match];
  if (refused) say = "The broker does not connect to this address, so it read no key. This cannot be approved.";
  else if (k.match === "supplied" && k.scan_result === "answered") say = "A machine answered at the address, but the broker could not read its host key: approving pins the key the agent gave, unchecked.";
  return h(
    "div",
    { class: `target-key ${refused || k.match === "mismatch" || k.match === "none" ? "error" : k.match === "supplied" ? "warn" : ""}`, "data-key-check": k.match },
    h("p", null, say),
    h(
      "dl",
      { class: "facts" },
      fact("Read by the broker", k.scanned_fingerprint ? fp(k.scanned_fingerprint) : h("span", { class: "muted" }, vt(k.scan_error || "not read"))),
      fact("Given by the agent", fp(k.supplied_fingerprint)),
      k.pinned_fingerprint ? fact("Pinned when you approve", fp(k.pinned_fingerprint)) : [],
    ),
  );
}

function targetFacts(t: ProposedTarget): Node[] {
  return [
    ...fact("Address", h("code", null, vt(`${t.address}:${t.port}`))),
    ...fact("Login users", h("code", null, vt(t.users.join(", "))), " ", h("span", { class: "muted" }, vt(`(certificates name ${t.users.map((u) => `${u}@${t.name}`).join(", ")})`))),
    ...(t.aliases?.length ? fact("Aliases", h("code", null, vt(t.aliases.join(", ")))) : []),
    ...fact("Exec (bound commands)", t.exec_helper ? h("code", null, vt(t.exec_helper)) : h("span", { class: "muted" }, "not offered")),
    ...fact("High risk", t.high_risk ? h("strong", null, "yes") : "no"),
    ...(t.max_ttl_seconds ? fact("Longest certificate", vt(`${t.max_ttl_seconds} s`)) : []),
  ] as Node[];
}

/** Run one change: preview, show it in `slot`, and tap on the button the preview offers. */
async function review(deps: TargetDeps, ch: Change, slot: HTMLElement, label: string) {
  const status = h("div", { role: "status" });
  replace(slot, h("p", { class: "muted" }, ch.action === "add" ? "Reading the machine's host key…" : "Preparing…"));
  const pv = await deps.api.targetPost!<TargetPreview>("preview", ch);
  const parts: Node[] = [];
  if (pv.key) parts.push(keyBox(pv.key));
  for (const p of pv.problems) parts.push(h("p", { class: "error" }, vt(`Cannot be approved: ${p}.`)));
  for (const w of pv.warnings) parts.push(h("p", { class: "warn" }, vt(w)));
  if (pv.review) {
    try {
      parts.push(...reviewTargets(JSON.parse(pv.review) as ConfigReview));
    } catch {
      parts.push(h("p", { class: "error" }, "The broker's review could not be read."));
    }
  }
  // Denying an agent's proposal: an optional reason it is shown (not signed).
  const why = ch.action === "deny" ? reasonField() : null;
  const go = h("button", { type: "button", class: `btn ${ch.action === "deny" ? "deny" : "approve"}` }, label);
  go.disabled = ch.action !== "deny" && pv.problems.length > 0;
  go.onclick = async () => {
    go.disabled = true;
    replace(status);
    try {
      const b = await deps.api.targetPost!<Review>("challenge", ch);
      const tap = await checkTap(b, expectedTargetText(ch, pv, deps.seal), deps.rp ?? location.hostname, { allowOpen: !!deps.seal && ch.action !== "deny" });
      const note = why?.value();
      await deps.api.targetPost!("finish", { challenge_id: b.challenge_id, ...(await tap.sign(deps.auth)), ...(note ? { note } : {}) });
      replace(status, h("p", null, ch.action === "add" ? "Approved: the target is served now." : ch.action === "remove" ? "Removed." : "Denied."));
      deps.refresh();
    } catch (e) {
      replace(status, h("p", { class: "error" }, vt(explainError(e))));
      go.disabled = false;
    }
  };
  // Cancel closes the preview: the Approvals page then draws the card afresh when it changes
  // (while a preview is open it is left as it is).
  const cancel = h("button", { type: "button", class: "btn", on: { click: () => replace(slot) } }, "Cancel");
  replace(slot, ...parts, why?.el ?? null, h("div", { class: "actions" }, cancel, go), status);
}

/** One proposal's card on Approvals. */
export function targetProposalCard(p: TargetProposal, deps: TargetDeps): HTMLElement {
  const slot = h("div", { class: "target-review" });
  const run = (ch: Change, label: string) => (ev: MouseEvent) => {
    const b = ev.currentTarget as HTMLButtonElement;
    b.disabled = true;
    review(deps, ch, slot, label)
      .catch((e: unknown) => replace(slot, h("p", { class: "error" }, vt(explainError(e)))))
      .finally(() => (b.disabled = false));
  };
  const until = new Date(p.expires);
  const t = p.target;
  return approvalCard({
    kind: "New SSH target",
    high: t.high_risk || t.users.includes("root") ? (t.high_risk ? "High risk" : "root login") : undefined,
    host: p.host,
    address: p.address,
    ref: p.ref,
    expires: h("time", { datetime: Number.isFinite(until.getTime()) ? until.toISOString() : "" }, Number.isFinite(until.getTime()) ? until.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "?"),
    className: "target-proposal",
    attrs: { "data-id": p.id, "data-target-proposal": p.id },
    what: h("h3", { class: "target" }, "Add the SSH target ", h("bdi", null, vt(t.name))),
    facts: [...targetFacts(t), ...fact("Host key (agent)", t.host_key ? [h("code", null, vt(t.host_key.split(" ")[0] ?? "")), " ", h("span", { class: "muted" }, "given; Review… compares it with the broker's own reading")] : h("span", { class: "muted" }, "none given; the broker reads it on Review…"))],
    reason: reasonBox(p.reason),
    controls: [h("p", { class: "muted" }, "Review… has the broker read the machine's host key itself and shows exactly what changes. Never approved by an approval window or a batch.")],
    actions: [
      btn("Deny…", "deny", run({ action: "deny", id: p.id, pinned_sha256: deps.pinned }, "Deny with passkey")),
      btn("Review…", "approve", run({ action: "add", id: p.id, pinned_sha256: deps.pinned }, "Approve with passkey")),
    ],
    after: [slot],
  });
}

/** Settings → Configuration: the SSH targets added on this page, each with Remove…. */
export function webTargetsPanel(v: OwnerTargets, deps: TargetDeps): HTMLElement | null {
  if (v.web.length === 0) return null;
  return h(
    "section",
    { class: "web-targets" },
    h("h4", null, "SSH targets added on this page"),
    h("p", { class: "hint muted" }, "Approved from hosts' proposals. They are in the pinned configuration, not in /etc/aqmas/config.toml; a target of the same name in the file replaces one of these at the next start."),
    v.reason ? h("p", { class: "warn" }, vt(v.reason)) : null,
    v.web.map((t) => {
      const slot = h("div", { class: "target-review" });
      const remove = btn("Remove…", "deny small", (ev) => {
        const b = ev.currentTarget as HTMLButtonElement;
        b.disabled = true;
        review(deps, { action: "remove", name: t.name, pinned_sha256: deps.pinned }, slot, "Remove with passkey")
          .catch((e: unknown) => replace(slot, h("p", { class: "error" }, vt(explainError(e)))))
          .finally(() => (b.disabled = false));
      });
      remove.disabled = !!v.reason;
      return h(
        "article",
        { class: "card web-target", "data-web-target": t.name },
        h("h3", null, h("bdi", null, vt(t.name))),
        h("dl", { class: "facts" }, targetFacts(t), fact("Host key", fp(t.host_key_fingerprint))),
        h("div", { class: "actions" }, remove),
        slot,
      );
    }),
  );
}
