// Automatic approvals of policies on the Approvals page (issue #23 follow-up, decision
// 261217-120000-01). A setting in a signed policy that approves without asking (a Cloudflare
// scope marked automatic, an exec template whose approval is automatic) stays on for a limited
// time after the owner's tap, then lapses and its requests ask again. Renew is a passkey tap
// over exactly the setting the row shows (canon object "auto_approval", action "renew"); Turn
// off only takes access away and needs the session alone.
import { ApiError, type Api } from "./api";
import { autoApprovalParams, type AutoApproval, type AutoApprovalView } from "./autoapprovalplan";
import { decode, encode } from "./b64url";
import { fact } from "./card";
import { challengeCommitsTo, describe, mismatches, parseCanonical, type Canonical, type Description } from "./canonical";
import { h, replace, type Child } from "./dom";
import { CHALLENGE_LIFETIME_MS, FlowError, explainError } from "./flows";
import { duration, visibleText as vt } from "./format";
import type { KindDeps } from "./queueKinds";
import { decodeRequestOptions, encodeAssertion, unwrapPublicKey, type Authenticator } from "./webauthn";
import { untilEl } from "./workloadCards";

export interface PreparedRenewal {
  id: string;
  challengeId: string;
  canonical: Canonical;
  description: Description;
  options: PublicKeyCredentialRequestOptions;
  validUntil: number;
}

const ISSUED_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;

/** Ask for a challenge to renew `item` and check that its canonical text signs exactly the
 * setting the row shows, for `seconds` (the view's), and that the WebAuthn challenge is its
 * SHA-256. Nothing is signed here. */
export async function prepareRenewal(api: Api, item: AutoApproval, seconds: number, now = Date.now()): Promise<PreparedRenewal> {
  if (!api.autoApprovalsPost) throw new FlowError("This page cannot reach the automatic approval routes.");
  if (!Number.isSafeInteger(seconds) || seconds <= 0) throw new FlowError("This broker gives no time limit for a renewal. Reload.");
  const expected = autoApprovalParams(item, seconds);
  const r = await api.autoApprovalsPost<{ challenge_id?: unknown; canonical?: unknown; public_key?: unknown; open?: unknown }>("challenge", { id: item.id });
  if (!r || typeof r.challenge_id !== "string" || !r.challenge_id) throw new FlowError("The server sent no challenge id.");
  if (typeof r.canonical !== "string") throw new FlowError("The server sent no action text to confirm.");
  if (r.open !== undefined && r.open !== null) throw new FlowError("Not signing: a renewal opens no bucket.");
  let c: Canonical;
  try {
    c = parseCanonical(r.canonical);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const problems = mismatches(c, { action: "renew", object: "auto_approval", id: item.id, params: expected });
  let nonceOk = false;
  try {
    nonceOk = typeof c.nonce === "string" && decode(c.nonce).byteLength === 32 && encode(decode(c.nonce)) === c.nonce;
  } catch {
    nonceOk = false;
  }
  if (!nonceOk) problems.push("nonce is not 32 random bytes");
  if (typeof c.issued_at !== "string" || !ISSUED_RE.test(c.issued_at)) problems.push("issued_at is not a UTC time");
  if (problems.length > 0) throw new FlowError(`Not signing: the server's action differs from the setting shown (${problems.join("; ")}).`);
  let pk: Record<string, unknown>;
  try {
    pk = unwrapPublicKey(r.public_key);
  } catch (e) {
    throw new FlowError(`Not signing: ${(e as Error).message}.`);
  }
  const challenge = pk["challenge"];
  if (typeof challenge !== "string") throw new FlowError("Not signing: the server sent no WebAuthn challenge.");
  if (!(await challengeCommitsTo(r.canonical, challenge))) throw new FlowError("Not signing: the passkey challenge does not match the action shown.");
  if (pk["extensions"] !== undefined && pk["extensions"] !== null) throw new FlowError("Not signing: the request carries unexpected extensions.");
  const options = decodeRequestOptions(r.public_key);
  const timeout = typeof options.timeout === "number" && options.timeout > 0 ? Math.min(options.timeout, CHALLENGE_LIFETIME_MS) : CHALLENGE_LIFETIME_MS;
  options.timeout = timeout;
  return { id: item.id, challengeId: r.challenge_id, canonical: c, description: describe(c), options, validUntil: now + timeout };
}

/** Passkey prompt + renew; call straight from the owner's tap (Safari's user gesture). */
export async function completeRenewal(api: Api, auth: Authenticator, p: PreparedRenewal): Promise<unknown> {
  const cred = await auth.get(p.options);
  return api.autoApprovalsPost!("renew", { challenge_id: p.challengeId, assertion: encodeAssertion(cred) });
}

/** The line that says what an automatic approval is and how long a renewal lasts. */
export function autoExplainer(seconds: number): string {
  return `A setting in a policy that approves without asking you lapses after ${duration(seconds)} unless you renew it; then its requests ask you again.`;
}

const ARMED_BY: Record<string, string> = { upgrade: "the upgrade that brought time limits", policy: "your change of the policy", renew: "your renewal", "turned-on": "when it was first seen on" };

/** Renew…: the review of exactly what the passkey signs, then the tap, in the row's slot. */
function renew(deps: KindDeps, item: AutoApproval, seconds: number, slot: HTMLElement) {
  return async (ev: MouseEvent) => {
    const b = ev.currentTarget as HTMLButtonElement;
    b.disabled = true;
    replace(slot, h("p", { class: "muted" }, "Preparing…"));
    try {
      const p = await prepareRenewal(deps.api, item, seconds);
      const d = p.description;
      const go = h("button", { type: "button", class: "btn approve", "data-act": "confirm" }, "Renew with passkey");
      const cancel = h("button", { type: "button", class: "btn", "data-act": "cancel", on: { click: () => replace(slot) } }, "Cancel");
      go.onclick = async () => {
        if (Date.now() > p.validUntil) {
          replace(slot, h("p", { class: "error" }, "That review has expired. Start again."));
          return;
        }
        go.disabled = cancel.disabled = true;
        try {
          // The passkey prompt starts inside the tap, before any other await.
          await completeRenewal(deps.api, deps.auth, p);
          replace(slot, h("p", null, "Renewed."));
          deps.changed();
        } catch (e) {
          if (e instanceof ApiError && e.code === "unauthenticated") return deps.signedOut();
          // The challenge is spent either way: the next try starts with a fresh review.
          replace(slot, h("p", { class: "error" }, vt(explainError(e))));
        }
      };
      replace(
        slot,
        h("p", { class: "headline pos" }, d.headlineParts.map((x) => (typeof x === "string" ? x : h("bdi", { class: "val" }, vt(x.value))))),
        d.warnings.map((w) => h("p", { class: "warn" }, vt(w))),
        h("details", { class: "auto-signed" }, h("summary", null, "Exactly what the passkey signs"), h("dl", { class: "facts" }, d.fields.map(([k, v]) => fact(k, h("bdi", { class: "mono" }, vt(v)))))),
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

/** Turn off: asked once in the row's slot, then the session alone (it only takes access away). */
function turnOff(deps: KindDeps, item: AutoApproval, slot: HTMLElement) {
  return () => {
    const go = h("button", { type: "button", class: "btn deny", "data-act": "confirm-off" }, "Turn off");
    const cancel = h("button", { type: "button", class: "btn", "data-act": "cancel", on: { click: () => replace(slot) } }, "Cancel");
    go.onclick = async () => {
      go.disabled = cancel.disabled = true;
      try {
        await deps.api.autoApprovalsPost!("off", { id: item.id });
        replace(slot, h("p", null, "Turned off. Its requests ask you again; Renew turns it on again."));
        deps.changed();
      } catch (e) {
        if (e instanceof ApiError && e.code === "unauthenticated") return deps.signedOut();
        replace(slot, h("p", { class: "error" }, vt(explainError(e))));
      }
    };
    replace(slot, h("p", { class: "warn" }, "Turn off ", h("bdi", null, vt(item.what)), " in ", h("bdi", null, vt(item.organisation)), " now? Its requests ask you again. The policy itself does not change."), h("div", { class: "actions" }, cancel, go));
  };
}

/** One automatic approval: what it is, how long it stays on, Renew… and Turn off. */
export function autoApprovalRow(item: AutoApproval, seconds: number, deps: KindDeps): HTMLElement {
  const slot = h("div", { class: "auto-slot" });
  const state: Child = item.off
    ? h("strong", null, "Turned off")
    : item.live && item.expires_at > 0
      ? ["On for another ", untilEl(item.expires_at)]
      : item.expires_at > 0
        ? h("strong", null, "Lapsed")
        : "No time limit yet";
  return h(
    "article",
    { class: `row auto-approval${item.live ? "" : " lapsed"}`, "data-id": "auto-" + item.id, "data-auto": item.id },
    h("h3", null, h("bdi", null, vt(item.what))),
    h(
      "dl",
      { class: "facts" },
      fact("Organisation", h("bdi", null, vt(item.organisation))),
      fact("Kind", item.kind === "cloudflare" ? "Cloudflare scope marked automatic" : "Command template approved automatically"),
      fact("Status", h("span", { class: "auto-state" }, state)),
      item.armed_at > 0 ? fact("Time limit from", vt(ARMED_BY[item.armed_by] ?? item.armed_by)) : null,
    ),
    h(
      "div",
      { class: "actions" },
      item.live ? h("button", { type: "button", class: "btn deny", "data-act": "off", on: { click: turnOff(deps, item, slot) } }, "Turn off") : null,
      h("button", { type: "button", class: "btn approve", "data-act": "renew", on: { click: renew(deps, item, seconds, slot) } }, "Renew…"),
    ),
    slot,
  );
}

/** The "Automatic approvals" list: one line of explanation, then a row for each setting. */
export function autoApprovalList(view: AutoApprovalView, deps: KindDeps): Child[] {
  const rows = [...view.items].sort((a, b) => a.organisation.localeCompare(b.organisation) || a.what.localeCompare(b.what));
  return [
    h("p", { class: "muted auto-explainer" }, autoExplainer(view.seconds)),
    ...(rows.length ? rows.map((x) => autoApprovalRow(x, view.seconds, deps)) : [h("p", { class: "empty" }, "No policy approves anything without asking you.")]),
  ];
}
