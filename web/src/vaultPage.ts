// Vault: the write-only form, reveal, signer keys and signing approvals
// (docs/API.md "Vault", docs/SIGNING.md). All logic and every canonical check is in vault.ts;
// this file only draws. Text from the server or a file goes in as text nodes through
// visibleText; values the owner types or reveals live in form controls and <pre> text nodes
// and are dropped on hide, save, navigation and pagehide.
import { type Api } from "./api";
import { approvalCard, fact, moreBelow, reasonBox } from "./card";
import { type Child, append, asIs, h, replace } from "./dom";
import { reasonField } from "./reason";
import type { ActionChoice, ActionTarget } from "./flows";
import { countdown, duration, newestFirst, visibleText as vt } from "./format";
import { type SealView } from "./sealPanel";
import { askedAt, type QueueItem } from "./queue";
import { readyCeremony } from "./readyCard";
import {
  BIN_SECONDS,
  type DeletedSet,
  type DeleteResult,
  type Edit,
  type Entry,
  MAX_FILE_BYTES,
  MAX_TOTAL_BYTES,
  fileNameProblem,
  isFile,
  keyFromFileName,
  sizeWords,
  suggestFileName,
  type Scheme,
  type SecretResult,
  type SignRequest,
  type SignerResult,
  type SshKeyResult,
  limitOptions,
  ruleSteps,
  ruleWords,
  ruleMaxSeconds,
  signingPerHour,
  standingCapMost,
  sshCommentProblem,
  sshDefaultComment,
  vaultDelete,
  vaultPurge,
  vaultRestore,
  vaultSshHandout,
  vaultSshKeyCreate,
  secretMetaProblem,
  standingCap,
  vaultSecretConvert,
  vaultSecretCreate,
  vaultStandingCap,
  vaultSSHStandingRevoke,
  type SSHStanding,
  type VaultOrg,
  type VaultSet,
  type VaultState,
  editChanges,
  hexPreview,
  itemMessage,
  blockReason,
  blockedNames,
  nameProblem,
  newSetId,
  parseDotenv,
  revokeEndsRule,
  validateEntries,
  vaultCommit,
  vaultPolicy,
  vaultRename,
  vaultReveal,
  vaultSignDecision,
  vaultSignerCreate,
} from "./vault";
import type { Authenticator } from "./webauthn";

const REVEAL_SECONDS = 60;
export const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const TITLE_RE = /^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/;
/** A slug suggestion from a display name ("Staging env" → "staging-env"). */
export function slugify(title: string): string {
  return title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
}

export interface VaultHost {
  api: Api;
  auth: Authenticator;
  /** Reload state after something was applied. */
  changed(): void;
  /** Open the catalogue sheet (create organisation, service or empty set). */
  propose?(target: ActionTarget, choice: ActionChoice): void;
  /** The broker's "don't ask again" ceiling in seconds ([ttl] rule_max_hours; the vault state's
   * rule_max_seconds): the most an item's limit may be set to. */
  ruleMax?(): number;
}

/** The ceiling an item's limit may be set to on this page (24 hours when the host gives none). */
export const hostRuleMax = (host: VaultHost) => host.ruleMax?.() ?? 86400;

export const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
const message = (e: unknown) => vt(e instanceof Error ? e.message : String(e));

export function btn(label: string, cls: string, click: (ev: MouseEvent) => void): HTMLButtonElement {
  return h("button", { class: "btn " + cls, type: "button", on: { click } }, label);
}
/** Saves bytes as a file named `name`: a Blob and an object URL that is revoked ten seconds
 * after the download starts. The bytes are never put in the page as text. */
export function download(name: string, bytes: Uint8Array): void {
  const url = URL.createObjectURL(new Blob([bytes as Uint8Array<ArrayBuffer>], { type: "application/octet-stream" }));
  const a = h("a", { hidden: true });
  a.href = url;
  a.download = name;
  a.rel = "noopener";
  document.body.append(a);
  try {
    a.click();
  } finally {
    a.remove();
    // Not at once: Safari and older Firefox cancel a download whose URL is revoked before
    // it has started reading the Blob.
    window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
}
export function copyButton(text: () => string, label = "Copy"): HTMLButtonElement {
  const b = btn(label, "small", async () => {
    try {
      await navigator.clipboard.writeText(text());
      b.textContent = "Copied";
    } catch {
      b.textContent = "Copy failed: select the text";
    }
    window.setTimeout(() => (b.textContent = label), 2000);
  });
  return b;
}
/** A full digest in groups of eight, wrapping between groups; never truncated. */
function digest(hexText: string): HTMLElement {
  const el = h("span", { class: "mono digest" });
  for (let i = 0; i < hexText.length; i += 8) el.append(h("span", null, vt(hexText.slice(i, i + 8))), " ");
  return el;
}
function scopeHeading(orgTitle: string, serviceTitle: string, setTitle: string): HTMLElement {
  return h("h3", { class: "vault-scope" }, h("bdi", null, vt(orgTitle)), " › ", h("bdi", null, vt(serviceTitle)), " › ", h("bdi", null, vt(setTitle)));
}
/** Time until a purge: "6 days 23 hours", "5 hours", "12 min", "a moment". */
export function timeLeft(ms: number): string {
  if (ms <= 0) return "a moment";
  const hrs = Math.ceil(ms / 3_600_000);
  if (hrs < 2) return duration(Math.max(60, Math.round(ms / 1000)));
  const d = Math.floor(hrs / 24), hh = hrs % 24;
  const days = d === 1 ? "1 day" : `${d} days`, hours = hh === 1 ? "1 hour" : `${hh} hours`;
  return d === 0 ? hours : hh === 0 ? days : `${days} ${hours}`;
}
function bytes(n: number): string {
  return n < 0 ? "size not given" : n === 1 ? "1 byte" : `${n.toLocaleString("en-GB")} bytes`;
}

/** Two steps, as everywhere in this app: the server's canonical is checked against the
 * choice first (prepare), then one button starts the passkey prompt inside its own tap. */
/** Disables every control under root except those in `except`, and returns the undo. While a
 * ceremony is open the inputs it was built from must not move: the confirmation describes the
 * choice captured at the click, and so does the text the passkey signs. */
function freeze(root: HTMLElement, except: HTMLElement): () => void {
  // A ready button keeps its own state (ready.ts): thawing it could offer one still preparing.
  const els = [...root.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | HTMLButtonElement>("input,textarea,select,button")].filter((el) => !except.contains(el) && !el.disabled && !el.classList.contains("ready-tap"));
  for (const el of els) el.disabled = true;
  return () => {
    for (const el of els) el.disabled = false;
  };
}

/** `before` must describe the captured choice only (never read live inputs): it runs after an
 * asynchronous round trip. `frozen` is the form the choice came from. */
/** `reason`: the decision refuses what an agent asked for, so the owner may give a reason
 * that the agent is shown (not signed; passed to `tap`). */
export function ceremony<T>(slot: HTMLElement, auth: Authenticator, confirmLabel: string, cls: string, prepare: () => Promise<{ detail: string; opens?: string[]; tap(a: Authenticator, note?: string): Promise<T> }>, before: (detail: string) => Child[], done: (out: T) => void, cancelled?: () => void, frozen?: HTMLElement, reason?: boolean): void {
  const error = h("p", { class: "error", role: "alert" });
  const thaw = frozen ? freeze(frozen, slot) : () => {};
  const stop = cancelled;
  cancelled = () => {
    thaw();
    stop?.();
  };
  replace(slot, h("p", { class: "muted", role: "status" }, "Checking with aqmas…"));
  prepare().then(
    (p) => {
      const why = reason ? reasonField() : null;
      const go = btn(confirmLabel, cls + " confirm", async () => {
        go.disabled = true;
        error.textContent = "";
        try {
          const out = await p.tap(auth, why?.value() || undefined);
          replace(slot);
          thaw();
          done(out);
        } catch (e) {
          replace(slot, h("p", { class: "error", role: "alert" }, "Not applied: ", message(e), ". Nothing changed; start again."));
          cancelled?.();
        }
      });
      replace(
        slot,
        h(
          "div",
          { class: "vault-confirm" },
          ...before(p.detail),
          p.opens?.length ? h("ul", { class: "open-lines" }, p.opens.map((l) => h("li", null, vt(l)))) : null,
          h("p", { class: "hint muted" }, "Checked: the text your passkey signs describes exactly this."),
          why?.el ?? null,
          h("div", { class: "actions" }, btn("Cancel", "", () => (replace(slot), cancelled?.())), go),
          error,
        ),
      );
      go.focus();
    },
    (e) => {
      replace(slot, h("p", { class: "error", role: "alert" }, message(e)));
      cancelled?.();
    },
  );
}

// ---- signing requests and grants (queue page and Admin) ----

function schemeOf(state: VaultState, id: string): Scheme | undefined {
  return state.schemes.find((s) => s.id === id);
}

/** A request to use an SSH key: logins through `aqmas ssh-agent` (the key stays in aqmas), or
 * the private key itself handed out (red: it leaves aqmas for good). No artifacts. */
function sshCard(host: VaultHost, seal: SealView, state: VaultState, req: SignRequest): HTMLElement {
  const set = state.sets.find((s) => s.set_id === req.set);
  const handout = req.use === "ssh-handout";
  const live = req.status === "approved";
  const slot = h("div", { class: "vault-slot" });
  const [orgTitle = "?", serviceTitle = "?", setTitle = "?"] = set ? [set.org_title, set.service_title, set.set_title] : req.title.split(" / ");
  const base = {
    kind: handout ? (live ? "Private key hand-out approved" : "Private key hand-out request") : live ? "SSH login grant" : "SSH key request",
    high: handout ? "The private key leaves aqmas" : "High risk",
    host: req.host,
    address: req.address,
    ref: req.id.slice(-6).toUpperCase(),
    className: "sign-card ssh-card" + (handout ? " key-leaves" : ""),
    setId: req.set,
    attrs: { "data-id": req.id } as Record<`data-${string}`, string>,
    above: [handout ? h("p", { class: "root-band" }, "THE PRIVATE KEY LEAVES AQMAS") : null, scopeHeading(orgTitle, serviceTitle, setTitle), h("p", { class: "mono" }, vt(req.path))],
  };
  if (!set || set.kind !== "ssh-key" || (req.use !== "ssh-agent" && req.use !== "ssh-handout"))
    return approvalCard({ ...base, what: h("p", { class: "target error" }, "This page does not know that SSH key or kind of request. Reload; do not approve."), actions: [] });
  const keyName = () => h("bdi", null, vt(set.set_title));
  const hostName = () => h("bdi", null, vt(req.host));
  const what = handout
    ? h("p", { class: "target ssh-ask bad" }, "Host ", hostName(), " asks for the private key of ", keyName(), " itself. Once delivered it is a file on that host: it cannot be recalled, and logins with it no longer pass through aqmas.")
    : h("p", { class: "target ssh-ask" }, "Host ", hostName(), " asks to log in over SSH with key ", keyName(), ". The key stays in aqmas, which answers each login.");
  const facts = [fact("Key", h("span", { class: "mono" }, vt(set.fingerprint ?? "")), set.comment ? h("span", { class: "muted" }, " · ", h("bdi", null, vt(set.comment))) : null)];
  const reason = reasonBox(req.reason);
  const revoke = (text: string) => btn("Revoke…", "deny", () => ceremony(slot, host.auth, "Revoke with passkey", "deny", () => vaultSignDecision(host.api, seal, set, req, "sign-revoke", 0, 0, location.hostname), () => [h("p", null, text)], () => host.changed()));
  if (live)
    return approvalCard({
      ...base,
      what,
      facts,
      reason,
      more: [
        h(
          "p",
          { class: "warn" },
          handout ? "Approved: the host can collect the private key, once. Ends in " : `${req.rule ? "Approved without asking you, by a “don't ask again” rule. " : ""}${req.used} of ${req.max_signatures} logins used. Until it ends, this host can log in with this key wherever its public line is installed. Ends in `,
          h("span", null, countdown(req.not_after)),
          ".",
        ),
      ],
      actions: [revoke(handout ? "Withdraws the approval if the key was not collected yet. A key already collected stays with the host." : "Ends this grant now. Sessions already open stay open." + revokeEndsRule(state, req))],
      after: [slot],
    });
  const minutes = h("input", { type: "number", class: "text num", id: `sg-min-${req.id}`, inputmode: "numeric" });
  const count = h("input", { type: "number", class: "text num", id: `sg-max-${req.id}`, inputmode: "numeric" });
  const blunt = h("p", { class: handout ? "bad" : "warn" });
  // "Don't ask again" (issue #23): SSH logins only, up to the key's own limit (off by default).
  const cap = handout ? 0 : Math.min(set.standing_cap_seconds ?? 0, ruleMaxSeconds(state));
  const again = againSelect("ssh-standing", req.id, cap);
  const choice = () => (handout ? { ttl: 0, max: 1, standing: 0 } : { ttl: Math.round(Number(minutes.value) * 60), max: Math.round(Number(count.value)), standing: Number(again.value) });
  const grantText = (c: { ttl: number; max: number; standing: number }) =>
    handout
      ? `Hand out the private key of ${set.set_title} to ${req.host}, once. It leaves aqmas and cannot be recalled; to end its use, remove its public line wherever it is installed.`
      : `SSH logins with key ${set.set_title} from host ${req.host} for ${duration(c.ttl)}: at most ${c.max} login${c.max === 1 ? "" : "s"}, to any server that accepts its public line. Each one is logged.${c.ttl > req.soft_cap_seconds ? " BEYOND SOFT CAP." : ""}${c.standing > 0 ? ` DON'T ASK AGAIN for ${duration(c.standing)}: the same request from ${req.host} at ${req.address} gets the same logins without asking you (you can stop it on Approvals).` : ""}`;
  const describe = () => (blunt.textContent = vt(grantText(choice())));
  const controls: Child[] = [];
  if (!handout) {
    const maxMin = Math.max(1, Math.floor(req.ttl_seconds / 60));
    minutes.value = String(maxMin);
    minutes.min = "1";
    minutes.max = String(maxMin);
    count.value = String(req.max_signatures);
    count.min = "1";
    count.max = String(req.max_signatures);
    for (const el of [minutes, count]) el.addEventListener("input", describe);
    again.addEventListener("change", describe);
    controls.push(h("div", { class: "sign-limits" }, h("label", { for: minutes.id }, "Minutes (at most ", String(maxMin), ") ", minutes), h("label", { for: count.id }, "Logins (at most ", String(req.max_signatures), ") ", count)));
    if (cap > 0) controls.push(h("div", { class: "sign-limits" }, h("label", { for: again.id }, "Next time ", again)));
  }
  describe();
  controls.push(blunt);
  let card: HTMLElement;
  const actionsOf = () => card.querySelector<HTMLElement>(".actions")!;
  const decide = (action: "sign-approve" | "sign-deny") => {
    const c = action === "sign-approve" ? choice() : { ttl: 0, max: 0, standing: 0 };
    if (action === "sign-approve" && !handout && !(c.ttl >= 60 && c.ttl <= req.ttl_seconds && c.max >= 1 && c.max <= req.max_signatures)) {
      replace(slot, h("p", { class: "error", role: "alert" }, "Choose limits within what was asked for."));
      return;
    }
    actionsOf().hidden = true;
    const text = action === "sign-approve" ? grantText(c) : "Deny this request. The key is not used.";
    ceremony(
      slot,
      host.auth,
      action === "sign-deny" ? "Deny with passkey" : handout ? "Hand out with passkey" : "Approve with passkey",
      action === "sign-deny" || handout ? "deny" : "approve",
      () => vaultSignDecision(host.api, seal, set, req, action, c.ttl, c.max, location.hostname, c.standing),
      () => [h("p", { class: action === "sign-deny" ? "muted" : handout ? "bad" : "warn" }, vt(text))],
      () => host.changed(),
      () => (actionsOf().hidden = false),
      card,
      action === "sign-deny",
    );
  };
  // SSH logins are approved from the card, prepared beforehand (decision 261210-140000-01).
  // Handing out the private key keeps its own confirmation: it cannot be recalled.
  const rc = handout
    ? null
    : readyCeremony({
        auth: host.auth,
        label: "Approve with passkey",
        prepare: async () => {
          const c = choice();
          if (!(c.ttl >= 60 && c.ttl <= req.ttl_seconds && c.max >= 1 && c.max <= req.max_signatures)) throw Error("Choose limits within what was asked for");
          return vaultSignDecision(host.api, seal, set, req, "sign-approve", c.ttl, c.max, location.hostname, c.standing);
        },
        done: () => host.changed(),
      });
  if (rc)
    for (const el of [minutes, count, again])
      for (const ev of ["input", "change"])
        el.addEventListener(ev, () => {
          card.setAttribute("data-chosen", "");
          rc.ready.invalidate();
        });
  card = approvalCard({
    ...base,
    what,
    facts,
    reason,
    controls,
    actions: [btn("Deny…", "deny", () => decide("sign-deny")), rc ? rc.ready.button : btn("Hand out the private key…", "deny", () => decide("sign-approve"))],
    after: rc ? [rc.ready.alerts, rc.ready.status, rc.error, rc.ready.details, slot] : [slot],
  });
  return card;
}

/** The "don't ask again" steps a limit allows (vault.ts ruleSteps). */
export { ruleSteps };

/** "Next time": just this once, or a "don't ask again" rule up to the key's limit. */
function againSelect(cls: string, id: string, cap: number): HTMLSelectElement {
  const again = h("select", { class: `text ${cls}`, id: `sg-again-${id}` }, h("option", { value: "0" }, "Just this once"));
  for (const s of ruleSteps(cap)) again.append(h("option", { value: String(s) }, `Don't ask again for ${duration(s)}`));
  return again;
}

/** The most artifacts one request a signing rule approves may carry (the broker's). */
export const MAX_RULE_ARTIFACTS = 16;

/** What a signing rule allows, in the owner's words (issue #23). */
export const anythingSigned = (perHour: number) => `The host can have anything signed with this key, up to ${perHour} signatures an hour, until the rule ends.`;

function signCard(host: VaultHost, seal: SealView, state: VaultState, req: SignRequest): HTMLElement {
  if (req.use !== undefined) return sshCard(host, seal, state, req);
  const set = state.sets.find((s) => s.set_id === req.set);
  const scheme = schemeOf(state, req.scheme);
  const timed = req.ttl_seconds > 0;
  const live = req.status === "approved";
  const slot = h("div", { class: "vault-slot" });
  const [orgTitle = "?", serviceTitle = "?", setTitle = "?"] = set ? [set.org_title, set.service_title, set.set_title] : req.title.split(" / ");
  const base = {
    kind: live ? "Signing grant" : "Signature request",
    high: timed ? "Signs anything for a while" : undefined,
    host: req.host,
    address: req.address,
    ref: req.id.slice(-6).toUpperCase(),
    className: "sign-card",
    setId: req.set,
    attrs: { "data-id": req.id } as Record<`data-${string}`, string>,
    above: [scopeHeading(orgTitle, serviceTitle, setTitle), h("p", { class: "mono" }, vt(req.path))],
  };
  if (!set || !scheme) return approvalCard({ ...base, what: h("p", { class: "target error" }, "This page does not know that signer or scheme. Reload; do not approve."), actions: [] });
  const items = h("ol", { class: "sign-items" });
  for (const it of req.items) {
    const li = h(
      "li",
      null,
      h("div", { class: "sign-file" }, h("bdi", { class: "mono" }, vt(it.name)), h("span", { class: "muted" }, " · ", bytes(it.size))),
    );
    if (scheme.input === "sha512") {
      // The signature covers the SHA-512 only. aqmas never sees the file, so the SHA-256 is
      // the requester's word and must not be what the owner compares.
      li.append(
        h("div", { class: "sign-digest" }, h("span", { class: "sign-label" }, "SHA-512 · this is what gets signed"), digest(it.sha512 ?? "")),
        h("div", { class: "sign-digest minor" }, h("span", { class: "sign-label" }, "SHA-256 · requester's claim, NOT covered by the signature"), digest(it.sha256)),
      );
    } else li.append(h("div", { class: "sign-digest" }, h("span", { class: "sign-label" }, "SHA-256"), digest(it.sha256)));
    if (it.message !== undefined) {
      const pre = h("pre", { class: "mono sign-bytes" }, "checking…");
      li.append(h("details", null, h("summary", null, "The bytes that get signed"), pre));
      itemMessage(it).then(
        (m) => {
          pre.textContent = m ? hexPreview(m) : "";
          // Rows of 16 bytes: say so when there are more than the box shows.
          const more = moreBelow(pre.textContent, 9);
          if (more) pre.after(more);
        },
        () => {
          pre.textContent = "These bytes do NOT match the SHA-256 above. Do not approve.";
          pre.classList.add("error");
        },
      );
    }
    items.append(li);
  }
  const what = h("p", { class: "target sign-ask" }, "Host ", h("bdi", null, vt(req.host)), " asks aqmas to sign with ", h("bdi", null, vt(set.set_title)), ".");
  const facts = [fact("Scheme", vt(scheme.title), h("span", { class: "muted" }, " · signs ", vt(scheme.signed))), fact("Key", digest(set.fingerprint ?? ""))];
  const more = [h("p", { class: "sign-count" }, live ? "Asked for with:" : req.items.length === 1 ? "One artifact:" : `${req.items.length} artifacts:`), items];
  const reason = reasonBox(req.reason);
  if (live) {
    const left = h("span", null, countdown(req.not_after));
    return approvalCard({
      ...base,
      what,
      facts,
      more: [
        ...more,
        h(
          "p",
          { class: timed ? "warn" : "muted" },
          (req.rule ? "Approved without asking you, by a “don't ask again” rule. " : "") +
            (timed
              ? `${req.used} of ${req.max_signatures} signatures used. Until it ends, this host can have anything signed with this key. Ends in `
              : "Approved for exactly these artifacts, once. Waiting for the host to collect; ends in "),
          left,
          ".",
        ),
      ],
      reason,
      actions: [btn("Revoke…", "deny", () => ceremony(slot, host.auth, "Revoke with passkey", "deny", () => vaultSignDecision(host.api, seal, set, req, "sign-revoke", 0, 0, location.hostname), () => [h("p", null, "Ends this signing grant now. Signatures already made stay valid." + revokeEndsRule(state, req))], () => host.changed()))],
      after: [slot],
    });
  }

  // Pending: what approving would allow, with limits that can only be lowered.
  const minutes = h("input", { type: "number", class: "text num", id: `sg-min-${req.id}`, inputmode: "numeric" });
  const count = h("input", { type: "number", class: "text num", id: `sg-max-${req.id}`, inputmode: "numeric" });
  const once = h("input", { type: "checkbox", id: `sg-once-${req.id}` });
  const blunt = h("p", { class: "warn" });
  // "Don't ask again" for signing (the signing rule, issue #23): only when the key's own limit
  // is on (off by default) and the broker sets an hourly cap on what a rule signs.
  const perHour = signingPerHour(state);
  const cap = perHour > 0 ? Math.min(set.standing_cap_seconds ?? 0, ruleMaxSeconds(state)) : 0;
  const again = againSelect("sign-standing", req.id, cap);
  const choice = () => {
    const standing = cap > 0 ? Number(again.value) : 0;
    if (!timed || once.checked) return { ttl: 0, max: req.items.length, standing };
    return { ttl: Math.round(Number(minutes.value) * 60), max: Math.round(Number(count.value)), standing };
  };
  const ruleText = (standing: number) =>
    standing > 0
      ? ` DON'T ASK AGAIN for ${duration(standing)}: later single-use signing requests from ${req.host} at ${req.address} are signed without asking you, WHATEVER THEY CONTAIN (at most ${MAX_RULE_ARTIFACTS} artifacts a request). ${anythingSigned(perHour)} A time-boxed request (--ttl) still asks. You can stop it on Approvals.`
      : "";
  const grantText = (c: { ttl: number; max: number; standing: number }) =>
    (c.ttl === 0
      ? `Single use: aqmas signs exactly ${req.items.length === 1 ? "this artifact" : "these artifacts"}, once, and nothing else.`
      : `Time-boxed: up to ${c.max} signatures over ANYTHING this host submits for ${duration(c.ttl)}, not only the artifacts above. Each one is logged.${c.ttl > req.soft_cap_seconds ? " BEYOND SOFT CAP." : ""}`) + ruleText(c.standing);
  const describe = () => {
    const c = choice();
    minutes.disabled = count.disabled = once.checked;
    blunt.className = c.ttl === 0 && c.standing === 0 ? "muted" : "warn";
    blunt.textContent = vt(grantText(c));
  };
  const controls: Child[] = [];
  if (timed) {
    const maxMin = Math.max(1, Math.floor(req.ttl_seconds / 60));
    minutes.value = String(maxMin);
    minutes.min = "1";
    minutes.max = String(maxMin);
    count.value = String(req.max_signatures);
    count.min = "1";
    count.max = String(req.max_signatures);
    for (const el of [minutes, count, once]) for (const ev of ["input", "change"]) el.addEventListener(ev, describe);
    controls.push(
      h(
        "div",
        { class: "sign-limits" },
        h("label", { for: minutes.id }, "Minutes (at most ", String(maxMin), ") ", minutes),
        h("label", { for: count.id }, "Signatures (at most ", String(req.max_signatures), ") ", count),
        h("label", { class: "check", for: once.id }, once, " Only these artifacts, once"),
      ),
    );
  }
  if (cap > 0) {
    again.addEventListener("change", describe);
    controls.push(
      h("div", { class: "sign-limits" }, h("label", { for: again.id }, "Next time ", again)),
      h("p", { class: "hint muted" }, "After a broker restart or Close all, a rule waits until your next tap on this key. A change of the key, the host's admission or the organisation's policy ends it."),
    );
  }
  describe();
  controls.push(blunt);
  let card: HTMLElement;
  const actionsOf = () => card.querySelector<HTMLElement>(".actions")!;
  const decide = (action: "sign-approve" | "sign-deny") => {
    const c = action === "sign-approve" ? choice() : { ttl: 0, max: 0, standing: 0 };
    if (action === "sign-approve" && c.ttl !== 0 && !(c.ttl >= 60 && c.ttl <= req.ttl_seconds && c.max >= 1 && c.max <= req.max_signatures)) {
      replace(slot, h("p", { class: "error", role: "alert" }, "Choose limits within what was asked for."));
      return;
    }
    actionsOf().hidden = true;
    // The panel states the choice captured at this click (c), which is what gets signed.
    const text = action === "sign-approve" ? grantText(c) : "Deny this request. Nothing is signed.";
    ceremony(
      slot,
      host.auth,
      action === "sign-approve" ? "Approve with passkey" : "Deny with passkey",
      action === "sign-approve" ? "approve" : "deny",
      () => vaultSignDecision(host.api, seal, set, req, action, c.ttl, c.max, location.hostname, c.standing, perHour),
      () => [h("p", { class: action === "sign-approve" && (c.ttl !== 0 || c.standing > 0) ? "warn" : "muted" }, vt(text))],
      () => host.changed(),
      () => (actionsOf().hidden = false),
      card,
      action === "sign-deny",
    );
  };
  // Approve is ready from the card (decision 261210-140000-01): the text for the limits as they
  // are now is prepared before the click; a change of limits prepares again.
  const rc = readyCeremony({
    auth: host.auth,
    label: "Approve with passkey",
    prepare: async () => {
      const c = choice();
      if (c.ttl !== 0 && !(c.ttl >= 60 && c.ttl <= req.ttl_seconds && c.max >= 1 && c.max <= req.max_signatures)) throw Error("Choose limits within what was asked for");
      return vaultSignDecision(host.api, seal, set, req, "sign-approve", c.ttl, c.max, location.hostname, c.standing, perHour);
    },
    done: () => host.changed(),
  });
  if (timed || cap > 0)
    for (const el of [minutes, count, once, again])
      for (const ev of ["input", "change"])
        el.addEventListener(ev, () => {
          card.setAttribute("data-chosen", "");
          rc.ready.invalidate();
        });
  card = approvalCard({
    ...base,
    what,
    facts,
    more,
    reason,
    controls,
    actions: [btn("Deny…", "deny", () => decide("sign-deny")), rc.ready.button],
    after: [rc.ready.alerts, rc.ready.status, rc.error, rc.ready.details, slot],
  });
  return card;
}

/** Signature requests and live signing grants, as Approvals page items. */
export function signItems(host: VaultHost, seal: SealView, state: VaultState): QueueItem[] {
  return [
    ...state.requests.map((r) => ({ id: r.id, at: askedAt(r.id), waiting: r.status === "pending", data: r, card: () => signCard(host, seal, state, r) })),
    // "Don't ask again" rules for SSH logins and signing (issue #23): a rule's ID is its request's.
    ...(state.ssh_standing ?? []).map((st) => ({ id: "sshrule-" + st.id, at: askedAt(st.id), waiting: false, data: st, card: () => sshRuleCard(host, seal, state, st) })),
  ];
}

/** A live "don't ask again" rule for SSH logins or signing with a key, with Revoke (a tap). */
function sshRuleCard(host: VaultHost, seal: SealView, state: VaultState, st: SSHStanding): HTMLElement {
  const set = state.sets.find((s) => s.set_id === st.set);
  const sign = st.kind === "sign";
  const slot = h("div", { class: "vault-slot" });
  const until = new Date(st.expires_at).toLocaleString("en-GB");
  const used = `used ${st.uses} time${st.uses === 1 ? "" : "s"} so far`;
  const card = h(
    "article",
    { class: `card ssh-rule${sign ? " sign-rule" : ""}`, "data-rule": st.id },
    h("h3", null, vt(`${st.path} · ${st.host} · don't ask again`)),
    h(
      "p",
      { class: sign ? "warn" : "muted" },
      vt(
        sign
          ? `Signing with this key for ${st.host} from ${st.address}: single-use requests of up to ${st.max_signatures} artifact${st.max_signatures === 1 ? "" : "s"}, whatever they contain, up to ${st.signatures_per_hour ?? 0} signatures an hour, without asking you, until ${until}; ${used}.`
          : `SSH logins with this key for ${st.host} from ${st.address}: up to ${st.max_signatures} login${st.max_signatures === 1 ? "" : "s"} for ${duration(st.max_ttl_seconds)} each time, without asking you, until ${until}; ${used}.`,
      ),
    ),
    set && set.kind === (sign ? "signer" : "ssh-key")
      ? h(
          "div",
          { class: "actions" },
          btn("Revoke…", "deny", () =>
            ceremony(slot, host.auth, "Revoke with passkey", "deny", () => vaultSSHStandingRevoke(host.api, seal, set, st, location.hostname), (d) => [h("p", null, vt(d))], () => host.changed()),
          ),
        )
      : h("p", { class: "error" }, sign ? "This page does not know that signing key. Reload." : "This page does not know that SSH key. Reload."),
    slot,
  );
  return card;
}

/** Pending signature requests, then live signing grants. */
export function signCards(host: VaultHost, seal: SealView, state: VaultState): HTMLElement[] {
  const order = (r: SignRequest) => (r.status === "pending" ? 0 : 1);
  return [...state.requests].sort((a, b) => order(a) - order(b) || newestFirst(a, b)).map((r) => signCard(host, seal, state, r));
}

// ---- the forms the Vault tab is built from (vaultView.ts draws the layout) ----

export interface Place {
  org: { id: string; slug: string; title: string };
  service: { id: string; slug: string; title: string };
}

/** The write-only editor, the signer card, the new-signer form and the reveal policy line.
 * Each returns a detached element; the Vault tab decides where it goes. */
export class VaultForms {
  private state?: VaultState;
  private seal?: SealView;
  /** Drops revealed values, typed values and pasted keys (hide, save, leaving the page). */
  private forget: (() => void)[] = [];
  /** The signer made a moment ago in this tab (its card says so). */
  created = "";

  constructor(private host: VaultHost) {}

  clearSecrets(): void {
    for (const f of this.forget.splice(0)) f();
  }

  /** Registers what a form outside this class must drop with the others (pasted tokens). */
  remember(f: () => void): void {
    this.forget.push(f);
  }

  /** The bound SealView (forms built elsewhere sign against the same epoch). */
  sealView(): SealView | undefined {
    return this.seal;
  }

  bind(state: VaultState, seal: SealView): void {
    this.state = state;
    this.seal = seal;
  }

  policyLine(org: VaultOrg): HTMLElement {
    const slot = h("div", { class: "vault-slot" });
    const next = !org.allow_reveal;
    const b = btn(next ? "Allow reveal…" : "Turn reveal off…", "small", () =>
      ceremony(
        slot,
        this.host.auth,
        next ? "Allow reveal with passkey" : "Turn reveal off with passkey",
        next ? "approve" : "deny",
        () => vaultPolicy(this.host.api, this.seal!, org, next, location.hostname),
        () => [h("p", null, "Values of ", h("bdi", null, vt(org.title)), next ? " can be shown in the Vault again, each time after a passkey tap." : " can no longer be shown in the Vault. Delivery to hosts (aqmas run) is unchanged.")],
        () => this.host.changed(),
      ),
    );
    return h("div", { class: "vault-policy-box" }, h("p", { class: "vault-policy" }, h("span", null, "Reveal in the Vault for ", h("bdi", null, vt(org.title)), ": ", h("strong", null, org.allow_reveal ? "allowed" : "off"), ". "), b), slot);
  }

  // ---- env set: write-only form and reveal ----

  editor(set: VaultSet): HTMLElement {
    const state = this.state!;
    const card = h("article", { class: "card vault-editor" });
    const slot = h("div", { class: "vault-slot" });
    const revealBox = h("div", { class: "vault-revealed" });
    const rowsBox = h("div", { class: "vault-rows" });
    const summary = h("ul", { class: "vault-changes" });
    const error = h("p", { class: "error", role: "alert" });
    const removed = new Set<string>();
    // A text row holds a typed value; a file row the bytes of a file chosen here (never shown).
    type TextRow = { name: HTMLInputElement; value: HTMLTextAreaElement; el: HTMLElement };
    type FileRow = { name: HTMLInputElement; file: HTMLInputElement; bytes: Uint8Array; el: HTMLElement };
    let rows: (TextRow | FileRow)[] = [];
    const isFileRow = (r: TextRow | FileRow): r is FileRow => "bytes" in r;
    let mode: "merge" | "import" = "merge";
    let imported = "";
    const storedFiles = new Map((set.files ?? []).map((f) => [f.name, f]));

    const edit = (): Edit => {
      const entries: Entry[] = rows
        .filter((r) => isFileRow(r) || r.name.value !== "" || r.value.value !== "")
        .map((r) => (isFileRow(r) ? { name: r.name.value.trim(), file: r.file.value.trim(), bytes: r.bytes } : { name: r.name.value.trim(), value: r.value.value }));
      // A key being replaced in the same save is not also removed: the new value wins.
      return { operation: mode, entries, remove: mode === "merge" ? [...removed].filter((n) => !entries.some((x) => x.name === n)).sort() : [] };
    };
    /** The stored files that stay after this edit, as the set limit counts them (names, file
     * names, bytes). Text values already stored are not known here: aqmas checks the rest. */
    const keptFiles = (e: Edit) => (mode === "import" ? [] : [...storedFiles.values()].filter((f) => !e.remove.includes(f.name) && !e.entries.some((x) => x.name === f.name)));
    const keptFileBytes = (e: Edit) => keptFiles(e).reduce((n, f) => n + f.name.length + f.file.length + f.size, 0);
    const refresh = () => {
      const e = edit();
      error.textContent = "";
      let changes: string[] = [];
      try {
        for (const x of e.entries) {
          const p = nameProblem(x.name);
          if (p) throw Error(`${x.name || "A key without a name"}: ${p}`);
          const fp = isFile(x) ? fileNameProblem(x.file) : null;
          if (fp) throw Error(`${x.name}: ${fp}`);
          // File names are unique in the set: the files are written into one directory.
          const taken = isFile(x) ? keptFiles(e).find((f) => f.file === x.file) : undefined;
          if (taken) throw Error(`${x.name}: ${taken.name} is already stored as ${taken.file}; choose another file name (or replace or remove ${taken.name}).`);
        }
        validateEntries(e.entries);
        const adding = e.entries.reduce((n, x) => n + (isFile(x) ? x.name.length + x.file.length + x.bytes.length : x.name.length + new TextEncoder().encode(x.value).length), 0);
        if (adding + keptFileBytes(e) > MAX_TOTAL_BYTES) throw Error(`the set would hold more than ${MAX_TOTAL_BYTES >> 10} KiB`);
        changes = e.entries.length + e.remove.length || mode === "import" ? editChanges(e, set.names).split(",").filter(Boolean) : [];
      } catch (err) {
        error.textContent = (err as Error).message
          .replace(/^unsupported or duplicate environment name$/, "Each key can appear once.")
          .replace(/^unsupported value for /, "Too long (8192 bytes at most) or not text: ")
          .replace(/^environment too large$/, "Too much text in one set (24 KiB of names and values at most).")
          .replace(/^unsupported or duplicate file name for (.*)$/, "$1: each file name can appear once in a set.")
          .replace(/^the file (.*) must hold 1 byte to (\d+) KiB$/, "$1: a file holds 1 byte to $2 KiB.")
          .replace(/^the set would hold more than (\d+) KiB$/, "Too much in one set ($1 KiB at most, files included).");
      }
      replace(
        summary,
        changes.map((c) => {
          const [name, kind] = c.split(":");
          return h("li", { class: "chg-" + kind }, h("span", { class: "mono" }, vt(name)), " ", h("span", { class: "badge" }, kind === "add" ? "added" : kind === "replace" ? "replaced" : "removed"));
        }),
      );
      save.disabled = changes.length === 0 || error.textContent !== "";
      for (const li of existing.children) {
        const n = li.getAttribute("data-name")!;
        li.classList.toggle("gone", mode === "import" ? !e.entries.some((x) => x.name === n) : removed.has(n));
      }
    };
    const addRow = (name = "", value = "") => {
      const n = h("input", { type: "text", class: "text mono kv-name", placeholder: "KEY_NAME", autocomplete: "off", spellcheck: "false", maxlength: "64", "aria-label": "Key name" });
      const v = h("textarea", { class: "mono kv-value", placeholder: "value (several lines are fine)", autocomplete: "off", spellcheck: "false", "aria-label": "Value" });
      v.rows = Math.min(8, Math.max(2, value.split("\n").length));
      n.value = name;
      v.value = value;
      const row = { name: n, value: v, el: h("div", { class: "kv-row" }) };
      row.el.append(n, v, btn("✕", "small", () => {
        v.value = "";
        rows = rows.filter((r) => r !== row);
        row.el.remove();
        if (!rows.length) {
          mode = "merge";
          imported = "";
          replace(importNote);
        }
        refresh();
      }));
      (row.el.lastChild as HTMLElement).setAttribute("aria-label", "Drop this row");
      n.addEventListener("input", refresh);
      v.addEventListener("input", refresh);
      rows.push(row);
      rowsBox.append(row.el);
      return row;
    };
    // A file entry: its key name (proposed from the file name), its file name (the one it is
    // written under on the host) and its size. The bytes stay in this tab until sealed.
    const addFileRow = (name: string, fileName: string, bytes: Uint8Array) => {
      const n = h("input", { type: "text", class: "text mono kv-name", placeholder: "KEY_NAME", autocomplete: "off", spellcheck: "false", maxlength: "64", "aria-label": "Key name" });
      const f = h("input", { type: "text", class: "text mono kv-file-name", placeholder: "file name", autocomplete: "off", spellcheck: "false", maxlength: "128", "aria-label": "File name" });
      n.value = name;
      f.value = fileName;
      const row: FileRow = { name: n, file: f, bytes, el: h("div", { class: "kv-row kv-file" }) };
      const drop = btn("✕", "small", () => {
        row.bytes.fill(0);
        rows = rows.filter((r) => r !== row);
        row.el.remove();
        refresh();
      });
      drop.setAttribute("aria-label", "Drop this file");
      row.el.append(n, h("div", { class: "kv-file-box" }, h("label", { class: "kv-file-label" }, "File name ", f), h("span", { class: "muted kv-file-size" }, sizeWords(bytes.length))), drop);
      n.addEventListener("input", () => ((n.value = n.value.toUpperCase()), refresh()));
      f.addEventListener("input", refresh);
      rows.push(row);
      rowsBox.append(row.el);
      return row;
    };
    /** Reads a chosen file into a file row (`key`: replacing that stored key). */
    const readFile = async (picked: File | undefined, key?: string) => {
      if (!picked) return;
      error.textContent = "";
      try {
        if (picked.size === 0) throw Error("That file is empty: a file entry holds 1 byte at least.");
        if (picked.size > MAX_FILE_BYTES) throw Error(`That file is ${sizeWords(picked.size)}: a file entry holds ${MAX_FILE_BYTES >> 10} KiB at most.`);
        const bytes = new Uint8Array(await picked.arrayBuffer());
        if (bytes.length === 0 || bytes.length > MAX_FILE_BYTES) throw Error("That file changed while it was read; choose it again.");
        // Replacing a stored file keeps its file name unless the owner types another.
        const row = addFileRow(key ?? keyFromFileName(picked.name), key ? (storedFiles.get(key)?.file ?? suggestFileName(picked.name)) : suggestFileName(picked.name), bytes);
        refresh();
        (key ? row.file : row.name).focus();
      } catch (e) {
        error.textContent = e instanceof Error ? e.message : String(e);
      }
    };
    const filePicker = (id: string, key?: string) => {
      // Hidden: the button beside it opens the chooser (a click on a hidden file input works).
      const input = h("input", { type: "file", id, class: "vault-file-pick", hidden: true, "aria-label": key ? `Choose a new file for ${key}` : "Choose a file to add" });
      input.addEventListener("change", () => {
        void readFile(input.files?.[0], key);
        input.value = "";
      });
      return input;
    };
    const clearRows = () => {
      for (const r of rows) {
        if (isFileRow(r)) r.bytes.fill(0);
        else r.value.value = "";
        r.name.value = "";
      }
      rows = [];
      replace(rowsBox);
      removed.clear();
      mode = "merge";
      imported = "";
      replace(importNote);
    };

    // Existing keys: names only. Their values are never fetched to draw this list.
    const canReveal = set.allow_reveal;
    const reveal = this.revealer(set, slot, revealBox);
    const existing = h("ul", { class: "vault-keys" });
    for (const name of set.names) {
      // Rename a stored key: its sealed value is delivered under the new name (one tap). A
      // name that is blocked now is withheld from every delivery until renamed or removed.
      const why = blockReason(name);
      const renameTo = h("input", { type: "text", class: "text mono key-rename", placeholder: "NEW_NAME", maxlength: "64", autocomplete: "off", spellcheck: "false", "aria-label": `New name for ${name}` });
      renameTo.addEventListener("input", () => (renameTo.value = renameTo.value.toUpperCase()));
      const renameBox = h("span", { class: "key-rename-box", hidden: true });
      renameBox.append(
        renameTo,
        btn("Review rename…", "small approve", () =>
          ceremony(
            slot,
            this.host.auth,
            "Rename with passkey",
            "approve",
            () => vaultRename(this.host.api, this.seal!, set, [[name, renameTo.value.trim()]], location.hostname),
            (detail) => [h("p", null, vt(detail))],
            () => this.host.changed(),
            refresh,
            card,
          ),
        ),
      );
      const stored = storedFiles.get(name);
      const replacePick = stored ? filePicker(`vault-replace-${set.set_id}-${name}`, name) : null;
      const rm = btn("Remove", "small", () => {
        if (removed.has(name)) removed.delete(name);
        else removed.add(name);
        rm.textContent = removed.has(name) ? "Keep" : "Remove";
        refresh();
      });
      const li = h(
        "li",
        null,
        h("span", { class: "mono key-name" }, vt(name)),
        why ? h("span", { class: "badge warn key-blocked", title: `Blocked: ${why}` }, "blocked: not delivered") : null,
        stored
          ? h("span", { class: "muted key-file" }, "file ", h("bdi", { class: "mono" }, vt(stored.file)), `, ${sizeWords(stored.size)}`)
          : h("span", { class: "muted key-dots", "aria-label": "value hidden" }, "••••••"),
        h(
          "span",
          { class: "key-actions" },
          canReveal ? btn(stored ? "Download…" : "Reveal", "small", () => reveal([name])) : null,
          // A file is replaced by another file, never edited as text.
          stored ? [btn("Replace…", "small", () => replacePick!.click()), replacePick] : btn("Replace", "small", () => addRow(name).value.focus()),
          btn("Rename…", "small", () => (renameBox.hidden = !renameBox.hidden)),
          rm,
        ),
        renameBox,
      );
      if (why) li.classList.add("blocked");
      li.setAttribute("data-name", name);
      existing.append(li);
    }

    // .env import: parsed here, shown as key names and what happens to each.
    const importNote = h("div", { class: "vault-import-note" });
    const load = async (file: File | undefined) => {
      if (!file) return;
      error.textContent = "";
      try {
        if (file.size > 64 << 10) throw Error("That file is too large for an env set.");
        const entries = parseDotenv(new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer()));
        if (!entries.length) throw Error("No assignments found in that file.");
        // A text box turns every carriage return into a line feed. Rather than store something
        // other than what the file says, leave such a value to `aqmas set import`.
        const cr = entries.find((x) => x.value.includes("\r"));
        if (cr) throw Error(`${cr.name} contains a carriage return, which this form cannot keep; convert it to line feeds or use aqmas set import`);
        clearRows();
        for (const e of entries) addRow(e.name, e.value);
        imported = file.name;
        drawImport();
        refresh();
      } catch (e) {
        replace(importNote, h("p", { class: "error", role: "alert" }, "Not imported: ", e instanceof TypeError ? "the file is not UTF-8 text" : message(e), ". Nothing was read into the form."));
      }
    };
    const drawImport = () => {
      const radio = (value: "merge" | "import", label: string) => {
        const el = h("input", { type: "radio", name: "vault-import-mode", id: "vim-" + value });
        el.checked = mode === value;
        el.addEventListener("change", () => ((mode = value), refresh()));
        return h("label", { class: "check", for: el.id }, el, " ", label);
      };
      replace(
        importNote,
        h("p", null, "From ", h("bdi", { class: "mono" }, vt(imported)), ": ", String(rows.length), rows.length === 1 ? " key." : " keys."),
        radio("merge", "Add and replace these keys; keep the others"),
        radio("import", "Replace the whole set: keys not in the file are removed"),
      );
    };
    const file = h("input", { type: "file", id: "vault-file", class: "vault-file" });
    file.accept = ".env,.txt,text/plain";
    file.addEventListener("change", () => {
      void load(file.files?.[0]);
      file.value = "";
    });
    const drop = h("label", { class: "dropzone", for: "vault-file" }, h("strong", null, "Import a .env file"), h("span", { class: "muted" }, " Drop it here or choose it. It is read in this tab; only an encrypted copy of the values leaves it."), file);
    drop.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      drop.classList.add("over");
    });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", (ev) => {
      ev.preventDefault();
      drop.classList.remove("over");
      void load(ev.dataTransfer?.files?.[0]);
    });

    const save = btn("Review and save…", "approve", () => {
      // Everything the panel shows is taken now, with the edit: the rows, the Remove and Keep
      // buttons and the import mode are frozen until the ceremony ends.
      const e = edit();
      const snapshot = summary.cloneNode(true);
      save.disabled = true;
      ceremony(
        slot,
        this.host.auth,
        "Save with passkey",
        "approve",
        () => vaultCommit(this.host.api, this.seal!, set, e, location.hostname),
        (detail) => [h("p", null, "Revision ", String(set.revision), " → ", String(set.revision + 1), e.operation === "import" ? ", replacing the whole set" : "", ". Hosts holding a release of the old revision lose it."), snapshot, h("p", { class: "hint muted" }, vt(detail))],
        () => {
          clearRows();
          for (const x of e.entries) if (isFile(x)) x.bytes.fill(0);
          else x.value = "";
          this.host.changed();
        },
        refresh,
        card,
      );
    });
    this.forget.push(() => {
      for (const r of rows) if (isFileRow(r)) r.bytes.fill(0);
      else r.value.value = "";
    });
    const addFile = filePicker(`vault-add-file-${set.set_id}`);
    append(card, [
      scopeHeading(set.org_title, set.service_title, set.set_title),
      h("p", { class: "muted" }, h("span", { class: "mono" }, vt(pathOf(set))), " · revision ", String(set.revision), " · ", set.names.length === 1 ? "1 key" : `${set.names.length} keys`),
      blockedNames(set.names).length
        ? h("p", { class: "warn vault-blocked" }, vt(`${blockedNames(set.names).length === 1 ? "1 name needs" : `${blockedNames(set.names).length} names need`} rename or drop: ${blockedNames(set.names).map((n) => `${n} (${blockReason(n)})`).join("; ")}. aqmas does not deliver a value under a blocked name.`))
        : null,
      set.names.length
        ? [
            existing,
            set.allow_reveal
              ? set.names.length > 1
                ? h("div", { class: "actions start" }, btn("Reveal all…", "small", () => reveal([...set.names].sort())))
                : null
              : h("p", { class: "hint muted" }, "Reveal is off for this organisation: values can be replaced here, not shown."),
          ]
        : h("p", { class: "empty" }, "No values yet. Add keys below or import a .env file."),
      revealBox,
      h("h4", null, "Add or replace values"),
      h("p", { class: "hint muted" }, "Write-only: what you type is encrypted in this tab for aqmas's sealed store before it is sent, and old values are never loaded into this form."),
      rowsBox,
      h(
        "div",
        { class: "actions start" },
        btn("Add a key", "small", () => addRow().name.focus()),
        btn("Add file…", "small", () => addFile.click()),
        addFile,
      ),
      h("p", { class: "hint muted vault-file-hint" }, `A file (a certificate, a key, a kubeconfig; up to ${MAX_FILE_BYTES >> 10} KiB, any bytes) is stored as it is and delivered only as a private file: its variable holds the path (aqmas run --files).`),
      drop,
      importNote,
      h("h4", null, "What will change"),
      summary,
      error,
      h("div", { class: "actions" }, save),
      slot,
    ]);
    refresh();
    return card;
  }

  // ---- "don't ask again" limit, secrets ----

  /** The set's "longest don't-ask-again": what one approval may cover, changed with a tap. */
  standingLine(set: VaultSet): HTMLElement {
    const slot = h("div", { class: "vault-slot" });
    const ssh = set.kind === "ssh-key";
    const signer = set.kind === "signer";
    const ruleMax = ruleMaxSeconds(this.state);
    // Up to the broker's ceiling (rule_max_seconds), for keys, env sets and secrets alike.
    const most = standingCapMost(set, ruleMax);
    const now = ssh || signer ? (set.standing_cap_seconds ?? 0) : standingCap(set);
    const words = (s: number) => ruleWords(s, "Off");
    const pick = h("select", { class: "text", id: `standing-cap-${set.set_id}`, "aria-label": "Longest don't ask again" });
    for (const s of limitOptions(most, now)) pick.append(h("option", { value: String(s) }, words(s)));
    pick.value = String(now);
    const go = btn("Change…", "small", () => {
      const next = Number(pick.value);
      ceremony(
        slot,
        this.host.auth,
        "Change with passkey",
        next > now ? "approve" : "deny",
        () => vaultStandingCap(this.host.api, this.seal!, set, next, location.hostname, ruleMax),
        () => [
          h(
            "p",
            null,
            next === 0
              ? "Every request for this item will ask you. "
              : signer
                ? `When you approve a signing request for this key you may choose “don't ask again” for up to ${words(next).toLowerCase()}: the same host from the same address then has ANYTHING signed with this key without asking you, up to ${signingPerHour(this.state)} signatures an hour, until that time is over. `
                : `When you approve a request for this item you may choose “don't ask again” for up to ${words(next).toLowerCase()}: the same host then gets it again without asking you until that time is over. `,
            "Rules made under the old limit end now.",
          ),
        ],
        () => this.host.changed(),
        undefined,
        box,
      );
    });
    go.disabled = true;
    pick.addEventListener("change", () => (go.disabled = Number(pick.value) === now));
    const box = h(
      "div",
      { class: "vault-policy-box vault-standing" },
      h("p", { class: "vault-policy" }, h("label", { for: pick.id }, "Longest “don't ask again” for this item: "), pick, " ", go),
      h(
        "p",
        { class: "hint muted" },
        signer
          ? `How long one approval of a signing request may cover later single-use requests from the same host and address: while the rule lives, the host can have ANYTHING signed with this key without asking you, up to ${signingPerHour(this.state)} signatures an hour and ${MAX_RULE_ARTIFACTS} artifacts a request. A time-boxed request (--ttl) still asks. Off by default: keep it off for a release key or any key whose signature matters. You still choose it on each approval; nothing is automatic until you do.`
          : ssh
          ? "How long one approval of SSH logins may cover later requests from the same host and address for this key, each for no more logins and no longer than you approved (20 grants an hour at most). Off by default: keep it off for a key that opens anything that would hurt if a host misused it. A hand-out of the private key always asks. You still choose it on each approval; nothing is automatic until you do."
          : "How long one approval may cover later requests from the same host for the same value. Keep it short or off for anything that would hurt if a host misused it; a low-risk key can have up to 24 hours. You still choose it on each approval; nothing is automatic until you do.",
      ),
      slot,
    );
    return box;
  }

  /** "Convert to secret" for an env set with exactly one key. */
  convertLine(set: VaultSet): HTMLElement | null {
    if (set.kind !== "env-set" || set.names.length !== 1) return null;
    const slot = h("div", { class: "vault-slot" });
    const name = set.names[0]!;
    const b = btn("Convert to secret…", "small", () =>
      ceremony(
        slot,
        this.host.auth,
        "Convert with passkey",
        "approve",
        () => vaultSecretConvert(this.host.api, this.seal!, set, "", "", location.hostname),
        () => [h("p", null, "This env set has one key, ", h("span", { class: "mono" }, vt(name)), ". As a secret it is shown as a single value, and hosts can also ask for it with aqmas get. The stored value and the path stay as they are.")],
        () => this.host.changed(),
      ),
    );
    return h("div", { class: "vault-policy-box vault-convert" }, h("p", { class: "vault-policy" }, h("span", null, "One key only: this could be a secret. "), b), slot);
  }

  /** Reveal for a set's keys: the confirmation, the 60 seconds on screen, the clean-up. */
  private revealer(set: VaultSet, slot: HTMLElement, revealBox: HTMLElement): (names: string[]) => void {
    let timer = 0;
    // A revealed file's bytes, zeroed when the reveal ends (they are never shown as text).
    let held: Uint8Array[] = [];
    const hide = () => {
      for (const pre of revealBox.querySelectorAll("pre")) pre.textContent = "";
      for (const b of held) b.fill(0);
      held = [];
      replace(revealBox);
      window.clearInterval(timer);
    };
    return (names: string[]) =>
      ceremony<Entry[]>(
        slot,
        this.host.auth,
        "Reveal with passkey",
        "approve",
        () => vaultReveal(this.host.api, this.seal!, set, names, location.hostname),
        () => [h("p", null, "Show ", h("span", { class: "mono" }, vt(names.join(", "))), " on this page for ", String(REVEAL_SECONDS), " seconds", names.some((n) => set.files?.some((f) => f.name === n)) ? " (a file is offered as a download, not shown)" : "", ". aqmas encrypts the answer to a key that exists only in this tab, and logs which keys were shown.")],
        (entries) => {
          hide();
          const until = Date.now() + REVEAL_SECONDS * 1000;
          const left = h("strong", null, String(REVEAL_SECONDS));
          let shown: Entry[] | null = entries;
          held = entries.filter(isFile).map((e) => e.bytes);
          const text = (i: number) => {
            const e = shown?.[i];
            return e && !isFile(e) ? e.value : "";
          };
          replace(
            revealBox,
            h("div", { class: "revealed-head" }, h("span", null, "Hidden again in ", left, " s"), btn("Hide now", "small", hide)),
            // Hiding clears the page, not the clipboard (which the page cannot clear by itself).
            entries.some((e) => !isFile(e)) ? h("p", { class: "hint muted revealed-clipboard" }, "A value you copy stays on the clipboard after it is hidden here: copy something else over it when you are done.") : null,
            entries.map((e, i) =>
              isFile(e)
                ? h(
                    "div",
                    { class: "revealed-item revealed-file" },
                    h("div", { class: "revealed-name" }, h("span", { class: "mono" }, vt(e.name)), h("span", { class: "muted" }, " file ", h("bdi", { class: "mono" }, vt(e.file)), `, ${sizeWords(e.bytes.length)}`)),
                    btn(`Download ${e.file}`, "small revealed-download", () => {
                      const f = shown?.[i];
                      if (f && isFile(f)) download(f.file, f.bytes);
                    }),
                  )
                : h("div", { class: "revealed-item" }, h("div", { class: "revealed-name" }, h("span", { class: "mono" }, vt(e.name)), copyButton(() => text(i))), h("pre", { class: "mono revealed-value", tabindex: "0" }, asIs(e.value))),
            ),
          );
          timer = window.setInterval(() => {
            const s = Math.ceil((until - Date.now()) / 1000);
            left.textContent = String(Math.max(0, s));
            if (s <= 0 || !revealBox.isConnected) {
              shown = null;
              hide();
            }
          }, 500);
          // A background tab's timers are throttled: check the deadline the moment it is seen again.
          const seen = () => {
            if (Date.now() >= until) {
              shown = null;
              hide();
            }
          };
          document.addEventListener("visibilitychange", seen);
          this.forget.push(() => (document.removeEventListener("visibilitychange", seen), (shown = null), hide()));
        },
      );
  }

  /** A secret: one value under one variable name. Reveal with its own tap; replace write-only. */
  secretView(set: VaultSet): HTMLElement {
    const name = set.names[0] ?? "";
    const card = h("article", { class: "card vault-editor vault-secret" });
    const slot = h("div", { class: "vault-slot" });
    const revealBox = h("div", { class: "vault-revealed" });
    const reveal = this.revealer(set, slot, revealBox);
    const value = h("textarea", { class: "mono kv-value", id: `secret-new-${set.set_id}`, placeholder: "new value", autocomplete: "off", spellcheck: "false", "aria-label": "New value" });
    value.rows = 2;
    const error = h("p", { class: "error", role: "alert" });
    this.forget.push(() => (value.value = ""));
    const save = btn("Review and replace…", "approve", () => {
      const entry = { name, value: value.value };
      const edit: Edit = { operation: "import", entries: [entry], remove: [] };
      error.textContent = "";
      try {
        validateEntries(edit.entries);
      } catch {
        error.textContent = "Too long (8192 bytes at most) or not text.";
        return;
      }
      save.disabled = true;
      ceremony(
        slot,
        this.host.auth,
        "Replace with passkey",
        "approve",
        () => vaultCommit(this.host.api, this.seal!, set, edit, location.hostname),
        () => [h("p", null, "Replace the value of ", h("span", { class: "mono" }, vt(name)), ": revision ", String(set.revision), " → ", String(set.revision + 1), ". Hosts holding a release of the old value lose it, and “don't ask again” rules for it end.")],
        () => {
          value.value = "";
          entry.value = "";
          this.host.changed();
        },
        () => (save.disabled = value.value === ""),
        card,
      );
    });
    save.disabled = true;
    value.addEventListener("input", () => (save.disabled = value.value === ""));
    // From 0.18.0 a secret's note and link are its description, on its own card.
    const described = !!this.state?.descriptions?.find((d) => d.set_id === set.set_id)?.description;
    let link: HTMLElement | null = null;
    if (set.url && /^https?:\/\//.test(set.url)) {
      const a = h("a", null, vt(set.url));
      a.href = set.url;
      a.rel = "noreferrer noopener";
      a.target = "_blank";
      link = a;
    }
    append(card, [
      scopeHeading(set.org_title, set.service_title, set.set_title),
      h("p", { class: "muted" }, h("span", { class: "mono" }, vt(pathOf(set))), " · secret · revision ", String(set.revision)),
      h(
        "dl",
        { class: "facts vault-secret-facts" },
        h("dt", null, "Delivered as"),
        h("dd", null, h("span", { class: "mono key-name" }, vt(name)), h("span", { class: "muted" }, " (environment variable; a host may choose another with --env)")),
        h("dt", null, "Value"),
        h("dd", null, h("span", { class: "muted key-dots", "aria-label": "value hidden" }, "••••••"), " ", set.allow_reveal ? btn("Reveal", "small", () => reveal([name])) : h("span", { class: "hint muted" }, "Reveal is off for this organisation.")),
        // From 0.18.0 the note and link are the secret's description (its own card).
        set.note && !described ? [h("dt", null, "Note"), h("dd", null, h("bdi", null, vt(set.note)))] : null,
        link && !described ? [h("dt", null, "Link"), h("dd", null, link)] : null,
      ),
      revealBox,
      h("h4", null, "Replace the value"),
      h("p", { class: "hint muted" }, "Write-only: what you type is encrypted in this tab for aqmas's sealed store before it is sent; the old value is never loaded into this form."),
      h("div", { class: "field" }, h("label", { for: value.id }, "New value"), value),
      error,
      h("div", { class: "actions" }, save),
      slot,
    ]);
    return card;
  }

  /** The new-secret form for one service. `created` gets the new set's id. */
  newSecret({ org, service }: Place, created?: (setId: string) => void, frozen?: HTMLElement): HTMLElement {
    const field = (id: string, placeholder: string, max: string, cls = "text") => h("input", { type: "text", class: cls, id, maxlength: max, placeholder, autocomplete: "off", spellcheck: "false" });
    const title = field("sec-title", "Tailnet API key", "64");
    const slug = field("sec-slug", "tailnet-api-key", "63", "text mono");
    const name = field("sec-env", "TAILNET_API_KEY", "64", "text mono");
    const note = field("sec-note", "what it is for, where it was made", "200");
    const url = field("sec-url", "https://example.com/admin/keys", "300");
    const value = h("textarea", { class: "mono kv-value", id: "sec-value", placeholder: "the value", autocomplete: "off", spellcheck: "false" });
    value.rows = 2;
    const slot = h("div", { class: "vault-slot" });
    const root = h("div", { class: "card vault-new-secret" });
    const error = h("p", { class: "error", role: "alert" });
    this.forget.push(() => (value.value = ""));
    const parent = { org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: service.id, service_slug: service.slug, service_title: service.title };
    const suggest = (t: string) => t.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "").replace(/^([0-9])/, "K$1").slice(0, 64);
    title.addEventListener("input", () => {
      if (!slug.dataset["typed"]) slug.value = slugify(title.value);
      if (!name.dataset["typed"]) name.value = suggest(title.value);
    });
    slug.addEventListener("input", () => (slug.dataset["typed"] = slug.value ? "1" : ""));
    name.addEventListener("input", () => (name.dataset["typed"] = name.value ? "1" : ""));
    const go = btn("Review…", "approve", () => {
      const t = title.value.trim();
      const problem = !SLUG_RE.test(slug.value) || !TITLE_RE.test(t) ? "Slug: lower-case letters, digits and dashes. Name: letters, digits, spaces, dot, dash, underscore." : (nameProblem(name.value) ?? (value.value === "" ? "Type or paste the value." : secretMetaProblem(note.value, url.value)));
      if (problem) {
        error.textContent = (problem.startsWith("Slug") || problem.startsWith("Type") || problem.startsWith("Note") || problem.startsWith("Link") ? "" : "Variable name: ") + problem;
        return;
      }
      error.textContent = "";
      const set = { id: newSetId(), slug: slug.value, title: t };
      const chosen = { name: name.value, value: value.value, note: note.value, url: url.value };
      ceremony<SecretResult>(
        slot,
        this.host.auth,
        "Create with passkey",
        "approve",
        async () => {
          const p = await vaultSecretCreate(this.host.api, this.seal!, parent, set, chosen.name, chosen.value, chosen.note, chosen.url, location.hostname);
          chosen.value = "";
          return p;
        },
        () => [
          scopeHeading(org.title, service.title, set.title),
          h("p", null, "One value, stored in the sealed store and delivered to a command as ", h("span", { class: "mono" }, vt(chosen.name)), ". The value was encrypted in this tab; it is not shown again without a Reveal tap."),
        ],
        (out) => {
          value.value = title.value = slug.value = name.value = note.value = url.value = "";
          created?.(out.set_id);
          this.host.changed();
        },
        undefined,
        frozen ?? root,
      );
    });
    append(root, [
      h("h3", null, "New secret in ", h("bdi", null, vt(org.title)), " › ", h("bdi", null, vt(service.title))),
      h("p", { class: "hint muted" }, "A secret is a single value, such as one API key: a host runs a command with it in one environment variable (aqmas run), or asks for the value itself (aqmas get). Several related values belong in an env set."),
      h("div", { class: "vault-selects" }, h("div", { class: "field" }, h("label", { for: "sec-title" }, "Name"), title), h("div", { class: "field" }, h("label", { for: "sec-slug" }, "Slug (in the path agents use)"), slug), h("div", { class: "field" }, h("label", { for: "sec-env" }, "Environment variable"), name)),
      h("div", { class: "field" }, h("label", { for: "sec-value" }, "Value (write-only)"), value, h("p", { class: "hint muted" }, "Encrypted in this tab for the sealed store before it is sent.")),
      h("div", { class: "vault-selects" }, h("div", { class: "field" }, h("label", { for: "sec-note" }, "Note (optional, not secret)"), note), h("div", { class: "field" }, h("label", { for: "sec-url" }, "Link (optional), e.g. where the key is managed"), url)),
      error,
      h("div", { class: "actions" }, go),
      slot,
    ]);
    return root;
  }

  // ---- signer sets ----

  private keyFacts(scheme: Scheme | undefined, hexKey: string, pem: string, fingerprint: string): HTMLElement {
    return h(
      "dl",
      { class: "facts vault-key" },
      h("dt", null, "Scheme"),
      h("dd", null, vt(scheme?.title ?? "?"), scheme ? h("div", { class: "hint muted" }, "Signs ", vt(scheme.signed), ". Signature: ", vt(scheme.output), ".") : null),
      h("dt", null, "Public key"),
      h("dd", null, h("span", { class: "mono" }, vt(hexKey)), " ", copyButton(() => hexKey, "Copy hex"), " ", copyButton(() => pem, "Copy PEM")),
      h("dt", null, "Fingerprint"),
      h("dd", null, digest(fingerprint), h("div", { class: "hint muted" }, "SHA-256 of the raw public key")),
    );
  }

  signerView(set: VaultSet): HTMLElement {
    const scheme = schemeOf(this.state!, set.scheme ?? "");
    const cmd = `aqmas sign ${pathOf(set)} --why "…" ${scheme?.input === "message" ? "manifest.bin" : "FILE..."}`;
    return h(
      "article",
      { class: "card vault-signer" },
      this.created === set.set_id ? h("p", { class: "vault-done", role: "status" }, "Created. Give verifiers the public key below; the private half is in the sealed store.") : null,
      scopeHeading(set.org_title, set.service_title, set.set_title),
      h("p", { class: "muted" }, h("span", { class: "mono" }, vt(pathOf(set))), " · signing key · ", set.origin === "imported" ? "imported" : "generated in aqmas", set.created_at ? ` · ${new Date(set.created_at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}` : "", " · ", set.signatures === 1 ? "1 signature" : `${set.signatures} signatures`, " so far"),
      this.keyFacts(scheme, set.public_hex ?? "", set.public_pem ?? "", set.fingerprint ?? ""),
      h("p", { class: "hint muted" }, "The private key stays in the sealed store. It is never delivered to a host and cannot be revealed or exported; hosts ask aqmas to sign:"),
      h("div", { class: "command" }, h("pre", null, h("code", null, cmd)), copyButton(() => cmd)),
      scheme ? h("p", { class: "hint muted" }, "Check a signature independently: ", h("span", { class: "mono" }, vt(scheme.check))) : null,
    );
  }

  /** The new-signing-key form for one service. `created` gets the new set's id. */
  newSigner({ org, service }: Place, created?: (setId: string) => void, frozen?: HTMLElement): HTMLElement {
    const state = this.state!;
    const slug = h("input", { type: "text", class: "text", id: "ns-slug", maxlength: "63", placeholder: "release-key", autocomplete: "off", spellcheck: "false" });
    const title = h("input", { type: "text", class: "text", id: "ns-title", maxlength: "64", placeholder: "Release key", autocomplete: "off" });
    const scheme = h("select", { class: "text", id: "ns-scheme" }, state.schemes.map((s) => h("option", { value: s.id }, vt(s.title))));
    const about = h("p", { class: "hint muted" });
    const describe = () => {
      const s = schemeOf(state, scheme.value);
      about.textContent = s ? `Signs ${s.signed}. Signature: ${s.output}. A key keeps its scheme for life.` : "";
    };
    scheme.addEventListener("change", describe);
    describe();
    const gen = h("input", { type: "radio", name: "ns-source", id: "ns-generate" });
    const imp = h("input", { type: "radio", name: "ns-source", id: "ns-import" });
    gen.checked = true;
    const pasted = h("textarea", { class: "mono kv-value", id: "ns-key", placeholder: "hex seed, or an unencrypted PKCS#8 / SEC1 / OpenSSH private key", autocomplete: "off", spellcheck: "false", "aria-label": "Private key to import" });
    pasted.rows = 4;
    const pasteField = h("div", { class: "field", hidden: true }, h("label", { for: "ns-key" }, "Private key (pasted once)"), pasted, h("p", { class: "hint muted" }, "Encrypted in this tab for the sealed store, then cleared from this field. aqmas shows you the matching public key before you confirm."));
    for (const el of [gen, imp]) el.addEventListener("change", () => (pasteField.hidden = !imp.checked));
    const slot = h("div", { class: "vault-slot" });
    const root = h("div", { class: "card vault-new-signer" });
    const error = h("p", { class: "error", role: "alert" });
    this.forget.push(() => (pasted.value = ""));
    const parent = { org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: service.id, service_slug: service.slug, service_title: service.title };
    const go = btn("Review…", "approve", () => {
      if (!SLUG_RE.test(slug.value) || !TITLE_RE.test(title.value)) {
        error.textContent = "Slug: lower-case letters, digits and dashes. Name: letters, digits, spaces, dot, dash, underscore.";
        return;
      }
      error.textContent = "";
      const source = imp.checked ? "import" : "generate";
      const key = imp.checked ? pasted.value : undefined;
      const picked = schemeOf(state, scheme.value);
      const set = { id: newSetId(), slug: slug.value, title: title.value };
      let shown: { publicHex: string; publicPem: string; fingerprint: string } | undefined;
      ceremony<SignerResult>(
        slot,
        this.host.auth,
        "Create with passkey",
        "approve",
        async () => {
          const p = await vaultSignerCreate(this.host.api, this.seal!, parent, set, scheme.value, source, key, location.hostname);
          pasted.value = "";
          shown = p;
          return p;
        },
        () => [
          h("p", null, source === "import" ? "aqmas read your key. Compare this public key with the one you already use before confirming:" : "aqmas generated this key pair. The private half never leaves the sealed store:"),
          scopeHeading(org.title, service.title, set.title),
          this.keyFacts(picked, shown!.publicHex, shown!.publicPem, shown!.fingerprint),
        ],
        (out) => {
          slug.value = title.value = "";
          // The new key becomes the selected item; its card carries the confirmation.
          this.created = out.set_id;
          created?.(out.set_id);
          this.host.changed();
        },
        undefined,
        // While the key waits for its tap, neither this form nor the one around it can move.
        frozen ?? root,
      );
    });
    title.addEventListener("input", () => {
      if (!slug.dataset["typed"]) slug.value = slugify(title.value);
    });
    slug.addEventListener("input", () => (slug.dataset["typed"] = slug.value ? "1" : ""));
    append(root, [
      h("h3", null, "New signing key in ", h("bdi", null, vt(org.title)), " › ", h("bdi", null, vt(service.title))),
      h("p", { class: "hint muted" }, "A signing key lives in the sealed store and is never delivered: hosts send digests and get signatures back, each one approved or covered by a time-boxed grant, each one logged."),
      h("div", { class: "vault-selects" }, h("div", { class: "field" }, h("label", { for: "ns-title" }, "Name"), title), h("div", { class: "field" }, h("label", { for: "ns-slug" }, "Slug (in the path agents use)"), slug), h("div", { class: "field" }, h("label", { for: "ns-scheme" }, "Scheme"), scheme)),
      about,
      h("div", { class: "vault-source" }, h("label", { class: "check", for: "ns-generate" }, gen, " Generate inside aqmas"), h("label", { class: "check", for: "ns-import" }, imp, " Import an existing private key")),
      pasteField,
      error,
      h("div", { class: "actions" }, go),
      slot,
    ]);
    return root;
  }

  // ---- SSH keys ----

  private sshFacts(typeTitle: string, line: string, fingerprint: string): HTMLElement {
    return h(
      "dl",
      { class: "facts vault-key" },
      h("dt", null, "Type"),
      h("dd", null, vt(typeTitle)),
      h("dt", null, "Public key"),
      h("dd", null, h("pre", { class: "mono ssh-line" }, vt(line)), copyButton(() => line, "Copy public key"), h("div", { class: "hint muted" }, "One authorized_keys line. It is public: paste it wherever this key should be accepted.")),
      h("dt", null, "Fingerprint"),
      h("dd", null, h("span", { class: "mono ssh-fp" }, vt(fingerprint)), h("div", { class: "hint muted" }, "As ssh-keygen -lf prints it")),
    );
  }
  private sshType(id: string | undefined): string {
    return this.state?.ssh_key_types?.find((t) => t.id === id)?.title ?? id ?? "?";
  }

  /** "May be handed out": changed with its own tap. */
  handoutLine(set: VaultSet): HTMLElement {
    const slot = h("div", { class: "vault-slot" });
    const on = set.handout ?? false;
    const b = btn(on ? "Stop handing out…" : "Allow hand-out…", "small", () =>
      ceremony(
        slot,
        this.host.auth,
        on ? "Turn off with passkey" : "Allow with passkey",
        on ? "approve" : "deny",
        () => vaultSshHandout(this.host.api, this.seal!, set, !on, location.hostname),
        () => [
          h(
            "p",
            { class: on ? "muted" : "bad" },
            on
              ? "The private key can no longer be handed out. Copies already handed out keep working: remove the public line where it is installed to end them."
              : "A host admitted to this organisation may then ask for the private key itself (aqmas ssh-key). Each hand-out still needs your approval on a red card, but a key that was handed out cannot be recalled.",
          ),
        ],
        () => this.host.changed(),
        undefined,
        box,
      ),
    );
    const box = h("div", { class: "vault-policy-box vault-handout" }, h("p", { class: "vault-policy" }, h("span", null, "May be handed out: ", h("strong", null, on ? "yes" : "no"), ". "), b), h("p", { class: "hint muted" }, on ? "For hosts or tools that cannot use aqmas ssh-agent. Prefer ssh-agent: the key then never leaves aqmas." : "The private key never leaves aqmas: hosts log in through aqmas ssh-agent."), slot);
    return box;
  }

  sshKeyView(set: VaultSet): HTMLElement {
    const path = pathOf(set);
    const line = set.authorized_key ?? "";
    const agent = `aqmas ssh-agent ${path} --why "…" -- git clone ssh://git@forge.example.com/owner/repo.git`;
    const out = `aqmas ssh-key ${path} --why "…" --out ~/.ssh/${set.set_slug}`;
    return h(
      "article",
      { class: "card vault-signer vault-ssh-key" },
      this.created === set.set_id ? h("p", { class: "vault-done", role: "status" }, "Created. Add the public key below where this key should be accepted; the private half is in the sealed store.") : null,
      scopeHeading(set.org_title, set.service_title, set.set_title),
      h("p", { class: "muted" }, h("span", { class: "mono" }, vt(path)), " · SSH key · ", set.origin === "imported" ? "imported" : "generated in aqmas", set.created_at ? ` · ${new Date(set.created_at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}` : "", " · ", set.signatures === 1 ? "1 login" : `${set.signatures} logins`, " so far"),
      this.sshFacts(this.sshType(set.scheme), line, set.fingerprint ?? ""),
      h("h4", null, "Where to add the public key"),
      h(
        "ul",
        { class: "ssh-where" },
        h("li", null, "A forge (Forgejo, GitHub, GitLab): as an SSH key of a user (Settings → SSH keys), or as a deploy key of one repository."),
        h("li", null, "A server: one line in ", h("span", { class: "mono" }, "~/.ssh/authorized_keys"), " of the account to log in to."),
      ),
      h("h4", null, "Use it on a host"),
      h("p", { class: "hint muted" }, "The private key stays in the sealed store. The command runs with an SSH agent that offers only this key; aqmas answers each login under a grant you approve once. It works with git, ssh, scp and rsync."),
      h("div", { class: "command" }, h("pre", null, h("code", null, agent)), copyButton(() => agent)),
      set.handout
        ? [h("p", { class: "hint bad" }, "Hand-out is on: a host may also ask for the private key itself. The approval card is red, and a key handed out cannot be recalled."), h("div", { class: "command" }, h("pre", null, h("code", null, out)), copyButton(() => out))]
        : null,
      this.handoutLine(set),
      h("p", { class: "hint muted" }, "There is no reveal and no export here. To replace a key, create a new one, install its public line, then delete this one."),
    );
  }

  /** The new-SSH-key form for one service. `created` gets the new set's id. */
  newSshKey({ org, service }: Place, created?: (setId: string) => void, frozen?: HTMLElement): HTMLElement {
    const types = this.state?.ssh_key_types?.length ? this.state.ssh_key_types : [{ id: "ssh-ed25519", title: "Ed25519", algorithm: "ssh-ed25519" }];
    const slug = h("input", { type: "text", class: "text mono", id: "sk-slug", maxlength: "63", placeholder: "deploy-key", autocomplete: "off", spellcheck: "false" });
    const title = h("input", { type: "text", class: "text", id: "sk-title", maxlength: "64", placeholder: "Deploy key", autocomplete: "off" });
    const type = h("select", { class: "text", id: "sk-type" }, types.map((t) => h("option", { value: t.id }, vt(t.title))));
    const comment = h("input", { type: "text", class: "text mono", id: "sk-comment", maxlength: "100", autocomplete: "off", spellcheck: "false" });
    const handout = h("input", { type: "checkbox", id: "sk-handout" });
    const gen = h("input", { type: "radio", name: "sk-source", id: "sk-generate" });
    const imp = h("input", { type: "radio", name: "sk-source", id: "sk-import" });
    gen.checked = true;
    const pasted = h("textarea", { class: "mono kv-value", id: "sk-key", placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----", autocomplete: "off", spellcheck: "false", "aria-label": "OpenSSH private key to import" });
    pasted.rows = 5;
    const pasteField = h("div", { class: "field", hidden: true }, h("label", { for: "sk-key" }, "OpenSSH private key (pasted once, without a passphrase)"), pasted, h("p", { class: "hint muted" }, "Encrypted in this tab for the sealed store, then cleared from this field. aqmas shows you the matching public key before you confirm. A key protected by a passphrase is refused: remove it first (ssh-keygen -p)."));
    for (const el of [gen, imp]) el.addEventListener("change", () => (pasteField.hidden = !imp.checked));
    const slot = h("div", { class: "vault-slot" });
    const root = h("div", { class: "card vault-new-signer vault-new-ssh" });
    const error = h("p", { class: "error", role: "alert" });
    this.forget.push(() => (pasted.value = ""));
    const parent = { org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: service.id, service_slug: service.slug, service_title: service.title };
    const suggest = () => {
      if (!comment.dataset["typed"]) comment.value = slug.value ? sshDefaultComment(org.slug, service.slug, slug.value) : "";
    };
    title.addEventListener("input", () => {
      if (!slug.dataset["typed"]) slug.value = slugify(title.value);
      suggest();
    });
    slug.addEventListener("input", () => {
      slug.dataset["typed"] = slug.value ? "1" : "";
      suggest();
    });
    comment.addEventListener("input", () => (comment.dataset["typed"] = comment.value ? "1" : ""));
    const go = btn("Review…", "approve", () => {
      const t = title.value.trim();
      if (!SLUG_RE.test(slug.value) || !TITLE_RE.test(t)) {
        error.textContent = "Slug: lower-case letters, digits and dashes. Name: letters, digits, spaces, dot, dash, underscore.";
        return;
      }
      const cp = sshCommentProblem(comment.value);
      if (cp) {
        error.textContent = cp;
        return;
      }
      if (imp.checked && !pasted.value.trim()) {
        error.textContent = "Paste the private key to import.";
        return;
      }
      error.textContent = "";
      const set = { id: newSetId(), slug: slug.value, title: t };
      const chosen = { scheme: type.value, source: (imp.checked ? "import" : "generate") as "import" | "generate", privateKey: imp.checked ? pasted.value : undefined, comment: comment.value, handout: handout.checked };
      let shown: { authorizedKey: string; fingerprint: string } | undefined;
      ceremony<SshKeyResult>(
        slot,
        this.host.auth,
        "Create with passkey",
        "approve",
        async () => {
          const p = await vaultSshKeyCreate(this.host.api, this.seal!, parent, set, chosen, location.hostname);
          pasted.value = "";
          chosen.privateKey = undefined;
          shown = p;
          return p;
        },
        () => [
          h("p", null, chosen.source === "import" ? "aqmas read your key. Compare this public key with the one you already use before confirming:" : "aqmas generated this key pair. The private half never leaves the sealed store:"),
          scopeHeading(org.title, service.title, set.title),
          this.sshFacts(this.sshType(chosen.scheme), shown!.authorizedKey, shown!.fingerprint),
          chosen.handout ? h("p", { class: "bad" }, "May be handed out: a host may ask for the private key itself; each hand-out needs your approval on a red card and cannot be recalled.") : h("p", { class: "muted" }, "Not handed out: hosts log in through aqmas ssh-agent only."),
        ],
        (out) => {
          slug.value = title.value = comment.value = "";
          handout.checked = false;
          this.created = out.set_id;
          created?.(out.set_id);
          this.host.changed();
        },
        undefined,
        frozen ?? root,
      );
    });
    append(root, [
      h("h3", null, "New SSH key in ", h("bdi", null, vt(org.title)), " › ", h("bdi", null, vt(service.title))),
      h("p", { class: "hint muted" }, "An SSH key pair for a machine or forge you add its public key to. The private half lives in the sealed store; hosts log in through aqmas (aqmas ssh-agent), each use approved or covered by a time-boxed grant, each one logged."),
      h("div", { class: "vault-selects" }, h("div", { class: "field" }, h("label", { for: "sk-title" }, "Name"), title), h("div", { class: "field" }, h("label", { for: "sk-slug" }, "Slug (in the path agents use)"), slug), h("div", { class: "field" }, h("label", { for: "sk-type" }, "Key type"), type)),
      h("div", { class: "field" }, h("label", { for: "sk-comment" }, "Comment (the end of the public line; plain ASCII)"), comment),
      h("div", { class: "vault-source" }, h("label", { class: "check", for: "sk-generate" }, gen, " Generate in aqmas"), h("label", { class: "check", for: "sk-import" }, imp, " Paste an existing OpenSSH private key")),
      pasteField,
      h("label", { class: "check", for: "sk-handout" }, handout, " May be handed out"),
      h("p", { class: "hint muted" }, "Off: the private key never leaves aqmas. On: a host may also ask for the key file itself, for a tool that cannot use an SSH agent; a key handed out cannot be recalled. You can change this later."),
      error,
      h("div", { class: "actions" }, go),
      slot,
    ]);
    return root;
  }

  // ---- delete, and the bin ----

  /** Delete on an item's page: one tap moves it to the bin. */
  deleteLine(set: VaultSet, done?: (out: DeleteResult) => void): HTMLElement {
    const slot = h("div", { class: "vault-slot" });
    const days = Math.round((this.state?.bin_seconds ?? BIN_SECONDS) / 86400);
    const b = btn("Delete…", "deny small", () =>
      ceremony<DeleteResult>(
        slot,
        this.host.auth,
        "Delete with passkey",
        "deny",
        () => vaultDelete(this.host.api, this.seal!, set, location.hostname),
        () => [
          h("p", null, "Delete ", h("span", { class: "mono" }, vt(pathOf(set))), "?"),
          h(
            "ul",
            { class: "delete-effects" },
            h("li", null, "Agents cannot use it from this tap on: to them it no longer exists."),
            h("li", null, "Its grants, “don't ask again” rules and requests waiting for you end now."),
            h("li", null, `It stays under Vault → Deleted for ${days} days, where you can restore it (without those grants and rules) or purge it. After that aqmas destroys it for good.`),
            h("li", null, "The path is free for a new item at once."),
          ),
        ],
        (out) => {
          done?.(out);
          this.host.changed();
        },
        undefined,
        box,
      ),
    );
    const box = h("article", { class: "card vault-delete" }, h("h4", null, "Delete this item"), h("p", { class: "hint muted" }, `Moves it to Vault → Deleted: unusable at once, restorable for ${days} days, then destroyed.`), h("div", { class: "actions start" }, b), slot);
    return box;
  }

  /** Vault → Deleted: every binned item with Restore and Purge now. */
  deletedList(): HTMLElement {
    const list = this.state?.deleted ?? [];
    const root = h("div", { class: "vault-deleted" });
    if (!list.length) {
      root.append(h("p", { class: "empty" }, "Nothing is in the bin."));
      return root;
    }
    const KIND: Record<string, string> = { "env-set": "Env set", secret: "Secret", signer: "Signing key", "ssh-key": "SSH key" };
    root.append(h("p", { class: "hint muted" }, "Deleted items are unusable and wait here until aqmas destroys them. Restore puts an item back as it was, without its former grants and “don't ask again” rules."));
    for (const d of [...list].sort((a, b) => b.deleted_at - a.deleted_at)) {
      const slot = h("div", { class: "vault-slot" });
      const card = h("article", { class: "card deleted-item" });
      card.setAttribute("data-id", d.set_id);
      const restore = btn("Restore…", "approve small", () =>
        ceremony(slot, this.host.auth, "Restore with passkey", "approve", () => vaultRestore(this.host.api, this.seal!, d, location.hostname), () => [h("p", null, "Restore ", h("span", { class: "mono" }, vt(pathOf(d))), " as it was. Hosts can ask for it again; its former grants and “don't ask again” rules do not come back.")], () => this.host.changed(), undefined, card),
      );
      restore.disabled = d.path_taken;
      const purge = btn("Purge now…", "deny small", () =>
        ceremony(
          slot,
          this.host.auth,
          "Purge with passkey",
          "deny",
          () => vaultPurge(this.host.api, this.seal!, d, location.hostname),
          () => [h("p", { class: "bad" }, "Destroy ", h("span", { class: "mono" }, vt(pathOf(d))), " for good, now. Its sealed contents and its bucket are deleted from the store. This cannot be undone."), h("p", { class: "hint muted" }, "A backup of the store made before this moment still contains the sealed item.")],
          () => this.host.changed(),
          undefined,
          card,
        ),
      );
      append(card, [
        scopeHeading(d.org_title, d.service_title, d.set_title),
        h("p", { class: "muted" }, h("span", { class: "mono" }, vt(pathOf(d))), " · ", KIND[d.kind] ?? vt(d.kind), d.kind === "env-set" || d.kind === "secret" ? ` · revision ${d.revision}` : ""),
        h(
          "dl",
          { class: "facts" },
          h("dt", null, "Deleted"),
          h("dd", null, h("time", { datetime: new Date(d.deleted_at).toISOString() }, new Date(d.deleted_at).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" })), " by ", h("bdi", null, vt(d.deleted_by || "the owner"))),
          h("dt", null, "Destroyed in"),
          h("dd", { class: "deleted-left" }, timeLeft(d.purge_at - Date.now())),
          d.names.length ? [h("dt", null, "Keys"), h("dd", null, h("span", { class: "mono" }, vt(d.names.join(", "))))] : null,
          d.fingerprint ? [h("dt", null, "Fingerprint"), h("dd", null, h("span", { class: "mono" }, vt(d.fingerprint)))] : null,
        ),
        d.path_taken ? h("p", { class: "warn" }, "Another item has the path ", h("span", { class: "mono" }, vt(pathOf(d))), " now, so this one cannot be restored. Delete that item first, or purge this one.") : null,
        h("div", { class: "actions" }, restore, purge),
        slot,
      ]);
      root.append(card);
    }
    return root;
  }
}
