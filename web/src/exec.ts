// A command bound into the certificate (kind "exec", docs/EXEC.md §5): its approval card, the
// summary and choice on the decision sheet, and the confirmation block drawn from the signed
// text. Rendering only: what is signed is checked in canonical.ts and flows.ts.

import { approvalCard, fact, moreBelow } from "./card";
import { EXEC_ONCE, type ExecFacts } from "./canonical";
import { cardFindings, findingsBlock, flaggedWords, type Finding } from "./cmdcheck";
import { h, type Child } from "./dom";
import { MAX_STDIN, flagSentence, isHigh } from "./execspec";
import { stdinBytes } from "./flows";
import { duration, isPlainName, visibleText as vt } from "./format";
import type { PendingItem } from "./types";

/** One box per word, each value isolated; an empty word shows as ''. Words a high or warn
 * finding of the command analysis points into are marked (and say so to a screen reader). */
export function commandWords(argv: readonly string[], small = false, flagged: ReadonlySet<number> = new Set()): HTMLElement {
  return h(
    "span",
    { class: `exec-cmd${small ? " small" : ""}`, "aria-label": "Command, word by word" },
    argv.map((w, i) => [
      i ? " " : "",
      h(
        "bdi",
        { class: `exec-word${w === "" ? " empty" : ""}${flagged.has(i) ? " flagged" : ""}`, ...(flagged.has(i) ? { title: `word ${i + 1}: see what the command analysis found` } : {}) },
        w === "" ? "''" : vt(w),
      ),
    ]),
  );
}

/** The stdin bytes of a card, or null when there are none or they cannot be read. */
function cardStdin(b64: string | null | undefined): Uint8Array | null {
  try {
    const b = stdinBytes(b64 ?? "");
    return b.length ? b : null;
  } catch {
    return null;
  }
}

/** The analysis block of a card or a confirmation. */
export function analysisView(fs: readonly Finding[], argv: readonly string[], stdin: Uint8Array | null): HTMLElement | null {
  return findingsBlock(fs, argv, stdin);
}

/** What stdin shows: text when it is printable UTF-8 (newlines and tabs allowed), otherwise
 * its size and digest. On a card the text is in a box that scrolls, with a line under it when
 * there is more than the box shows; `whole` (the confirmation) puts all of it on the page, so
 * the passkey button comes after the last line. */
export function stdinView(b64: string | null | undefined, sha: string, whole = false): HTMLElement | null {
  let bytes: Uint8Array;
  try {
    bytes = stdinBytes(b64 ?? "");
  } catch {
    return h("p", { class: "warn" }, "The stdin bytes are not readable: this page will not sign this.");
  }
  if (!bytes.length) return h("p", { class: "muted exec-stdin none" }, "Reads nothing on stdin.");
  let text: string | null = null;
  try {
    const s = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (/^[\p{L}\p{M}\p{N}\p{P}\p{S} \n\t]*$/u.test(s)) text = s;
  } catch {
    text = null;
  }
  const head = h("p", { class: "exec-stdin-head" }, `Reads ${bytes.length} byte${bytes.length === 1 ? "" : "s"} on stdin`, bytes.length > MAX_STDIN ? " (over the limit)" : "", ", SHA-256 ", h("span", { class: "mono" }, vt(sha)), ":");
  if (text === null) return h("div", { class: "exec-stdin binary" }, head, h("p", { class: "warn" }, "Binary data: it cannot be shown as text. Approve only if you know these exact bytes."));
  return h("div", { class: "exec-stdin" }, head, h("pre", { class: `exec-stdin-text${whole ? " whole" : ""}` }, vt(text)), moreBelow(text, 8, whole));
}

/** The risk flags in this page's own words, never colour alone. */
export function flagLines(flags: readonly string[]): HTMLElement | null {
  if (!flags.length) return null;
  return h("ul", { class: "exec-flags" }, flags.map((f) => h("li", { class: `exec-flag ${f === "indirect" ? "note" : "warn"}` }, vt(flagSentence(f)))));
}

/** Template line on the card: which template matched, or why it did not decide. */
function templateLine(p: PendingItem): HTMLElement | null {
  const x = p.exec;
  if (!x?.template) return null;
  const name = x.template_name || x.template;
  return h("p", { class: "exec-template" }, "Matches the command template ", h("bdi", { class: "mono" }, vt(name)), x.template_note ? [" — ", h("span", { class: "muted" }, vt(x.template_note))] : ".");
}

export interface ExecCardHooks {
  approve(p: PendingItem): void;
  deny(p: PendingItem): void;
  agentSays(p: PendingItem): HTMLElement;
  until(iso: string): HTMLElement;
  since(iso: string): HTMLElement;
  ref(id: string): string;
  heading(p: PendingItem): Child;
  /** An ordinary command approved from its card (its choices, the ready button and the text it
   * signs; decision 261210-140000-01). Absent: "Approve…" opens the sheet. */
  ready?: { controls: Child[]; approve: HTMLElement; after: Child[] };
}

/** A pending command: red when it is in the high tier. */
/** aqmasd's own exec helper: only the bastion's root target ([bastion] exec) has it (the
 * broker refuses it for any configured target), so a signed exec_helper of this path means the
 * command runs as root on aqmas itself (decision 261206-160000-01). */
export const AQMAS_SELF_HELPER = "/usr/local/bin/aqmasd";

/** The red block of a command that runs as root on aqmas itself. */
export function aqmasSelfBlock(): HTMLElement {
  return h(
    "div",
    { class: "root-block aqmas-self", role: "group", "aria-label": "Root on aqmas itself" },
    h("p", { class: "root-band" }, "ROOT ON AQMAS ITSELF"),
    h(
      "p",
      { class: "root-consequences" },
      "This command runs as root on the bastion that runs aqmas. Root there can read every credential that is open, mint certificates for the whole fleet and replace aqmas itself. Approve it only if you understand every word of it.",
    ),
  );
}

export function execCard(p: PendingItem, k: ExecCardHooks): HTMLElement {
  const x = p.exec;
  const flags = x?.exec_flags ?? [];
  const high = p.risk === "high" || x?.tier === "high" || isHigh(flags);
  const odd = !isPlainName(p.requesting_host) || (x && (!isPlainName(x.login_user) || !isPlainName(x.target_host)));
  const findings = cardFindings(x?.analysis);
  const self = x?.exec_helper === AQMAS_SELF_HELPER;
  return approvalCard({
    kind: self ? "Command on aqmas" : "Command",
    high: self ? "ROOT ON AQMAS" : high ? "High risk" : undefined,
    host: p.requesting_host,
    address: p.requesting_address,
    ref: k.ref(p.id),
    expires: k.until(p.expires_at),
    className: "exec",
    setId: typeof p.scoped_facts?.set_id === "string" ? p.scoped_facts.set_id : undefined,
    attrs: { "data-id": p.id, "data-tier": high ? "high" : "ordinary", "aria-label": `Command request from ${vt(p.requesting_host)}` },
    above: [k.heading(p)],
    what: ["On ", h("bdi", { class: "host" }, vt(x?.target_host ?? "?")), " as ", h("bdi", { class: "user" }, vt(x?.login_user ?? "?"))],
    warnings: [
    self ? aqmasSelfBlock() : null,
    commandWords(x?.argv ?? [], false, flaggedWords(findings)),
    x?.cwd ? h("p", null, "In directory ", h("bdi", { class: "mono" }, vt(x.cwd))) : null,
    (x?.env ?? []).length ? h("ul", { class: "exec-env" }, (x?.env ?? []).map((e) => h("li", null, "Environment ", h("bdi", { class: "mono" }, vt(e))))) : null,
    x ? stdinView(x.stdin, x.stdin_sha256) : null,
    x ? analysisView(findings, x.argv, cardStdin(x.stdin)) : null,
    x?.analysis_refused
      ? h("p", { class: "warn exec-refused" }, "aqmas now refuses this command (it was asked before an upgrade): it can only be denied. ", h("span", { class: "muted" }, vt(x.analysis_refused)))
      : null,
    flagLines(flags),
    high ? h("p", { class: "warn" }, "High risk: needs this tap every time. No template, window, batch or standing rule can approve it.") : null,
    templateLine(p),
    odd ? h("p", { class: "warn" }, "A name here contains unusual characters. Check it letter by letter.") : null,
    h("p", { class: "muted" }, "Output goes to ", h("bdi", { class: "host-name" }, vt(p.requesting_host)), `. ${EXEC_ONCE}`),
    ],
    facts: [
      x ? fact("Address", h("bdi", null, vt(x.target_address)), ` · port ${x.target_port}`) : null,
      x ? fact("Principal", h("bdi", null, vt(x.principal))) : null,
      x ? fact("Key", h("span", { class: "mono" }, vt(x.key_fingerprint))) : null,
      p.similar_recent > 0 ? fact("Similar", p.similar_recent === 1 ? "this command once before (7 days)" : `this command ${p.similar_recent} times before (7 days)`) : null,
      fact("Asked", k.since(p.created_at)),
    ],
    reason: k.agentSays(p),
    controls: k.ready?.controls,
    actions: [
      h("button", { class: "btn deny", type: "button", on: { click: () => k.deny(p) } }, "Deny…"),
      k.ready?.approve ?? h("button", { class: "btn approve", type: "button", disabled: !x || !!x.analysis_refused, on: { click: () => k.approve(p) } }, high ? "Approve high-risk command…" : "Approve…"),
    ],
    after: k.ready?.after,
  });
}

/** The decision sheet's summary of a pending command. */
export function execSummary(p: PendingItem): HTMLElement {
  const x = p.exec;
  return h(
    "div",
    { class: "summary" },
    h("p", { class: "target" }, "On ", h("bdi", { class: "host" }, vt(x?.target_host ?? "?")), " as ", h("bdi", { class: "user" }, vt(x?.login_user ?? "?"))),
    x?.exec_helper === AQMAS_SELF_HELPER ? aqmasSelfBlock() : null,
    commandWords(x?.argv ?? [], false, flaggedWords(cardFindings(x?.analysis))),
    x ? analysisView(cardFindings(x.analysis), x.argv, cardStdin(x.stdin)) : null,
    flagLines(x?.exec_flags ?? []),
    h("p", null, "Command requested by ", h("bdi", { class: "host-name" }, vt(p.requesting_host)), " ", h("span", { class: "addr" }, vt(p.requesting_address))),
  );
}

/** "Don't ask again for exactly this command": standing_seconds choices within the binding's
 * limits (scoped facts), for the ordinary tier only. Empty when none can be offered. */
export function standingChoices(p: PendingItem): number[] {
  const f = p.scoped_facts;
  const x = p.exec;
  if (!f || !x || !f["offers_standing"] || isHigh(x.exec_flags ?? []) || x.tier === "high" || p.risk === "high") return [];
  const cap = Number(f["max_standing_hours"] ?? 0) * 3600;
  // The same 1, 6 and 24 hour steps as every other kind (issue #23), and the class maximum
  // when it is longer (an owner device may have up to 30 days).
  const out = [0, 3600, 6 * 3600, 24 * 3600].filter((s) => s <= cap);
  if (cap > 86400) out.push(cap);
  const def = Number(f["standing_default"] ?? 0);
  if (def > 0 && def <= cap && !out.includes(def)) out.push(def);
  return out.sort((a, b) => a - b);
}

/** The sheet's choice for a pending command: approve (the certificate lives one minute), and
 * for the ordinary tier whether to stop asking for exactly this command. */
export function execChoice(p: PendingItem, onContinue: () => void): { title: HTMLElement; body: Child[]; go: HTMLButtonElement; read(): { standing_seconds: number } } {
  const choices = standingChoices(p);
  const set = choices.length > 1
    ? h(
        "fieldset",
        { class: "chips" },
        h("legend", null, "Don't ask again for exactly this command (", h("bdi", null, vt(p.requesting_host)), ", same address)"),
        choices.map((s) => h("label", { class: "chip" }, h("input", { type: "radio", name: "standing", value: String(s), checked: s === 0 }), h("span", null, s === 0 ? "No" : `for ${duration(s)}`))),
      )
    : null;
  const go = h("button", { class: "btn approve", type: "button", "data-autofocus": "" }, "Continue");
  go.addEventListener("click", onContinue);
  const high = p.risk === "high" || p.exec?.tier === "high" || isHigh(p.exec?.exec_flags ?? []);
  return {
    title: h("h2", { id: "sheet-title" }, high ? "Approve a high-risk command" : "Approve this command"),
    body: [
      execSummary(p),
      p.exec ? stdinView(p.exec.stdin, p.exec.stdin_sha256) : null,
      h("p", { class: "muted" }, EXEC_ONCE),
      set,
      high ? h("p", { class: "warn" }, "High risk: there is no “don't ask again” for it.") : null,
    ],
    go,
    read: () => ({ standing_seconds: Number(set?.querySelector<HTMLInputElement>("input:checked")?.value ?? 0) }),
  };
}

/** The confirmation's command block, drawn from the SIGNED text only. */
export function execConfirmBlock(f: ExecFacts, stdinB64: string | undefined): HTMLElement {
  return h(
    "div",
    { class: `exec-block${f.high ? " high" : ""}`, role: "group", "aria-label": "The command" },
    f.helper === AQMAS_SELF_HELPER ? aqmasSelfBlock() : null,
    commandWords(f.argv, false, flaggedWords(f.analysis)),
    f.cwd ? h("p", null, "In directory ", h("bdi", { class: "mono" }, vt(f.cwd))) : null,
    f.env.length ? h("ul", { class: "exec-env" }, f.env.map((e) => h("li", null, "Environment ", h("bdi", { class: "mono" }, vt(e))))) : null,
    f.object === "request" ? stdinView(stdinB64 ?? "", f.stdinSHA256, true) : null,
    f.object === "request" ? analysisView(f.analysis, f.argv, cardStdin(stdinB64)) : null,
  );
}
