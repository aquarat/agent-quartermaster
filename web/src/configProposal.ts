// A configuration proposal on its maintenance card (task config-apply, docs/API.md
// "Configuration proposals", decision 261206-150000-01). The card shows the whole difference
// between the file on the machine and the proposed file, every line, against the current file
// only when its SHA-256 is the old_sha256 the owner signs (the runner checks the same digest).
import type { Api } from "./api";
import { h, replace } from "./dom";
import { explainError } from "./flows";
import { visibleText as vt } from "./format";

export interface ConfigFile {
  text: string;
  sha256: string;
  path: string;
  max_bytes: number;
}

export type DiffLine = { op: " " | "-" | "+"; text: string };

/** The line difference of a and b (longest common subsequence; files are at most 32 KiB). */
export function lineDiff(a: string, b: string): DiffLine[] {
  const x = a.split("\n"),
    y = b.split("\n");
  const n = x.length,
    m = y.length;
  // lcs[i][j]: the LCS length of x[i:] and y[j:], in one flat array.
  const lcs = new Uint32Array((n + 1) * (m + 1));
  for (let i = n - 1; i >= 0; i--)
    for (let j = m - 1; j >= 0; j--) lcs[i * (m + 1) + j] = x[i] === y[j] ? lcs[(i + 1) * (m + 1) + j + 1]! + 1 : Math.max(lcs[(i + 1) * (m + 1) + j]!, lcs[i * (m + 1) + j + 1]!);
  const out: DiffLine[] = [];
  let i = 0,
    j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && x[i] === y[j]) {
      out.push({ op: " ", text: x[i]! });
      i++;
      j++;
    } else if (i < n && (j === m || lcs[(i + 1) * (m + 1) + j]! >= lcs[i * (m + 1) + j + 1]!)) out.push({ op: "-", text: x[i++]! });
    else out.push({ op: "+", text: y[j++]! });
  }
  return out;
}

async function sha256Hex(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** The difference view: changed lines with three lines of context, the rest folded but
 * countable; every changed character visible (wrapped, never cut). */
export function diffView(lines: DiffLine[]): HTMLElement {
  const keep = new Set<number>();
  lines.forEach((l, i) => {
    if (l.op !== " ") for (let k = Math.max(0, i - 3); k <= Math.min(lines.length - 1, i + 3); k++) keep.add(k);
  });
  const rows: HTMLElement[] = [];
  let skipped = 0;
  const flush = () => {
    if (skipped) rows.push(h("div", { class: "diff-skip muted" }, `… ${skipped} unchanged line${skipped === 1 ? "" : "s"} …`));
    skipped = 0;
  };
  lines.forEach((l, i) => {
    if (!keep.has(i)) {
      skipped++;
      return;
    }
    flush();
    rows.push(h("div", { class: `diff-line diff-${l.op === "+" ? "add" : l.op === "-" ? "del" : "ctx"}` }, h("span", { class: "diff-op", "aria-hidden": "true" }, l.op), h("span", { class: "diff-text" }, vt(l.text) || " ")));
  });
  flush();
  const added = lines.filter((l) => l.op === "+").length,
    removed = lines.filter((l) => l.op === "-").length;
  return h("div", { class: "config-diff-file", role: "group", "aria-label": `Configuration difference: ${added} lines added, ${removed} removed` }, h("p", { class: "muted" }, `${added} line${added === 1 ? "" : "s"} added, ${removed} removed.`), h("div", { class: "diff-body mono" }, rows));
}

/** The proposal's difference, loaded for the card. params are the signed parameters. */
export function configProposalPanel(api: Api, params: Record<string, unknown>): HTMLElement {
  const box = h("div", { class: "config-proposal" }, h("p", { class: "muted" }, "Loading the current configuration file…"));
  const old = String(params["old_sha256"] ?? ""),
    next = String(params["config"] ?? "");
  (async () => {
    const cur = await api.configFile!();
    if ((await sha256Hex(cur.text)) !== cur.sha256) throw new Error("the broker's file and its digest disagree");
    if (cur.sha256 !== old) {
      replace(box, h("p", { class: "error" }, "The configuration file on the machine is no longer the one this proposal was made against: approving it would be refused. Dismiss it and ask for a new proposal."), h("details", null, h("summary", null, "The proposed file"), h("pre", { class: "cmd" }, vt(next))));
      return;
    }
    replace(box, h("p", null, "Every change to ", h("code", null, vt(cur.path)), ":"), diffView(lineDiff(cur.text, next)), h("details", null, h("summary", null, "The whole proposed file"), h("pre", { class: "cmd" }, vt(next))));
  })().catch((e: unknown) => replace(box, h("p", { class: "error" }, vt(`Could not show the difference: ${explainError(e)}. Do not approve what you cannot see.`))));
  return box;
}
