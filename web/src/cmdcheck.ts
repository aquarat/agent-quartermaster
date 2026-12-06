// The static command analysis's findings (internal/cmdcheck, docs/EXEC.md §5.1) as the page
// shows and signs them. The page cannot run the analysis itself (it reads shell scripts with a
// Go parser); it checks that the signed findings are well-formed for the command they are about,
// shows them in this page's own words (cmdcheckcodes.json, byte-identical to the broker's
// table), and requires the flag "analysis" exactly when one of them is high. The analysis can
// only raise the tier: a broker that drops a finding loses its words on the card, never a flag
// the page derives itself.

import { h } from "./dom";
import { visibleText as vt } from "./format";
// Byte-identical to internal/cmdcheck/codes.json (a Go test compares them).
import table from "./cmdcheckcodes.json";

export type Severity = "info" | "warn" | "high";

/** One finding as signed (exec_analysis) and as the card carries it (api.ExecFinding). */
export interface Finding {
  code: string;
  severity: Severity;
  /** The argv word it points into; -1 for stdin. */
  word: number;
  /** Byte offsets in that word (or in stdin). */
  start: number;
  end: number;
}

export const STDIN_WORD = -1;
export const MAX_FINDINGS = 32;

const CODES = table.codes as Record<string, { severity: string; words: string }>;

/** This page's words for a code. */
export function findingWords(code: string): string {
  return Object.hasOwn(CODES, code) ? CODES[code]!.words : `unknown finding ${code}`;
}

/** A code's own severity ("" for an unknown code). */
export function severityOf(code: string): string {
  return Object.hasOwn(CODES, code) ? CODES[code]!.severity : "";
}

const str = (s: string) => JSON.stringify(s).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");

/** cmdcheck.Encode: a compact JSON array of {code, severity, word, start, end}; "[]" for none. */
export function encodeFindings(fs: readonly Finding[]): string {
  return `[${fs.map((f) => `{"code":${str(f.code)},"severity":${str(f.severity)},"word":${f.word},"start":${f.start},"end":${f.end}}`).join(",")}]`;
}

const utf8 = new TextEncoder();

function compare(a: Finding, b: Finding): number {
  if (a.word !== b.word) return a.word - b.word;
  if (a.start !== b.start) return a.start - b.start;
  if (a.end !== b.end) return a.end - b.end;
  return a.code < b.code ? -1 : a.code > b.code ? 1 : 0;
}

/** cmdcheck.Decode: the signed exec_analysis text, checked against the command it is about.
 * Throws an Error naming the problem. */
export function decodeFindings(text: unknown, argv: readonly string[], stdinBytes: number): Finding[] {
  let v: unknown;
  try {
    v = typeof text === "string" && text.length <= 16 << 10 ? JSON.parse(text) : null;
  } catch {
    v = null;
  }
  if (!Array.isArray(v)) throw new Error("exec_analysis is not a list of findings");
  const out: Finding[] = [];
  for (const x of v as unknown[]) {
    if (x === null || typeof x !== "object" || Array.isArray(x)) throw new Error("exec_analysis is not a list of findings");
    const o = x as Record<string, unknown>;
    if (Object.keys(o).join(",") !== "code,severity,word,start,end") throw new Error("exec_analysis is not canonical");
    const { code, severity, word, start, end } = o;
    if (typeof code !== "string" || typeof severity !== "string" || severityOf(code) !== severity || severity === "refuse")
      throw new Error(`exec_analysis: unknown code or wrong severity ${JSON.stringify(code)}`);
    if (![word, start, end].every((n) => typeof n === "number" && Number.isSafeInteger(n))) throw new Error("exec_analysis: invalid span");
    const w = word as number, s = start as number, e = end as number;
    let size: number;
    if (w === STDIN_WORD) {
      if (stdinBytes <= 0) throw new Error("exec_analysis: a finding points at stdin, and there is none");
      size = stdinBytes;
    } else {
      if (w < 0 || w >= argv.length) throw new Error("exec_analysis: a finding points outside the command");
      size = utf8.encode(argv[w]!).length;
    }
    if (s < 0 || s > e || e > size) throw new Error("exec_analysis: a finding's span is outside its word");
    out.push({ code, severity: severity as Severity, word: w, start: s, end: e });
  }
  if (out.length > MAX_FINDINGS || encodeFindings(out) !== text) throw new Error("exec_analysis is not canonical");
  for (let i = 1; i < out.length; i++) if (compare(out[i - 1]!, out[i]!) >= 0) throw new Error("exec_analysis is not canonical");
  return out;
}

/** A high finding: the request carries the flag "analysis". */
export function anyHigh(fs: readonly Finding[]): boolean {
  return fs.some((f) => f.severity === "high");
}

/** The card's findings (api.ExecFinding) without their server-side words. */
export function cardFindings(l: ReadonlyArray<Finding & { message?: string }> | null | undefined): Finding[] {
  return (l ?? []).map((f) => ({ code: f.code, severity: f.severity, word: f.word, start: f.start, end: f.end }));
}

/** The text a finding points at: the bytes of its span, decoded (null when they are not whole
 * UTF-8 characters). */
export function spanText(f: Finding, argv: readonly string[], stdin: Uint8Array | null): string | null {
  const bytes = f.word === STDIN_WORD ? stdin : f.word >= 0 && f.word < argv.length ? utf8.encode(argv[f.word]!) : null;
  if (!bytes || f.start < 0 || f.end > bytes.length || f.start > f.end) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes.slice(f.start, f.end));
  } catch {
    return null;
  }
}

/** Where a finding points, in words: "word 3", "stdin, line 2". */
export function findingPlace(f: Finding, stdin: Uint8Array | null): string {
  if (f.word !== STDIN_WORD) return `word ${f.word + 1}`;
  let line = 1;
  if (stdin) for (let i = 0; i < f.start && i < stdin.length; i++) if (stdin[i] === 10) line++;
  return `stdin, line ${line}`;
}

const GROUPS: Array<{ severity: Severity; title: string }> = [
  { severity: "high", title: "High risk" },
  { severity: "warn", title: "Check" },
  { severity: "info", title: "Note" },
];

/** The findings, grouped by severity, each in this page's words with the exact text it points
 * at (every character, wrapped). null when there are none. */
export function findingsBlock(fs: readonly Finding[], argv: readonly string[], stdin: Uint8Array | null): HTMLElement | null {
  if (!fs.length) return null;
  return h(
    "div",
    { class: "exec-findings", role: "group", "aria-label": "What the command analysis found" },
    h("p", { class: "exec-findings-head" }, "The command analysis found:"),
    GROUPS.map((g) => {
      const l = fs.filter((f) => f.severity === g.severity);
      if (!l.length) return null;
      return h(
        "section",
        { class: `exec-finding-group ${g.severity}` },
        h("h4", null, `${g.title} (${l.length})`),
        h(
          "ul",
          null,
          l.map((f) => {
            const text = spanText(f, argv, stdin);
            return h(
              "li",
              { class: `exec-finding ${f.severity}`, "data-code": f.code, "data-word": String(f.word) },
              h("span", { class: "exec-finding-words" }, vt(sentence(findingWords(f.code)))),
              " ",
              h("span", { class: "muted" }, `(${findingPlace(f, stdin)}${text === null || text === "" ? "" : ":"}`),
              text === null || text === "" ? h("span", { class: "muted" }, ")") : [" ", h("bdi", { class: "exec-finding-at mono" }, vt(text)), h("span", { class: "muted" }, ")")],
            );
          }),
        ),
      );
    }),
  );
}

function sentence(w: string): string {
  return w.charAt(0).toUpperCase() + w.slice(1) + ".";
}

/** The argv words a high or warn finding points into (for marking them in the command). */
export function flaggedWords(fs: readonly Finding[]): Set<number> {
  return new Set(fs.filter((f) => f.severity !== "info" && f.word !== STDIN_WORD).map((f) => f.word));
}
