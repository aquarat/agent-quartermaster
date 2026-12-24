// What the page needs of internal/execspec (docs/EXEC.md): the rules on argv, cwd and env, the
// risk flags, the canonical list encodings that go into the owner's signed text, and the
// command-template rules. A mirror of the Go code: the page recomputes everything it shows and
// refuses to sign when the server's text disagrees with its own derivation.

import type { ExecParam, ExecTemplate } from "./types";
// Byte-identical to internal/execspec/classify.json (a Go test compares them).
import classify from "./execclassify.json";

export const CERT_PROFILE = "source-address;force-command";
export const CERT_SECONDS = 60;
export const MAX_WORDS = 64;
export const MAX_WORD_BYTES = 1024;
export const MAX_ARGV_BYTES = 8192;
export const MAX_ARG0_BYTES = 255;
export const MAX_ENV = 16;
export const MAX_CWD_BYTES = 1024;
export const MAX_STDIN = 64 << 10;

/** Added by the broker for a high finding of the static analysis (not derived here). */
export const FLAG_ANALYSIS = "analysis";
export const FLAG_ENV = "env";
export const FLAG_HIGH_RISK = "high-risk-target";
export const FLAG_INDIRECT = "indirect";
export const FLAG_INTERPRETER = "interpreter";
export const FLAG_PRIVILEGE = "privilege";
export const FLAG_ROOT = "root";
export const FLAG_STDIN_WRITE = "stdin-write";

/** The card's fixed words for each flag (never the server's). */
export const FLAG_WORDS: Record<string, string> = {
  [FLAG_INTERPRETER]: "runs a shell, interpreter, editor or pager: it can do anything",
  [FLAG_PRIVILEGE]: "uses sudo or another privilege tool",
  [FLAG_ROOT]: "as root",
  [FLAG_HIGH_RISK]: "high-risk target",
  [FLAG_INDIRECT]: "runs another program or code it is given",
  [FLAG_ENV]: "sets environment variables that can change how programs run",
  [FLAG_STDIN_WRITE]: "writes the stdin shown below somewhere",
  [FLAG_ANALYSIS]: "the command analysis found something high-risk (listed with the command)",
};

/** A flag as a sentence of its own: "Runs a shell or interpreter: it can do anything." */
export function flagSentence(f: string): string {
  const w = Object.hasOwn(FLAG_WORDS, f) ? FLAG_WORDS[f]! : `unknown flag ${f}`;
  return w.charAt(0).toUpperCase() + w.slice(1) + ".";
}

const utf8 = new TextEncoder();
export const byteLength = (s: string) => utf8.encode(s).length;

/** Go's unicode.IsPrint for every rune: letters, marks, numbers, punctuation, symbols and the
 * ASCII space. No control or format character can reach the card. */
export function validWord(s: string): boolean {
  // With the u flag a lone surrogate is its own code point (Cs) and fails the class.
  return /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]*$/u.test(s);
}

const ENV_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;

/** execspec.HarmlessEnvName: setting only these keeps a command in the ordinary tier. */
export function harmlessEnvName(n: string): boolean {
  return classify.env_harmless.includes(n);
}

/** execspec.ValidEnvName (lists in execclassify.json, shared with the broker). */
export function validEnvName(n: string): boolean {
  if (harmlessEnvName(n)) return true;
  return ENV_NAME.test(n) && !classify.env_deny_exact.includes(n) && !classify.env_deny_prefix.some((p) => n.startsWith(p)) &&
    !classify.env_deny_suffix.some((p) => n.endsWith(p)) && !classify.env_deny_contains.some((p) => n.includes(p));
}

const COMPONENT = /^[A-Za-z0-9._@+-]+$/;
/** "/" or an absolute path of [A-Za-z0-9._@+-] components, none "." or "..". */
export function validAbsPath(p: string, maxLen: number): boolean {
  if (p === "/") return true;
  if (p.length < 2 || byteLength(p) > maxLen || p[0] !== "/") return false;
  return p.slice(1).split("/").every((c) => c !== "." && c !== ".." && COMPONENT.test(c));
}

/** Go's json.Encoder with HTML escaping off: JSON.stringify, plus \u2028 and \u2029. */
export function encodeList(l: readonly string[]): string {
  return JSON.stringify(l).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}

/** Parses a canonical argv or env text; null unless it is exactly canonical. */
export function decodeList(text: unknown): string[] | null {
  if (typeof text !== "string") return null;
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string") || encodeList(v as string[]) !== text) return null;
  return v as string[];
}

function bytewise(a: string, b: string): number {
  const x = utf8.encode(a), y = utf8.encode(b);
  for (let i = 0; i < x.length && i < y.length; i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return x.length - y.length;
}

/** env sorted by name (bytewise, as Go's strings.Compare). */
export function sortEnv(env: readonly string[]): string[] {
  const name = (e: string) => e.split("=", 1)[0]!;
  return [...env].sort((a, b) => bytewise(name(a), name(b)));
}

/** The rules of execspec.Spec.Validate (stdin is checked by size and digest elsewhere). */
export function specProblem(argv: readonly string[], cwd: string, env: readonly string[]): string | null {
  if (argv.length === 0 || argv.length > MAX_WORDS) return `argv: 1 to ${MAX_WORDS} words`;
  for (const [i, w] of argv.entries()) if (byteLength(w) > MAX_WORD_BYTES || !validWord(w)) return `argv[${i}]: not printable text`;
  const a0 = argv[0]!;
  if (a0 === "" || byteLength(a0) > MAX_ARG0_BYTES || a0.startsWith("-")) return "argv[0]: a program name, not starting with '-'";
  if (byteLength(encodeList(argv)) > MAX_ARGV_BYTES) return `argv: at most ${MAX_ARGV_BYTES} bytes`;
  if (cwd !== "" && !validAbsPath(cwd, MAX_CWD_BYTES)) return "cwd: not a clean absolute path";
  if (env.length > MAX_ENV) return `env: at most ${MAX_ENV} entries`;
  const seen = new Set<string>();
  for (const [i, e] of env.entries()) {
    const at = e.indexOf("=");
    const n = at < 0 ? "" : e.slice(0, at), v = at < 0 ? "" : e.slice(at + 1);
    if (at < 0 || !validEnvName(n)) return `env[${i}]: not NAME=value with a permitted NAME`;
    if (seen.has(n)) return `env[${i}]: ${n} twice`;
    seen.add(n);
    if (byteLength(v) > MAX_WORD_BYTES || !validWord(v)) return `env[${i}]: the value is not printable text`;
  }
  return null;
}

/** Go's path.Base. */
export function basename(p: string): string {
  if (p === "") return ".";
  const s = p.replace(/\/+$/, "");
  if (s === "") return "/";
  return s.slice(s.lastIndexOf("/") + 1);
}

const INTERPRETER_RE = classify.interpreter_patterns.map((p) => new RegExp(p));
const INDIRECT_WITH = classify.indirect_with as Record<string, string[]>;

const wordBase = (w: string) => basename(w).toLowerCase();
const fields = (s: string) => s.split(" ").filter((x) => x !== "");
const trimDashes = (s: string) => s.replace(/^-+/, "");

const isInterpreter = (b: string) => classify.interpreters.includes(b) || INTERPRETER_RE.some((re) => re.test(b));
/** execspec.listed: a program flagged by its own name. */
const listed = (b: string) => isInterpreter(b) || classify.privileged.includes(b) || classify.indirect.includes(b);
/** execspec.UnknownProgram: the lists say nothing about the program a word names. */
const unknownProgram = (w: string) => !listed(wordBase(w)) && !classify.plain.includes(wordBase(w));

/** execspec.commandOption: "--to-command", "-exec", "--rsh=..." */
function commandOption(w: string): boolean {
  if (!w.startsWith("-")) return false;
  const k = trimDashes(w).split("=")[0]!.toLowerCase();
  return classify.command_options.includes(k);
}

/** execspec.commandSetting: ProxyCommand=..., -oProxyCommand=..., core.pager=..., alias.x=... */
function commandSetting(w: string): boolean {
  const i = w.indexOf("=");
  if (i < 0) return false;
  const k = trimDashes(w.slice(0, i)).toLowerCase();
  const match = (k: string) => classify.command_settings.some((s) => k === s || k.startsWith(s + "."));
  return match(k) || (k.startsWith("o") && match(k.slice(1)));
}

/** execspec.commandNames: a command line's first field and any field with a slash. */
function commandNames(v: string): string[] {
  const f = fields(v);
  if (!f.length) return [];
  return [wordBase(f[0]!), ...f.slice(1).filter((x) => x.includes("/")).map(wordBase)];
}

/** execspec.Flags: the risk flags of a command, sorted. Program names count only in command
 * positions: argv[0], every word after a wrapper, the value of an option or setting that takes
 * a command (and the word after such an option), and any word with a slash. After a first word
 * the lists do not know, every later word is a command position, and so is the value of an
 * option written -name=value: the first word may be a wrapper the lists do not name. */
export function execFlags(loginUser: string, highRiskTarget: boolean, argv: readonly string[], env: readonly string[], hasStdin: boolean): string[] {
  const set = new Set<string>();
  const cmdPos = new Set<number>([0]);
  let afterWrapper = false;
  const unknown = argv.length > 0 && unknownProgram(argv[0]!);
  argv.forEach((w, i) => {
    const names: string[] = [];
    if (afterWrapper || (unknown && i > 0)) cmdPos.add(i);
    if (cmdPos.has(i) || w.includes("/")) names.push(...commandNames(w));
    if (unknown && i > 0 && w.startsWith("-")) {
      const e = w.indexOf("=");
      if (e >= 0) names.push(...commandNames(w.slice(e + 1)));
    }
    if (commandOption(w) || commandSetting(w)) {
      set.add(FLAG_INDIRECT);
      const e = w.indexOf("=");
      if (e >= 0) names.push(...commandNames(w.slice(e + 1)));
      else if (i + 1 < argv.length) cmdPos.add(i + 1);
    }
    for (const b of names) {
      if (isInterpreter(b)) set.add(FLAG_INTERPRETER);
      if (classify.privileged.includes(b)) set.add(FLAG_PRIVILEGE);
      if (classify.indirect.includes(b)) set.add(FLAG_INDIRECT);
      const opts = Object.hasOwn(INDIRECT_WITH, b) ? INDIRECT_WITH[b]! : null;
      if (opts && argv.some((x) => opts.includes(x))) set.add(FLAG_INDIRECT);
      if (hasStdin && classify.stdin_writers.includes(b)) set.add(FLAG_STDIN_WRITE);
      if (cmdPos.has(i) && classify.wrappers.includes(b)) afterWrapper = true;
    }
    if (hasStdin && classify.stdin_paths.some((p) => w.includes(p))) set.add(FLAG_STDIN_WRITE);
  });
  for (const e of env) {
    const i = e.indexOf("=");
    if (!harmlessEnvName(i < 0 ? e : e.slice(0, i))) set.add(FLAG_ENV);
  }
  if (highRiskTarget) set.add(FLAG_HIGH_RISK);
  if (loginUser === "root") set.add(FLAG_ROOT);
  return [...set].sort();
}


/** Any flag at all puts a command in the high tier. */
export function isHigh(flags: readonly string[]): boolean {
  return flags.some((f) => f !== "");
}

export function splitFlags(text: string): string[] {
  return text === "" ? [] : text.split(",");
}

export const HELPER_PATH = /^[A-Za-z0-9._/+-]{1,255}$/;
export function validHelper(p: unknown): boolean {
  return typeof p === "string" && HELPER_PATH.test(p) && !p.startsWith("-") && !p.split("/").includes("..");
}

// ---- command templates (execspec/templates.go) ----

export const MAX_TEMPLATES = 64;
const TEMPLATE_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;
const PARAM_NAME = /^[a-z][a-z0-9_]{0,31}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const USER = /^[a-z_][a-z0-9_.-]{0,31}$/;
const INT = /^(0|[1-9][0-9]{0,9})$/;
const NAME_VALUE = /^[A-Za-z0-9][A-Za-z0-9._@:+-]*$/;

export interface Word {
  prefix: string;
  param: string;
  suffix: string;
  has: boolean;
}

/** Decodes {{ and }} and finds at most one {name}. Throws on a malformed word. */
export function parseWord(w: string): Word {
  const out: Word = { prefix: "", param: "", suffix: "", has: false };
  let cur = "";
  for (let i = 0; i < w.length; i++) {
    const c = w[i]!;
    if (c === "{" && w[i + 1] === "{") {
      cur += "{";
      i++;
    } else if (c === "}" && w[i + 1] === "}") {
      cur += "}";
      i++;
    } else if (c === "{") {
      const end = w.indexOf("}", i);
      if (end < 0 || out.has) throw Error("a word holds at most one {name}; write {{ and }} for literal braces");
      const name = w.slice(i + 1, end);
      if (!PARAM_NAME.test(name)) throw Error(`invalid parameter name ${JSON.stringify(name)}`);
      out.prefix = cur;
      out.param = name;
      out.has = true;
      cur = "";
      i = end;
    } else if (c === "}") {
      throw Error("a lone } (write }} for a literal brace)");
    } else cur += c;
  }
  if (out.has) out.suffix = cur;
  else out.prefix = cur;
  return out;
}

export function validParamValue(p: ExecParam, v: string): boolean {
  switch (p.type) {
    case "enum":
      return (p.values ?? []).includes(v);
    case "int": {
      if (!INT.test(v) || p.min === undefined || p.max === undefined) return false;
      const n = Number(v);
      return n >= p.min && n <= p.max;
    }
    case "name":
      return byteLength(v) <= (p.max_len ?? 0) && NAME_VALUE.test(v);
    case "path":
      return v !== "/" && validAbsPath(v, p.max_len ?? 0) && (p.prefixes ?? []).some((pre) => v.startsWith(pre));
  }
  return false;
}

function paramProblem(p: ExecParam): string | null {
  if (!PARAM_NAME.test(p.name)) return `parameter name ${JSON.stringify(p.name)}: [a-z][a-z0-9_]*`;
  const has = (k: keyof ExecParam) => p[k] !== undefined;
  switch (p.type) {
    case "enum": {
      const v = p.values ?? [];
      if (has("min") || has("max") || has("max_len") || has("prefixes") || v.length === 0 || v.length > 64) return `parameter ${p.name}: an enum has 1 to 64 values and nothing else`;
      if (v.some((x, i) => x === "" || byteLength(x) > MAX_WORD_BYTES || !validWord(x) || v.indexOf(x) !== i)) return `parameter ${p.name}: enum values are distinct, non-empty printable words`;
      return null;
    }
    case "int":
      if (has("values") || has("max_len") || has("prefixes") || p.min === undefined || p.max === undefined || !Number.isSafeInteger(p.min) || !Number.isSafeInteger(p.max) || p.min < 0 || p.max > 1_000_000_000 || p.min > p.max)
        return `parameter ${p.name}: an int has min and max with 0 <= min <= max <= 1000000000`;
      return null;
    case "name":
      if (has("values") || has("min") || has("max") || has("prefixes") || !Number.isSafeInteger(p.max_len) || p.max_len! < 1 || p.max_len! > 255) return `parameter ${p.name}: a name has max_len 1-255 and nothing else`;
      return null;
    case "path": {
      const pre = p.prefixes ?? [];
      if (has("values") || has("min") || has("max") || !Number.isSafeInteger(p.max_len) || p.max_len! < 2 || p.max_len! > MAX_CWD_BYTES || pre.length === 0 || pre.length > 16)
        return `parameter ${p.name}: a path has max_len 2-1024 and 1-16 prefixes`;
      if (pre.some((x) => !x.endsWith("/") || (x !== "/" && !validAbsPath(x.slice(0, -1), MAX_CWD_BYTES)))) return `parameter ${p.name}: each prefix is an absolute directory ending in /`;
      return null;
    }
  }
  return `parameter ${p.name}: type is enum, int, name or path`;
}

const sortedUnique = (l: readonly string[]) => l.every((x, i) => i === 0 || bytewise(l[i - 1]!, x) < 0);

/** execspec.templateVariants: the argvs a template can produce that are known in advance. */
function templateVariants(t: ExecTemplate): string[][] {
  let words: Word[];
  try {
    words = t.argv.map(parseWord);
  } catch {
    return [];
  }
  const base = words.map((w) => w.prefix + w.suffix);
  const out = [base];
  words.forEach((w, i) => {
    if (!w.has) return;
    const p = t.params.find((x) => x.name === w.param);
    for (const v of p?.values ?? []) {
      const a = base.slice();
      a[i] = w.prefix + v + w.suffix;
      out.push(a);
    }
  });
  return out;
}

/** execspec.ValidateTemplate: null when the template can be signed. */
export function templateProblem(t: ExecTemplate): string | null {
  const bad = (m: string) => `template ${t.name}: ${m}`;
  if (!HEX32.test(t.id)) return bad("id must be 32 lowercase hex digits");
  if (!TEMPLATE_NAME.test(t.name)) return `template name ${JSON.stringify(t.name)}: lowercase letters, digits and -, at most 64`;
  if (!t.targets.length || !sortedUnique(t.targets) || t.targets.some((x) => !HEX32.test(x))) return bad("choose at least one target");
  if (!t.users.length || !sortedUnique(t.users)) return bad("users: one or more, distinct");
  if (t.users.some((u) => !USER.test(u) || u === "root")) return bad("users are login names, never root");
  if (!t.argv.length || t.argv.length > MAX_WORDS) return bad(`argv: 1 to ${MAX_WORDS} words`);
  if (t.params.length > 16 || !t.params.every((p, i) => i === 0 || bytewise(t.params[i - 1]!.name, p.name) < 0)) return bad("params: at most 16, distinct names");
  const used = new Map<string, number>();
  for (const [i, w] of t.argv.entries()) {
    if (byteLength(w) > MAX_WORD_BYTES || !validWord(w)) return bad(`argv[${i}] is not a printable word`);
    let pw: Word;
    try {
      pw = parseWord(w);
    } catch (e) {
      return bad(`argv[${i}]: ${(e as Error).message}`);
    }
    if (pw.has) {
      if (i === 0) return bad("argv[0] cannot hold a parameter");
      used.set(pw.param, (used.get(pw.param) ?? 0) + 1);
    }
  }
  const a0 = parseWord(t.argv[0]!);
  if (a0.prefix === "" || a0.prefix.startsWith("-")) return bad("argv[0] is a program name, not starting with '-'");
  if (t.approval !== "auto" && t.approval !== "tap") return bad("approval is auto or tap");
  if (t.approval === "auto" && templateVariants(t).some((argv) => isHigh(execFlags("", false, argv, [], false))))
    return bad("a command that runs a shell, an interpreter, a privilege tool or another program (in any word, or any enum value), or that names one after a program aqmas does not know, can only be a tap template");
  for (const p of t.params) {
    const problem = paramProblem(p);
    if (problem) return bad(problem);
    if (used.get(p.name) !== 1) return bad(`parameter ${p.name} must appear in exactly one word`);
    used.delete(p.name);
  }
  if (used.size) return bad("a {name} in argv has no parameter");
  if (t.cwd !== "" && !validAbsPath(t.cwd, MAX_CWD_BYTES)) return bad("cwd is empty or an absolute path");
  if (!Number.isSafeInteger(t.max_per_hour) || t.max_per_hour < 1 || t.max_per_hour > 600) return bad("max_per_hour is 1 to 600");
  if (byteLength(t.note) > 200 || !validWord(t.note)) return bad("note: at most 200 bytes of printable text");
  return null;
}

/** execspec.ValidateTemplates. */
export function templatesProblem(l: readonly ExecTemplate[]): string | null {
  if (l.length > MAX_TEMPLATES) return `at most ${MAX_TEMPLATES} templates`;
  const names = new Set<string>();
  for (const [i, t] of l.entries()) {
    const p = templateProblem(t);
    if (p) return p;
    if (i > 0 && l[i - 1]!.id >= t.id) return "templates are sorted by id, ids distinct";
    if (names.has(t.name)) return `two templates are called ${t.name}`;
    names.add(t.name);
  }
  return null;
}

/** execspec.MatchWords: does argv fit the template's words and parameters? */
export function matchWords(t: ExecTemplate, argv: readonly string[]): boolean {
  if (argv.length !== t.argv.length) return false;
  for (const [i, tw] of t.argv.entries()) {
    let pw: Word;
    try {
      pw = parseWord(tw);
    } catch {
      return false;
    }
    const w = argv[i]!;
    if (!pw.has) {
      if (w !== pw.prefix) return false;
      continue;
    }
    if (w.length < pw.prefix.length + pw.suffix.length || !w.startsWith(pw.prefix) || !w.endsWith(pw.suffix)) return false;
    const v = w.slice(pw.prefix.length, w.length - pw.suffix.length);
    const p = t.params.find((x) => x.name === pw.param);
    if (!p || v === "" || !validParamValue(p, v)) return false;
  }
  return true;
}

/** A parameter exactly as Go's json.Marshal writes api.ExecParam: name, type, then the
 * type's own fields in declaration order (omitempty drops the rest). */
export function paramWire(p: ExecParam): ExecParam {
  const out: ExecParam = { name: p.name, type: p.type };
  if (p.values?.length) out.values = [...p.values];
  if (p.min !== undefined) out.min = p.min;
  if (p.max !== undefined) out.max = p.max;
  if (p.max_len) out.max_len = p.max_len;
  if (p.prefixes?.length) out.prefixes = [...p.prefixes];
  return out;
}

/** A template in api.ExecTemplate's field order, lists sorted as the broker requires. */
export function templateWire(t: ExecTemplate): ExecTemplate {
  return {
    id: t.id,
    name: t.name,
    targets: [...t.targets].sort(bytewise),
    users: [...t.users].sort(bytewise),
    argv: [...t.argv],
    params: [...t.params].sort((a, b) => bytewise(a.name, b.name)).map(paramWire),
    cwd: t.cwd,
    approval: t.approval,
    max_per_hour: t.max_per_hour,
    note: t.note,
  };
}

/** A fresh template id: 32 random lowercase hex digits. */
export function newTemplateID(): string {
  return [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
}
