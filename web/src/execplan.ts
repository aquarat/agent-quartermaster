// The signed exec_templates:replace plan (docs/API.md "Command templates"): built by the
// template editor, checked and rendered on the confirmation from the signed text only.
// DOM-free so canonical.ts and the tests use it as is.

import { encodeList, paramWire, templateProblem, templatesProblem, templateWire } from "./execspec";
import type { ExecParam, ExecTemplate } from "./types";

export interface PlanOrg {
  id: string;
  slug: string;
  title: string;
  /** The organisation's current TEMPLATE revision (0 before its first list). */
  revision: number;
}

export interface ExecTemplatesChange {
  owner_id: string;
  organisation: PlanOrg;
  old_templates: ExecTemplate[];
  new_templates: ExecTemplate[];
  result_revision: number;
}

/** Go's json.Marshal: HTML-escaped <, >, & and U+2028/2029. */
export function goJSON(v: unknown): string {
  return JSON.stringify(v).replace(/[<>&\u2028\u2029]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

/** The plan text, byte for byte as the broker's json.Marshal(api.ExecTemplatesChange).
 * `old` is the list exactly as GET /api/ui/exec-templates returned it. */
export function templatesPlan(owner: string, org: PlanOrg, old: readonly ExecTemplate[], next: readonly ExecTemplate[]): string {
  const change: ExecTemplatesChange = {
    owner_id: owner,
    organisation: { id: org.id, slug: org.slug, title: org.title, revision: org.revision },
    old_templates: old.map((t) => templateWire(t)),
    new_templates: [...next].map((t) => templateWire(t)).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    result_revision: org.revision + 1,
  };
  return goJSON(change);
}

const TEMPLATE_KEYS = ["id", "name", "targets", "users", "argv", "params", "cwd", "approval", "max_per_hour", "note"];
const PARAM_KEYS = ["name", "type", "values", "min", "max", "max_len", "prefixes"];

function exactKeys(o: unknown, keys: readonly string[], optional: readonly string[] = []): o is Record<string, unknown> {
  if (o === null || typeof o !== "object" || Array.isArray(o)) return false;
  const got = Object.keys(o);
  const want = keys.filter((k) => !optional.includes(k) || Object.hasOwn(o, k));
  return JSON.stringify(got) === JSON.stringify(want);
}

const strings = (v: unknown) => Array.isArray(v) && v.every((x) => typeof x === "string");

function checkTemplate(t: unknown, where: string): ExecTemplate {
  if (!exactKeys(t, TEMPLATE_KEYS)) throw Error(`${where}: unexpected template fields`);
  if (typeof t.id !== "string" || typeof t.name !== "string" || !strings(t.targets) || !strings(t.users) || !strings(t.argv) || !Array.isArray(t.params) || typeof t.cwd !== "string" || typeof t.approval !== "string" || !Number.isSafeInteger(t.max_per_hour) || typeof t.note !== "string")
    throw Error(`${where}: malformed template`);
  for (const p of t.params as unknown[]) {
    if (!exactKeys(p, PARAM_KEYS, ["values", "min", "max", "max_len", "prefixes"])) throw Error(`${where}: unexpected parameter fields`);
    if (typeof p.name !== "string" || typeof p.type !== "string" || (p.values !== undefined && !strings(p.values)) || (p.prefixes !== undefined && !strings(p.prefixes)))
      throw Error(`${where}: malformed parameter`);
    for (const k of ["min", "max", "max_len"]) if (p[k] !== undefined && !Number.isSafeInteger(p[k])) throw Error(`${where}: malformed parameter`);
  }
  return t as unknown as ExecTemplate;
}

/** Parses and checks a signed plan for organisation `id`: exact field order, Go's encoding,
 * a valid new list, the revision step. Throws on anything else. */
export function parseTemplatesPlan(text: string, id: string): ExecTemplatesChange {
  if (new TextEncoder().encode(text).length > 60 << 10) throw Error("oversize template plan");
  const p = JSON.parse(text) as unknown;
  if (!exactKeys(p, ["owner_id", "organisation", "old_templates", "new_templates", "result_revision"])) throw Error("unexpected template plan fields");
  const o = p.organisation;
  if (!exactKeys(o, ["id", "slug", "title", "revision"]) || typeof o.id !== "string" || typeof o.slug !== "string" || typeof o.title !== "string" || !Number.isSafeInteger(o.revision)) throw Error("malformed organisation");
  if (typeof p.owner_id !== "string" || !/^[0-9a-f]{32}$/.test(p.owner_id) || o.id !== id || !/^[0-9a-f]{32}$/.test(o.id)) throw Error("template plan for another organisation");
  if (!Array.isArray(p.old_templates) || !Array.isArray(p.new_templates)) throw Error("malformed template lists");
  const old = p.old_templates.map((t, i) => checkTemplate(t, `current template ${i + 1}`));
  const next = p.new_templates.map((t, i) => checkTemplate(t, `new template ${i + 1}`));
  if (p.result_revision !== (o.revision as number) + 1 || (o.revision as number) < 0) throw Error("the plan does not step the template revision by one");
  if (goJSON(p) !== text) throw Error("noncanonical template plan");
  const problem = templatesProblem(next);
  if (problem) throw Error(problem);
  return { owner_id: p.owner_id, organisation: o as unknown as PlanOrg, old_templates: old, new_templates: next, result_revision: p.result_revision as number };
}

/** One parameter in words: "unit: one of nginx.service, postgresql.service". */
export function paramText(p: ExecParam): string {
  switch (p.type) {
    case "enum":
      return `${p.name}: one of ${(p.values ?? []).join(", ")}`;
    case "int":
      return `${p.name}: a whole number ${p.min} to ${p.max}`;
    case "name":
      return `${p.name}: a name (letters, digits, ._@:+-; not starting with - or .), at most ${p.max_len} bytes`;
    case "path":
      return `${p.name}: a path under ${(p.prefixes ?? []).join(" or ")}, at most ${p.max_len} bytes (text only: a symlink can point anywhere)`;
  }
  return `${p.name}: ${p.type}`;
}

/** A template's command as one line of words (for the confirmation and lists). */
export function templateLine(t: ExecTemplate): string {
  return encodeList(t.argv);
}

/** Rows of the signed plan for the confirmation: what changes, template by template. */
export function templatePlanRows(c: ExecTemplatesChange, setName: (id: string) => string = (id) => id): Array<[string, string]> {
  const rows: Array<[string, string]> = [
    ["Organisation", `${c.organisation.title} (${c.organisation.slug})`],
    ["Template revision", `${c.organisation.revision} → ${c.result_revision}`],
  ];
  const old = new Map(c.old_templates.map((t) => [t.id, t]));
  const next = new Map(c.new_templates.map((t) => [t.id, t]));
  const describe = (t: ExecTemplate): string =>
    [
      `command ${templateLine(t)}`,
      `on ${t.targets.map(setName).join(", ")}`,
      `as ${t.users.join(", ")}`,
      t.cwd ? `in ${t.cwd}` : "",
      t.approval === "auto" ? `AUTO-APPROVED (up to ${t.max_per_hour} an hour per host)` : "needs a tap",
      ...t.params.map(paramText),
      t.note ? `note: ${t.note}` : "",
    ]
      .filter(Boolean)
      .join("; ");
  for (const t of c.new_templates) {
    const was = old.get(t.id);
    if (!was) rows.push([`Add ${t.name}`, describe(t)]);
    else if (goJSON(was) !== goJSON(t)) rows.push([`Change ${t.name}`, `was: ${describe(was)} — now: ${describe(t)}`]);
    else rows.push([`Keep ${t.name}`, describe(t)]);
  }
  for (const t of c.old_templates) if (!next.has(t.id)) rows.push([`Remove ${t.name}`, describe(t)]);
  if (!c.new_templates.length) rows.push(["Templates", "none: every command needs a tap"]);
  return rows;
}

/** Does any template in the list approve without a tap? */
export function anyAuto(l: readonly ExecTemplate[]): boolean {
  return l.some((t) => t.approval === "auto");
}

export { templateProblem };
