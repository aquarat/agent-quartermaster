// Settings → an organisation's command templates (docs/EXEC.md §7). The editor builds the whole
// new list and proposes one signed exec_templates:replace; the confirmation is drawn from the
// signed plan (canonical.ts), never from this form.

import type { Catalogue, Org, Sign } from "./catalogue";
import { h, replace, type Child } from "./dom";
import { encodeList, newTemplateID, templateProblem } from "./execspec";
import { paramText, templatesPlan } from "./execplan";
import { visibleText as vt } from "./format";
import type { ExecParam, ExecTemplate, ExecTemplates } from "./types";

/** The organisation's SSH target sets (the only things a template can name). */
export function sshSets(o: Org): Array<{ id: string; label: string }> {
  const out: Array<{ id: string; label: string }> = [];
  for (const v of o.services) for (const s of v.sets) if (s.kind === "ssh-ca" && !s.archived) out.push({ id: s.id, label: `${v.slug}/${s.slug}` });
  return out;
}

const lines = (s: string) => s.split("\n").map((x) => x.replace(/\r$/, "")).filter((x) => x !== "");
const words = (s: string) => s.split(/[\s,]+/).filter(Boolean);

/** Propose replacing the organisation's list with `next` (one signed action). */
export function proposeTemplates(cat: Catalogue, o: Org, entry: ExecTemplates, next: readonly ExecTemplate[], sign: Sign): void {
  const plan = templatesPlan(cat.owner_id, { id: o.id, slug: o.slug, title: o.title, revision: entry.revision }, entry.templates ?? [], next);
  sign({ object: "exec_templates", id: o.id, facts: { plan } }, { action: "replace" });
}

function paramRow(p: ExecParam | null, remove: (row: HTMLElement) => void): HTMLElement {
  const name = h("input", { type: "text", class: "text", name: "param-name", value: p?.name ?? "", placeholder: "unit", spellcheck: "false" });
  const type = h("select", { name: "param-type" }, ["enum", "int", "name", "path"].map((t) => h("option", { value: t }, t)));
  type.value = p?.type ?? "enum";
  const values = h("textarea", { name: "param-values", placeholder: "one value per line" });
  values.value = (p?.values ?? []).join("\n");
  const min = h("input", { type: "number", class: "text num", name: "param-min", value: p?.min !== undefined ? String(p.min) : "1" });
  const max = h("input", { type: "number", class: "text num", name: "param-max", value: p?.max !== undefined ? String(p.max) : "100" });
  const maxLen = h("input", { type: "number", class: "text num", name: "param-max-len", value: String(p?.max_len ?? 64) });
  const prefixes = h("textarea", { name: "param-prefixes", placeholder: "/var/log/ (one per line)" });
  prefixes.value = (p?.prefixes ?? []).join("\n");
  const show = () => {
    const t = type.value;
    values.closest("label")!.hidden = t !== "enum";
    min.closest("label")!.hidden = max.closest("label")!.hidden = t !== "int";
    maxLen.closest("label")!.hidden = t !== "name" && t !== "path";
    prefixes.closest("label")!.hidden = t !== "path";
  };
  const row = h(
    "fieldset",
    { class: "exec-param" },
    h("legend", null, "Parameter"),
    h("label", null, "Name ", name),
    h("label", null, "Type ", type),
    h("label", null, "Values ", values),
    h("label", null, "From ", min),
    h("label", null, "To ", max),
    h("label", null, "Longest (bytes) ", maxLen),
    h("label", null, "Allowed directories ", prefixes),
  );
  row.append(h("button", { type: "button", class: "btn small", on: { click: () => remove(row) } }, "Remove parameter"));
  type.addEventListener("change", show);
  show();
  return row;
}

function readParam(row: HTMLElement): ExecParam {
  const v = (n: string) => (row.querySelector(`[name="${n}"]`) as HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement).value;
  const p: ExecParam = { name: v("param-name").trim(), type: v("param-type") };
  switch (p.type) {
    case "enum":
      p.values = lines(v("param-values"));
      break;
    case "int":
      p.min = Number(v("param-min"));
      p.max = Number(v("param-max"));
      break;
    case "name":
      p.max_len = Number(v("param-max-len"));
      break;
    case "path":
      p.max_len = Number(v("param-max-len"));
      p.prefixes = lines(v("param-prefixes"));
      break;
  }
  return p;
}

/** The editor for one template (new when `t` is null). `done` receives the template, already
 * checked against the broker's rules. */
export function templateEditor(o: Org, t: ExecTemplate | null, done: (t: ExecTemplate) => void, cancel: () => void): HTMLElement {
  const sets = sshSets(o);
  const name = h("input", { type: "text", class: "text", name: "tpl-name", value: t?.name ?? "", placeholder: "unit-status", spellcheck: "false" });
  const boxes = sets.map((s) => {
    const box = h("input", { type: "checkbox", name: "tpl-target", value: s.id, checked: t?.targets.includes(s.id) ?? false });
    return h("label", { class: "check" }, box, " ", h("bdi", null, vt(s.label)));
  });
  const users = h("input", { type: "text", class: "text", name: "tpl-users", value: (t?.users ?? []).join(" "), placeholder: "alice" });
  const argv = h("textarea", { name: "tpl-argv", placeholder: "systemctl\nstatus\n--no-pager\n{unit}" });
  argv.value = (t?.argv ?? []).join("\n");
  const cwd = h("input", { type: "text", class: "text", name: "tpl-cwd", value: t?.cwd ?? "", placeholder: "(none)" });
  const auto = h("input", { type: "radio", name: "tpl-approval", value: "auto", checked: (t?.approval ?? "tap") === "auto" });
  const tap = h("input", { type: "radio", name: "tpl-approval", value: "tap", checked: (t?.approval ?? "tap") === "tap" });
  const perHour = h("input", { type: "number", class: "text num", name: "tpl-max-per-hour", value: String(t?.max_per_hour ?? 60) });
  const note = h("input", { type: "text", class: "text", name: "tpl-note", value: t?.note ?? "" });
  const params = h("div", { class: "exec-params" });
  const removeRow = (row: HTMLElement) => row.remove();
  for (const p of t?.params ?? []) params.append(paramRow(p, removeRow));
  const error = h("p", { class: "error", role: "alert" });
  const read = (): ExecTemplate => {
    const list = [...params.querySelectorAll<HTMLElement>("fieldset.exec-param")].map(readParam);
    return {
      id: t?.id ?? newTemplateID(),
      name: name.value.trim(),
      targets: boxes.map((b) => b.querySelector("input")!).filter((b) => b.checked).map((b) => b.value).sort(),
      users: [...new Set(words(users.value))].sort(),
      argv: lines(argv.value),
      params: list.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
      cwd: cwd.value.trim(),
      approval: auto.checked ? "auto" : "tap",
      max_per_hour: Number(perHour.value),
      note: note.value.trim(),
    };
  };
  const ok = h("button", { type: "button", class: "btn approve", on: { click: () => {
    const tpl = read();
    const problem = templateProblem(tpl);
    if (problem) {
      error.textContent = vt(problem);
      return;
    }
    error.textContent = "";
    done(tpl);
  } } }, "Review the change…");
  return h(
    "div",
    { class: "exec-editor" },
    h("label", null, "Name ", name),
    h("fieldset", null, h("legend", null, "Targets (explicit: a new target gets no template by itself)"), sets.length ? boxes : h("p", { class: "muted" }, "This organisation has no SSH targets.")),
    h("label", null, "Login users (never root) ", users),
    h("label", null, "Command, one word per line. A word may hold one {name} parameter; write {{ and }} for literal braces ", argv),
    params,
    h("button", { type: "button", class: "btn small", on: { click: () => params.append(paramRow(null, removeRow)) } }, "Add parameter"),
    h("label", null, "Directory (optional, absolute) ", cwd),
    h(
      "fieldset",
      null,
      h("legend", null, "Approval"),
      h("label", { class: "check" }, auto, " Auto: matching commands run without a tap (while the SSH CA is open, up to the hourly limit)"),
      h("label", { class: "check" }, tap, " Tap: the card names the template, you still tap"),
    ),
    h("label", null, "At most per host per hour ", perHour),
    h("label", null, "Note ", note),
    h("p", { class: "hint muted" }, "Shells, interpreters and sudo-like programs can only be tap templates, and high-risk targets are never auto. A request with environment variables or stdin never matches a template."),
    error,
    h("div", { class: "actions start" }, h("button", { type: "button", class: "btn", on: { click: cancel } }, "Cancel"), ok),
  );
}

/** One template in a list: its words, where, as whom, how it is approved, uses today. */
export function templateRow(t: ExecTemplate, setLabel: (id: string) => string, uses: number, actions: Child): HTMLElement {
  return h(
    "li",
    { class: `exec-tpl ${t.approval}`, "data-id": t.id },
    h("p", null, h("strong", null, vt(t.name)), " ", h("span", { class: `badge ${t.approval === "auto" ? "auto" : ""}` }, t.approval === "auto" ? "auto-approved" : "needs a tap"), uses ? h("span", { class: "muted" }, ` · ${uses} use${uses === 1 ? "" : "s"} in 24 h`) : null),
    h("p", { class: "mono" }, vt(encodeList(t.argv))),
    h("p", { class: "muted" }, "On ", t.targets.map(setLabel).join(", "), " as ", t.users.join(", "), t.cwd ? [" in ", h("bdi", null, vt(t.cwd))] : null, t.approval === "auto" ? ` · up to ${t.max_per_hour} an hour per host` : null),
    t.params.length ? h("ul", { class: "muted" }, t.params.map((p) => h("li", null, vt(paramText(p))))) : null,
    t.note ? h("p", { class: "muted" }, "Note: ", vt(t.note)) : null,
    actions,
  );
}

/** Settings: an organisation's command templates, with add, edit and remove. */
export function execTemplatesForm(cat: Catalogue, o: Org, all: ExecTemplates[] | null | undefined, sign: Sign): HTMLElement {
  const entry = all?.find((x) => x.org_id === o.id);
  const box = h("details", { class: "exec-templates" });
  const list = entry?.templates ?? [];
  box.append(h("summary", null, `Command templates (${list.length})`));
  if (!entry) {
    box.append(h("p", { class: "muted" }, "Command templates are not available on this broker."));
    return box;
  }
  const sets = new Map(sshSets(o).map((s) => [s.id, s.label]));
  const label = (id: string) => sets.get(id) ?? `(set ${id.slice(0, 8)}…, no longer listed)`;
  const body = h("div", null);
  const show = () => {
    const add = h("button", { type: "button", class: "btn", on: { click: () => edit(null) } }, "Add template…");
    replace(
      body,
      h("p", { class: "muted" }, "A template approves a routine command without a tap (auto) or names it on the card (tap). Each change is one passkey confirmation of the whole list. Matching is exact: same number of words, every literal word equal."),
      list.length
        ? h(
            "ul",
            { class: "exec-tpl-list" },
            list.map((t) =>
              templateRow(t, label, entry.uses_24h?.[t.id] ?? 0, h("div", { class: "actions start" },
                h("button", { type: "button", class: "btn small", on: { click: () => edit(t) } }, "Edit…"),
                h("button", { type: "button", class: "btn small deny", on: { click: () => proposeTemplates(cat, o, entry, list.filter((x) => x.id !== t.id), sign) } }, "Remove…"),
              )),
            ),
          )
        : h("p", { class: "empty" }, "No templates: every command needs a tap."),
      sets.size ? add : h("p", { class: "muted" }, "This organisation has no SSH targets to name."),
    );
  };
  const edit = (t: ExecTemplate | null) =>
    replace(
      body,
      templateEditor(o, t, (tpl) => {
        proposeTemplates(cat, o, entry, [...list.filter((x) => x.id !== tpl.id), tpl], sign);
        show();
      }, show),
    );
  show();
  box.append(body);
  return box;
}
