// Linear items and grant requests on the page (docs/LINEAR.md §1-2): the guided setup (Vault →
// Add item → Linear, also at #/vault/new-linear), the item's page with "Check again", Replace
// key and the bounds editor, and the Approvals card of a grant request with narrowing. Every
// canonical check is in linear.ts; this file only draws. A pasted key lives in a password input
// and is cleared as soon as it is sealed, on Cancel and when the form is dropped.
import { ApiError } from "./api";
import { approvalCard, fact, reasonBox } from "./card";
import { type Child, append, h, replace } from "./dom";
import { ago, absoluteTime, countdown, duration, newestFirst, visibleText as vt } from "./format";
import { type Bounds, type Team, CAPABILITIES, HIGH_RISK_MAX_SECONDS, LEVELS, LEVEL_TITLES, accessHighRisk, boundsProblem, defaultBounds, isHighRisk, lookupCap, sortedSet } from "./linaccess";
import { type LinChoice, type LinDecision, type LinearCreated, type SealedKey, KEY_BAD, STANDING_CHOICES, catalogueMismatch, choiceProblem, describeBounds, keyProblem, keyWarning, levelsUpTo, linearBounds, linearCheck, linearCreate, linearDecision, linearKey, linearRecheck, teamDiff, teamsText } from "./linear";
import { askedAt, type QueueItem } from "./queue";
import { readyCeremony } from "./readyCard";
import { type SealView } from "./sealPanel";
import type { LinCheck, LinItemView, LinOwnerRequest, LinRecheck } from "./types";
import { type VaultSet, type VaultState, newSetId } from "./vault";
import { type Place, SLUG_RE, TITLE_RE, btn, ceremony, copyButton, slugify, type VaultHost } from "./vaultPage";

const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
const message = (e: unknown) => vt(e instanceof Error ? e.message : String(e));
const heading = (o: string, s: string, i: string) => h("h3", { class: "vault-scope" }, h("bdi", null, vt(o)), " › ", h("bdi", null, vt(s)), " › ", h("bdi", null, vt(i)));
const words = (s: number) => (s === 0 ? "off" : s % 3600 === 0 ? `${s / 3600} hour${s === 3600 ? "" : "s"}` : `${Math.round(s / 60)} minutes`);
const when = (t: number) => h("time", { "data-since": String(t), datetime: new Date(t).toISOString(), title: absoluteTime(t) }, ago(t));

/** One capability as the card names it: its name and the page's own description. */
function capLine(name: string): HTMLElement {
  const c = lookupCap(name);
  return h("li", { class: c?.high_risk ? "bad gh-cap lin-cap high" : "gh-cap lin-cap" }, h("span", { class: "mono" }, vt(name)), c?.high_risk ? h("span", { class: "badge bad" }, "high risk") : null, " ", h("span", { class: "muted" }, vt(c?.title ?? "unknown capability: do not approve")));
}
/** The teams the key reaches, key and name. */
function teamList(t: readonly Team[]): HTMLElement {
  return t.length ? h("ul", { class: "gh-scopes lin-teams" }, t.map((x) => h("li", null, h("span", { class: "mono" }, vt(x.key)), " ", h("bdi", { class: "muted" }, vt(x.name))))) : h("span", { class: "muted lin-teams" }, "no team");
}
function inPage(text: string, href: string): HTMLAnchorElement {
  const a = h("a", null, text);
  a.href = href;
  return a;
}

interface Finding {
  severity: "ok" | "info" | "warn" | "bad";
  text: string;
  blocks?: boolean;
}
const SEVERITY_WORD: Record<Finding["severity"], string> = { ok: "OK", info: "Note", warn: "Check", bad: "Problem" };
/** Findings as a list, each with its weight in a word (never colour alone). */
function findingsList(fs: Finding[]): HTMLElement | null {
  return fs.length ? h("ul", { class: "gh-findings" }, fs.map((f) => h("li", { class: `gh-f gh-f-${f.severity}` }, h("span", { class: "badge" }, SEVERITY_WORD[f.severity]), " ", vt(f.text)))) : null;
}
const sentence = (s: string) => s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? "" : ".");

function passwordInput(id: string): HTMLInputElement {
  return h("input", { type: "password", class: "text mono", id, autocomplete: "off", spellcheck: "false", placeholder: "lin_api_…" });
}

// ---- the bounds editor ----

/** Inputs for every bound; read() gives the bounds or the reason they are refused. */
export function boundsEditor(initial: Bounds, idp: string): { el: HTMLElement; read(): Bounds | string } {
  const levels = h("select", { class: "text", id: `${idp}-levels` }, LEVELS.map((l, i) => h("option", { value: String(i + 1) }, LEVELS.slice(0, i + 1).join(", "))));
  levels.value = String(Math.max(1, initial.levels.length));
  const caps = new Map<string, HTMLInputElement>();
  const capBoxes = CAPABILITIES.map((c) => {
    const el = h("input", { type: "checkbox", id: `${idp}-cap-${c.name}` });
    el.checked = initial.caps.includes(c.name);
    caps.set(c.name, el);
    return h("label", { class: "check" + (c.high_risk ? " bad" : ""), for: el.id }, el, " ", h("span", { class: "mono" }, c.name), c.high_risk ? " (high risk)" : "", h("span", { class: "muted" }, " — ", c.title));
  });
  const num = (id: string, value: number, label: string) => {
    const el = h("input", { type: "number", class: "text num", id: `${idp}-${id}`, inputmode: "numeric" });
    el.value = String(value);
    return { el, field: h("label", { for: el.id }, label, " ", el) };
  };
  const defMin = num("defttl", initial.default_ttl_seconds / 60, "Default minutes");
  const maxMin = num("maxttl", initial.max_ttl_seconds / 60, "Longest minutes (at most 480)");
  const standing = h("select", { class: "text", id: `${idp}-standing` });
  for (const s of sortedSet([0, ...STANDING_CHOICES, initial.standing_cap_seconds].map(String)).map(Number).sort((a, b) => a - b)) standing.append(h("option", { value: String(s) }, words(s)));
  standing.value = String(initial.standing_cap_seconds);
  const el = h(
    "div",
    { class: "gh-bounds lin-bounds" },
    h("div", { class: "field" }, h("label", { for: levels.id }, "Levels hosts may ask for"), levels),
    h("ul", { class: "hint muted lin-level-words" }, LEVELS.map((l) => h("li", null, h("span", { class: "mono" }, l), ": ", LEVEL_TITLES[l] ?? ""))),
    h("fieldset", { class: "gh-caps" }, h("legend", null, "Capabilities hosts may ask for (each still needs your tap; high risk: a red card, an hour at most)"), capBoxes),
    h("div", { class: "sign-limits" }, defMin.field, maxMin.field, h("label", { for: standing.id }, "Longest “don't ask again” ", standing)),
    h("p", { class: "hint muted" }, "“Don't ask again” lets you approve a request so that the same host asking for no more is approved without a card for up to this long. Off by default; at most 24 hours; never for a high-risk capability."),
  );
  return {
    el,
    read(): Bounds | string {
      const b: Bounds = {
        levels: LEVELS.slice(0, Number(levels.value)),
        caps: sortedSet([...caps].filter(([, x]) => x.checked).map(([n]) => n)),
        default_ttl_seconds: Math.round(Number(defMin.el.value)) * 60,
        max_ttl_seconds: Math.round(Number(maxMin.el.value)) * 60,
        standing_cap_seconds: Number(standing.value),
      };
      return boundsProblem(b) ?? b;
    },
  };
}

// ---- what Linear said, in plain words ----

/** What Linear said about a pasted key, for the setup and for Replace key (`old`: the item it
 * would change). */
function checkReport(c: LinCheck, old?: LinItemView): { el: HTMLElement; blocks: boolean } {
  const fs: Finding[] = [];
  if (old) {
    if (c.workspace_id !== old.workspace_id) fs.push({ severity: "bad", blocks: true, text: `This key belongs to the workspace ${c.workspace}, not ${old.workspace}. For another workspace, add a new item.` });
    else if (c.viewer_id !== old.viewer_id) fs.push({ severity: "bad", blocks: true, text: `This key acts as ${c.viewer_name}, not ${old.viewer_name}. For another user, add a new item.` });
    else {
      if (c.digest === old.digest) fs.push({ severity: "info", text: "This is the key the item holds: replacing it records the teams it reaches now." });
      const d = teamDiff(old.teams, c.teams);
      if (d.added.length) fs.push({ severity: "warn", text: `The key now also reaches ${d.added.join(", ")}.` });
      if (d.gone.length) fs.push({ severity: "info", text: `The key no longer reaches ${d.gone.join(", ")}.` });
    }
  }
  for (const w of c.warnings) fs.push({ severity: "warn", text: sentence(w) });
  const blocks = fs.some((f) => f.blocks);
  if (!blocks && !c.warnings.length && !old) fs.push({ severity: "ok", text: "Linear accepts the key." });
  const el = h(
    "div",
    { class: "gh-report lin-report" },
    h(
      "dl",
      { class: "facts" },
      fact("Acts as", h("strong", null, vt(c.viewer_name)), c.admin ? h("span", { class: "badge warn" }, "workspace admin") : null),
      fact("Workspace", h("bdi", null, vt(c.workspace)), h("span", { class: "muted mono" }, " · ", vt(c.workspace_key))),
      fact("Teams it reaches", teamList(c.teams)),
      fact("Key", h("span", { class: "mono" }, vt(c.digest)), h("span", { class: "muted" }, " (a digest: the key itself is not shown again)")),
    ),
    h("p", null, "Everything done through this item acts as ", h("strong", null, "you"), " (", vt(c.viewer_name), ") in Linear: comments, issues and changes show your name. Agents reach only the teams above: change them in Linear, on the key."),
    findingsList(fs),
    blocks ? h("p", { class: "error" }, "Not usable as it is: paste another key.") : null,
  );
  return { el, blocks };
}

// ---- Add item → Linear: the guided setup ----

const STEPS = ["What it is", "Make the key", "What Linear says", "Name and limits"];

/** The guided setup: what the key is for, how to make it in Linear, Linear's answer in plain
 * words (who, the workspace, the teams), name and bounds, one tap. Nothing is stored before
 * that tap. */
export function newLinear(host: VaultHost, seal: SealView, { org, service }: Place, forget: (f: () => void) => void, created?: (setId: string) => void, frozen?: HTMLElement): HTMLElement {
  const title = h("input", { type: "text", class: "text", id: "lin-title", maxlength: "64", placeholder: "Linear", autocomplete: "off" });
  const slug = h("input", { type: "text", class: "text mono", id: "lin-slug", maxlength: "63", placeholder: "linear", autocomplete: "off", spellcheck: "false" });
  const key = passwordInput("lin-key");
  const clear = () => (key.value = "");
  forget(clear);
  const progress = h("ol", { class: "add-steps gh-progress", "aria-label": "Steps" });
  const checked = h("div", { class: "gh-checked lin-checked", role: "status" });
  const boundsBox = h("div", { class: "gh-bounds-box" });
  const slot = h("div", { class: "vault-slot" });
  const error = h("p", { class: "error", role: "alert" });
  const root = h("div", { class: "card vault-new-signer vault-new-linear gh-wizard" });
  const parent = { org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: service.id, service_slug: service.slug, service_title: service.title };
  let sealed: SealedKey | undefined;
  let editor: ReturnType<typeof boundsEditor> | undefined;
  const setId = newSetId();
  title.addEventListener("input", () => {
    if (!slug.dataset["typed"]) slug.value = slugify(title.value);
  });
  slug.addEventListener("input", () => (slug.dataset["typed"] = slug.value ? "1" : ""));

  const sections: HTMLElement[] = [];
  const go = (i: number, focus = true) => {
    sections.forEach((s, j) => (s.hidden = j !== i));
    replace(progress, STEPS.map((t, j) => h("li", { class: j === i ? "now" : j < i ? "done" : "", "aria-current": j === i ? "step" : undefined }, t)));
    if (focus) sections[i]!.querySelector<HTMLElement>("h4")?.focus();
  };
  const step = (n: number, head: string, ...children: Child[]) => h("section", { class: "gh-step", "data-step": String(n) }, h("h4", { tabindex: "-1" }, `${n + 1}. ${head}`), children);
  const actions = (...b: Child[]) => h("div", { class: "actions start" }, b);

  // 1. What it is.
  sections.push(
    step(
      0,
      "What you are setting up",
      h("p", null, "aqmas keeps ", h("strong", null, "your personal Linear API key"), " in its sealed store. Hosts never see it: an agent runs its ", h("span", { class: "mono" }, "linear"), " command through ", h("span", { class: "mono" }, "aqmas linear"), ", and the broker checks every call against a grant you approved, then adds the key itself."),
      h("p", null, h("strong", null, "Everything agents do acts as you"), ": comments, new issues and changes show your name in Linear, and they share your Linear rate limit."),
      h("p", null, "Which teams agents reach is set in Linear, on the key: make a key that reaches only those teams and has no Admin permission. A grant names a level (read, comment or write) and capabilities, never teams. For another set of teams, make another key and another item."),
      h("p", null, "aqmas never proxies API keys, OAuth applications, webhooks, integrations, workspace administration, audit entries, imports and exports, or anything that makes Linear fetch a URL. File downloads from Linear's storage do not work through aqmas yet."),
      actions(btn("Start", "approve", () => go(1))),
    ),
  );

  // 2. Make the key and paste it.
  const check = btn("Check with Linear", "approve", () => void runCheck());
  const shape = h("p", { class: "error", role: "alert" });
  const hint = h("p", { class: "warn" });
  const ready = () => {
    const p = key.value ? keyProblem(key.value) : null;
    shape.textContent = p ?? "";
    hint.textContent = keyWarning(key.value) ?? "";
    check.disabled = !!p || !key.value.trim();
  };
  key.addEventListener("input", ready);
  sections.push(
    step(
      1,
      "Make the key in Linear and paste it",
      h(
        "ol",
        { class: "gh-howto" },
        h("li", null, "In Linear, open Settings → Account → Security & access, and create a new personal API key named, for example, ", h("span", { class: "mono" }, "aqmas"), "."),
        h("li", null, "Restrict it to the teams agents may reach, and give it only what they need: Read, Write (or Create and update issues, Create comments), ", h("strong", null, "never Admin"), "."),
        h("li", null, "Linear shows the key once: copy it and paste it below."),
      ),
      h("div", { class: "field" }, h("label", { for: key.id }, "The key (paste it here)"), key),
      shape,
      hint,
      h("p", { class: "hint muted" }, "The key stays in this field until you press Check with Linear; then it is encrypted in this tab for aqmas and the field is cleared. aqmas asks Linear who the key is, the workspace and the teams it reaches; nothing is stored yet."),
      actions(btn("Back", "", () => go(0)), check),
    ),
  );
  ready();

  // 3. What Linear says.
  const next = btn("Continue: name and limits", "approve", () => go(3));
  next.disabled = true;
  let run = 0;
  let busy = false;
  const again = () => {
    run++;
    sealed = undefined;
    editor = undefined;
    next.disabled = true;
    replace(checked);
    replace(boundsBox);
    go(1);
  };
  sections.push(step(2, "What Linear says", checked, actions(btn("Paste another key", "", again), next)));

  const runCheck = async () => {
    if (busy) return;
    const k = key.value;
    if (!k.trim()) return go(1);
    busy = true;
    check.disabled = true;
    const mine = ++run;
    clear(); // sealed below; the field never holds the key longer than this click
    sealed = undefined;
    editor = undefined;
    next.disabled = true;
    replace(boundsBox);
    go(2);
    replace(checked, h("p", { class: "muted" }, "Asking Linear through aqmas…"));
    try {
      const s = await linearCheck(host.api, seal, setId, k);
      if (mine !== run) return;
      const r = checkReport(s.check);
      replace(checked, r.el);
      next.disabled = r.blocks;
      if (r.blocks) return;
      sealed = s;
      editor = boundsEditor(defaultBounds(), "linn");
      replace(boundsBox, editor.el);
      if (!title.value) {
        title.value = "Linear";
        if (!slug.dataset["typed"]) slug.value = "linear";
      }
    } catch (e) {
      if (mine === run) replace(checked, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing was stored. Paste the key again."));
    } finally {
      busy = false;
      ready();
    }
  };

  // 4. Name and limits, then the tap.
  const create = btn("Review…", "approve", () => {
    const t = title.value.trim();
    if (!SLUG_RE.test(slug.value) || !TITLE_RE.test(t)) {
      error.textContent = "Slug: lower-case letters, digits and dashes. Name: letters, digits, spaces, dot, dash, underscore.";
      return;
    }
    const b = editor?.read();
    if (!sealed || !b) return;
    if (typeof b === "string") {
      error.textContent = "Bounds: " + b;
      return;
    }
    error.textContent = "";
    const set = { id: setId, slug: slug.value, title: t };
    const s = sealed;
    ceremony<LinearCreated>(
      slot,
      host.auth,
      "Create with passkey",
      "approve",
      () => linearCreate(host.api, seal, parent, set, s, b, location.hostname),
      () => [heading(org.title, service.title, set.title), h("p", null, "Everything done through this item acts as you (", h("strong", null, vt(s.check.viewer_name)), ") in the Linear workspace ", h("bdi", null, vt(s.check.workspace)), ", reaching ", vt(teamsText(s.check.teams)), ". The key stays in the sealed store; hosts reach Linear only through aqmas, each grant approved by you."), h("p", { class: "hint muted" }, vt(describeBounds(b)))],
      (out) => {
        sealed = undefined;
        created?.(out.set_id);
        host.changed();
      },
      undefined,
      frozen ?? root,
    );
  });
  sections.push(
    step(
      3,
      "Name it and choose what hosts may ask for",
      h("p", { class: "hint muted" }, "Hosts admitted to ", h("bdi", null, vt(org.title)), " may ask for it. A host uses its only Linear item unless told which: with one key per set of teams, name the items after the teams."),
      h("div", { class: "vault-selects" }, h("div", { class: "field" }, h("label", { for: title.id }, "Name"), title), h("div", { class: "field" }, h("label", { for: slug.id }, "Slug (in the path agents use)"), slug)),
      h("p", { class: "hint muted" }, "These are the most any request may ask for; each grant still needs your tap. The defaults: every level, every capability (high-risk ones always come on a red card and last an hour at most), an hour, no “don't ask again”."),
      boundsBox,
      error,
      h("p", { class: "hint muted" }, "Approve within five minutes of the check: after that aqmas has forgotten the sealed key, and you paste it again."),
      actions(btn("Back", "", () => go(2)), create),
      slot,
    ),
  );

  append(root, [h("h3", null, "Set up Linear in ", h("bdi", null, vt(org.title)), " › ", h("bdi", null, vt(service.title))), progress, sections]);
  go(0, false);
  return root;
}

// ---- the item's page: status, check again, replace key, bounds ----

/** "Check again" answers, kept across redraws of the item. Page memory only. Each is about the
 * key the item held then (`digest`) and the teams recorded then. */
const rechecks = new Map<string, { digest: string; teams: string; result?: LinRecheck; error?: string; closed?: boolean }>();
function recheckOf(set: VaultSet, g: LinItemView) {
  const r = rechecks.get(set.set_id);
  if (r && (r.digest !== g.digest || r.teams !== JSON.stringify(g.teams))) {
    rechecks.delete(set.set_id);
    return undefined;
  }
  return r;
}

function statusPanel(host: VaultHost, set: VaultSet, g: LinItemView, openReplace: () => void): HTMLElement {
  const panel = h("section", { class: "gh-status lin-status", "aria-label": "Status" });
  const result = h("div", { class: "gh-recheck lin-recheck", role: "status" });
  const draw = () => {
    const r = recheckOf(set, g);
    if (!r) return replace(result);
    if (r.closed) return replace(result, h("p", { class: "warn" }, "Not checked: this item's bucket is closed, so aqmas cannot use the key right now (that says nothing about the key). It opens with your next Linear approval for this item, or reopen it under ", inPage("Security → Buckets", "#/security"), "."));
    if (r.error) return replace(result, h("p", { class: "error" }, "Not checked: ", vt(r.error), "."));
    const x = r.result!;
    const bad = KEY_BAD.includes(x.status);
    const lines: Finding[] = x.ok ? [{ severity: "ok", text: `Linear confirms: the key works as ${g.viewer_name}.` }] : [];
    for (const p of x.problems) lines.push({ severity: bad ? "bad" : "warn", text: sentence(p) });
    const d = x.ok ? teamDiff(g.teams, x.teams) : { added: [], gone: [] };
    const changed = d.added.length + d.gone.length > 0;
    replace(
      result,
      h("p", { class: "muted" }, "Checked again ", when(x.checked_at), ":"),
      findingsList(lines),
      x.ok ? h("div", { class: "lin-teams-now" }, h("p", { class: changed ? "warn" : "muted" }, changed ? "The key reaches other teams now:" : "Teams it reaches now:"), teamList(x.teams)) : null,
      bad || changed ? h("div", { class: "actions start" }, btn(changed ? "Record the teams (Replace key)…" : "Replace the key…", "approve small", openReplace)) : null,
    );
  };
  const again = btn("Check again", "small", async () => {
    again.disabled = true;
    replace(result, h("p", { class: "muted" }, "Asking Linear through aqmas…"));
    const digest = g.digest, teams = JSON.stringify(g.teams);
    try {
      rechecks.set(set.set_id, { digest, teams, result: await linearRecheck(host.api, set) });
    } catch (e) {
      rechecks.set(set.set_id, { digest, teams, closed: e instanceof ApiError && e.status === 423, error: message(e) });
    }
    again.disabled = false;
    draw();
    host.changed();
  });
  append(panel, [
    h("h4", null, "Status"),
    h(
      "dl",
      { class: "facts" },
      fact("Acts as", h("strong", null, vt(g.viewer_name)), h("span", { class: "muted" }, " (you)"), g.admin ? h("span", { class: "badge warn" }, "workspace admin") : null),
      fact("Workspace", h("bdi", null, vt(g.workspace)), h("span", { class: "muted mono" }, " · ", vt(g.workspace_key))),
      fact("Teams it reaches", teamList(g.teams)),
      fact("Key", h("span", { class: "mono" }, vt(g.digest)), h("span", { class: "muted" }, " (a digest; the key cannot be revealed)")),
      fact("Last checked", g.checked_at ? when(g.checked_at) : h("span", { class: "muted" }, "unknown"), h("span", { class: "muted" }, " (when sealed, or the last Check again that succeeded)")),
    ),
    h("div", { class: "actions start" }, again, btn("Replace key…", "small", openReplace)),
    h("p", { class: "hint muted" }, "Check again asks Linear who the sealed key is and which teams it reaches now: no tap, nothing changes. It works while the item's bucket is open (during a grant, or after a Reopen)."),
    result,
  ]);
  draw();
  return panel;
}

/** Replace key: a key of the same user in the same workspace (the same key records the teams it
 * reaches now), checked, one tap. */
function replaceFlow(host: VaultHost, seal: SealView, set: VaultSet, g: LinItemView, forget: (f: () => void) => void, card: HTMLElement): HTMLDetailsElement {
  const box = h("details", { class: "vault-more gh-replace-box lin-replace-box" });
  const key = passwordInput(`linr-key-${set.set_id}`);
  const clear = () => (key.value = "");
  forget(clear);
  const report = h("div", { class: "gh-checked lin-checked", role: "status" });
  const slot = h("div", { class: "vault-slot" });
  let sealed: SealedKey | undefined;
  const check = btn("Check with Linear", "small", async () => {
    const k = key.value;
    clear();
    sealed = undefined;
    go.disabled = true;
    check.disabled = true;
    replace(report, h("p", { class: "muted" }, "Asking Linear through aqmas…"));
    try {
      const s = await linearCheck(host.api, seal, set.set_id, k);
      const r = checkReport(s.check, g);
      replace(report, r.el);
      go.disabled = r.blocks;
      if (!r.blocks) sealed = s;
    } catch (e) {
      replace(report, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing changed. Paste the key again."));
    }
  });
  check.disabled = true;
  key.addEventListener("input", () => (check.disabled = !!keyProblem(key.value)));
  const go = btn("Replace with passkey…", "approve small", () => {
    const s = sealed;
    if (!s) return;
    ceremony(
      slot,
      host.auth,
      "Replace with passkey",
      "approve",
      () => linearKey(host.api, seal, set, s, location.hostname),
      (detail) => [h("p", null, vt(detail)), s.check.digest === g.digest ? null : h("p", { class: "hint muted" }, "Afterwards, revoke the old key in Linear (Settings → Account → Security & access).")],
      () => {
        sealed = undefined;
        rechecks.delete(set.set_id);
        host.changed();
      },
      () => (go.disabled = false),
      card,
    );
  });
  go.disabled = true;
  append(box, [
    h("summary", null, "Replace the key"),
    h("p", { class: "hint muted" }, "A key of the same user, ", h("strong", null, vt(g.viewer_name)), ", in the same workspace. Make the new one before revoking the old: the old one keeps working until you revoke it. Pasting the same key again records the teams it reaches now. At the Replace this item's grants, “don't ask again” rules and waiting requests end; agents simply ask again."),
    h("div", { class: "field" }, h("label", { for: key.id }, "Key"), key),
    h("div", { class: "actions start" }, check),
    report,
    h("div", { class: "actions start" }, go),
    slot,
  ]);
  return box;
}

export function linearView(host: VaultHost, seal: SealView, set: VaultSet, forget: (f: () => void) => void): HTMLElement {
  const card = h("article", { class: "card vault-signer vault-linear" });
  const g = set.linear;
  if (!g) {
    append(card, [heading(set.org_title, set.service_title, set.set_title), h("p", { class: "error" }, "This server did not describe the Linear item. Reload.")]);
    return card;
  }
  const slot = h("div", { class: "vault-slot" });
  const rotate = replaceFlow(host, seal, set, g, forget, card);
  const openReplace = () => {
    rotate.open = true;
    rotate.scrollIntoView?.({ block: "start", behavior: "smooth" });
    rotate.querySelector<HTMLInputElement>("input[type=password]")?.focus();
  };
  const p = pathOf(set);
  const cmds = [`aqmas linear --item ${p} --why "…" -- linear issue list`, `aqmas linear --item ${p} --access comment --why "…" -- linear issue comment add ENG-123 --body "…"`, `aqmas linear show --item ${p}`];
  append(card, [
    heading(set.org_title, set.service_title, set.set_title),
    h("p", { class: "muted" }, h("span", { class: "mono" }, vt(p)), " · Linear · revision ", String(set.revision)),
    statusPanel(host, set, g, openReplace),
    h("p", { class: "hint muted" }, "The key never leaves the sealed store and cannot be revealed. Everything agents do through it acts as you."),
    h("h4", null, "What hosts may ask for"),
    h("p", null, vt(describeBounds(g.bounds))),
    h("h4", null, "Use it on a host"),
    cmds.map((c) => h("div", { class: "command" }, h("pre", null, h("code", null, vt(c))), copyButton(() => c))),
  ]);
  const ed = boundsEditor(g.bounds, `linb-${set.set_id}`);
  const error = h("p", { class: "error", role: "alert" });
  const save = btn("Review bounds…", "approve small", () => {
    const nb = ed.read();
    if (typeof nb === "string") {
      error.textContent = nb;
      return;
    }
    error.textContent = "";
    ceremony(slot, host.auth, "Change with passkey", "approve", () => linearBounds(host.api, seal, set, nb, location.hostname), (detail) => [h("p", null, vt(detail))], () => host.changed(), undefined, card);
  });
  card.append(h("details", { class: "vault-more gh-edit lin-edit" }, h("summary", null, "Edit what hosts may ask for"), ed.el, error, h("div", { class: "actions start" }, save)), rotate, slot);
  return card;
}

// ---- grant requests, grants and rules ----

/** linaccess.MaxComplexity: the largest estimate one Linear call may have. */
const LIN_MAX_CALL_POINTS = 9000;

/** The host's Linear use in the last hour, all its grants and items together, against the
 * broker's per-host caps: a "don't ask again" rule gives it new grants without a tap, so this,
 * not one grant's count, says how much it is calling. */
export function hostUsageLine(req: LinOwnerRequest): HTMLElement | null {
  const u = req.host_usage;
  if (!u) return null;
  const n = (x: number) => x.toLocaleString("en-GB");
  const callsFull = u.calls >= u.calls_cap;
  // A call is refused when its estimate would pass the points cap, so a host within one call's
  // largest estimate of it is already refused its larger calls.
  const pointsNear = u.points_cap - u.points < LIN_MAX_CALL_POINTS;
  return h(
    "p",
    { class: (callsFull || pointsNear ? "warn" : "muted") + " lin-host-usage" },
    vt(req.host),
    ` made ${n(u.calls)} of at most ${n(u.calls_cap)} Linear calls (${n(u.points)} of ${n(u.points_cap)} estimated points) in the last hour, all its grants together.`,
    callsFull
      ? " It is at its hourly cap: its calls are refused until part of the hour has passed."
      : pointsNear
        ? " It is near its hourly cap of points: calls that would pass it are refused until part of the hour has passed."
        : "",
  );
}

const actsAs = (req: LinOwnerRequest) =>
  h("p", { class: "target gh-acts lin-acts" }, "Calls act as ", h("strong", null, "you"), " (", vt(req.viewer_name), ") in the Linear workspace ", h("bdi", null, vt(req.workspace)), ": everything shows your name. The key reaches only the teams below.");

function grantCard(host: VaultHost, seal: SealView, state: VaultState, req: LinOwnerRequest): HTMLElement {
  const set = state.sets.find((s) => s.set_id === req.set_id);
  const live = req.status === "approved";
  const slot = h("div", { class: "vault-slot" });
  const high = live ? (req.grant_caps ?? []).some(isHighRisk) : req.caps.some(isHighRisk);
  const kind = live ? (req.standing_until ? "Linear grant · don't ask again" : "Linear grant") : "Linear request";
  const base = {
    kind,
    high: high ? "High risk" : undefined,
    host: req.host,
    address: req.address,
    ref: req.id.slice(-6).toUpperCase(),
    className: "linear-card" + (high ? " key-leaves" : ""),
    setId: req.set_id,
    attrs: { "data-id": req.id } as Record<`data-${string}`, string>,
  };
  if (!set || set.kind !== "linear" || !set.linear)
    return approvalCard({ ...base, what: h("p", { class: "target mono" }, vt(req.path)), warnings: [h("p", { class: "error" }, "This page does not know that Linear item. Reload; do not approve.")], actions: [] });
  const g = set.linear;
  const mismatch = catalogueMismatch(state.linear_capabilities);
  const above = [heading(set.org_title, set.service_title, set.set_title)];
  if (mismatch) return approvalCard({ ...base, above, what: h("p", { class: "target mono" }, vt(pathOf(set))), warnings: [h("p", { class: "error" }, mismatch)], actions: [] });
  const level = live ? (req.grant_level ?? "") : req.level;
  const caps = live ? (req.grant_caps ?? []) : req.caps;
  above.push(h("p", { class: "mono" }, vt(pathOf(set))));
  const what = actsAs(req);
  const warnings = req.viewer_id !== g.viewer_id || req.workspace !== g.workspace ? [h("p", { class: "error" }, `This request names ${req.viewer_name} in ${req.workspace}, but the item acts as ${g.viewer_name} in ${g.workspace}. Reload; do not approve.`)] : [];
  const facts = [
    fact("Class", vt(req.class)),
    h("dt", null, "Level"),
    h("dd", { class: level === "read" ? "lin-level" : "warn lin-level" }, h("span", { class: "mono" }, vt(level)), ": ", LEVEL_TITLES[level] ?? "unknown level: do not approve"),
    fact("Teams", teamList(g.teams)),
    fact("Duration", live && req.until ? ["ends in ", countdown(req.until)] : duration(req.ttl_seconds)),
  ];
  const more = [
    caps.length ? [h("h4", null, "Capabilities"), h("ul", { class: "gh-caps-list lin-caps-list" }, caps.map(capLine))] : null,
    level !== "read" ? h("p", { class: "warn lin-mention-warn" }, "Comments and descriptions are written as you, and a mention notifies its user.") : null,
    h("p", { class: "hint muted" }, "The key stays on the bastion; revoking stops the next call."),
  ];
  const decide = (action: LinDecision, choice: LinChoice | undefined, cls: string, label: string) =>
    ceremony(slot, host.auth, label, cls, () => linearDecision(host.api, seal, set, req, action, choice, location.hostname), (detail) => [h("p", { class: action === "linear-approve" && accessHighRisk({ caps: choice?.caps ?? [] }) ? "bad" : "warn" }, vt(detail))], () => host.changed(), () => (el.querySelector<HTMLElement>(".actions")!.hidden = false), el, action === "linear-deny");
  const hide = () => (el.querySelector<HTMLElement>(".actions")!.hidden = true);
  let el: HTMLElement;
  if (live) {
    const actions = [btn("Revoke…", "deny", () => (hide(), decide("linear-revoke", undefined, "deny", "Revoke with passkey")))];
    if (req.standing_until) actions.push(btn("Stop don't ask again…", "deny", () => (hide(), decide("linear-standing-revoke", undefined, "deny", "Stop with passkey"))));
    el = approvalCard({
      ...base,
      above,
      what,
      warnings,
      facts,
      more: [
        ...more,
        h("p", { class: "muted" }, `${req.calls} call${req.calls === 1 ? "" : "s"}, ${req.writes} write${req.writes === 1 ? "" : "s"} so far.`, req.rule ? " Approved by a “don't ask again” rule." : ""),
        hostUsageLine(req),
        req.standing_until ? h("p", { class: "warn" }, "“Don't ask again” for this host until ", new Date(req.standing_until).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }), ".") : null,
      ],
      reason: reasonBox(req.reason),
      actions,
      after: [slot],
    });
    return el;
  }
  // Pending: narrowing controls, nothing preselected beyond what was asked; "don't ask again" off.
  const capBoxes = req.caps.map((c) => {
    const x = h("input", { type: "checkbox", id: `linq-c-${req.id}-${c}` });
    x.checked = true;
    x.value = c;
    return x;
  });
  const lvl = h("select", { class: "text", id: `linq-l-${req.id}` }, levelsUpTo(req.level).map((l) => h("option", { value: l }, l)));
  lvl.value = req.level;
  const minutes = h("input", { type: "number", class: "text num", id: `linq-m-${req.id}`, inputmode: "numeric" });
  const maxMin = Math.max(1, Math.floor(req.ttl_seconds / 60));
  minutes.value = String(maxMin);
  minutes.min = "1";
  minutes.max = String(maxMin);
  const st = h("select", { class: "text", id: `linq-s-${req.id}` });
  const blunt = h("p", { class: "warn" });
  const choice = (): LinChoice => ({
    level: lvl.value,
    caps: sortedSet(capBoxes.filter((x) => x.checked).map((x) => x.value)),
    ttl_seconds: Math.round(Number(minutes.value) * 60),
    standing_seconds: Number(st.value || 0),
  });
  const draw = () => {
    const c = choice();
    const hi = accessHighRisk(c);
    const offer = hi ? [] : STANDING_CHOICES.filter((s) => s <= req.standing_cap_seconds);
    const was = st.value;
    replace(st, h("option", { value: "0" }, "just this once"), offer.map((s) => h("option", { value: String(s) }, words(s))));
    st.value = offer.map(String).includes(was) ? was : "0";
    st.disabled = offer.length === 0;
    minutes.max = String(hi ? Math.min(maxMin, HIGH_RISK_MAX_SECONDS / 60) : maxMin);
    const p = choiceProblem(req, c);
    blunt.className = p ? "error" : hi ? "bad" : "warn";
    blunt.textContent = p ? "Not possible: " + p : `${req.host} may act as you in Linear at ${c.level}${c.caps.length ? ` with ${c.caps.join(", ")}` : ""} for ${duration(c.ttl_seconds)}.`;
  };
  // A request with no high-risk capability is approved from the card, its text prepared
  // beforehand (decision 261210-140000-01); narrowing only lowers the risk. One that asks for a
  // high-risk capability keeps its own confirmation.
  const rc = high
    ? null
    : readyCeremony({
        auth: host.auth,
        label: "Approve with passkey",
        prepare: async () => {
          const c = choice();
          const p = choiceProblem(req, c);
          if (p) throw Error(`Not possible: ${p}`);
          return linearDecision(host.api, seal, set, req, "linear-approve", c, location.hostname);
        },
        before: (p) => [h("p", { class: "warn" }, vt(p.detail))],
        done: () => host.changed(),
      });
  const chose = () => {
    draw();
    if (!rc) return;
    el.setAttribute("data-chosen", "");
    rc.ready.invalidate();
  };
  for (const x of capBoxes) x.addEventListener("change", chose);
  for (const x of [lvl, minutes, st]) x.addEventListener("input", chose);
  lvl.addEventListener("change", chose);
  st.addEventListener("change", chose);
  el = approvalCard({
    ...base,
    above,
    what,
    warnings,
    facts,
    // A host already calling Linear this hour: how much, before it gets one more grant.
    more: [...more, req.host_usage?.calls ? hostUsageLine(req) : null],
    reason: reasonBox(req.reason),
    controls: [
      h(
        "details",
        { class: "gh-narrow" },
        h("summary", null, "Approve less"),
        capBoxes.length ? h("fieldset", null, h("legend", null, "Capabilities"), capBoxes.map((x) => h("label", { class: "check" + (isHighRisk(x.value) ? " bad" : ""), for: x.id }, x, " ", h("span", { class: "mono" }, vt(x.value))))) : null,
        h("div", { class: "sign-limits" }, h("label", { for: lvl.id }, "Level ", lvl), h("label", { for: minutes.id }, "Minutes (at most ", String(maxMin), ") ", minutes)),
      ),
      h("div", { class: "sign-limits" }, h("label", { for: st.id }, "Don't ask again ", st)),
      blunt,
    ],
    actions: [
      btn("Deny…", "deny", () => (hide(), decide("linear-deny", undefined, "deny", "Deny with passkey"))),
      rc
        ? rc.ready.button
        : btn("Approve…", high ? "deny" : "approve", () => {
            const c = choice();
            const p = choiceProblem(req, c);
            if (p) {
              replace(slot, h("p", { class: "error", role: "alert" }, "Not possible: ", vt(p), "."));
              return;
            }
            hide();
            decide("linear-approve", c, accessHighRisk(c) ? "deny" : "approve", "Approve with passkey");
          }),
    ],
    after: rc ? [rc.ready.alerts, rc.ready.status, rc.error, rc.ready.details, slot] : [slot],
  });
  draw();
  return el;
}

/** Linear requests, live grants and rules, as Approvals page items. */
export function linearItems(host: VaultHost, seal: SealView, state: VaultState): QueueItem[] {
  return (state.linear ?? []).map((r) => ({ id: r.id, at: askedAt(r.id), waiting: r.status === "pending", data: r, card: () => grantCard(host, seal, state, r) }));
}

/** Pending requests first, then live grants and rules. `only`: one item's (its page). */
export function linearCards(host: VaultHost, seal: SealView, state: VaultState, only?: string): HTMLElement[] {
  return (state.linear ?? [])
    .filter((x) => !only || x.set_id === only)
    .map((r) => ({ id: r.id, order: r.status === "pending" ? 0 : 1, card: () => grantCard(host, seal, state, r) }))
    .sort((a, b) => a.order - b.order || newestFirst(a, b))
    .map((x) => x.card());
}
