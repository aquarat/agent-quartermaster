// Forgejo items, grant requests and issues on the page (docs/FORGEJO.md §1-2): the guided setup
// (Vault → Add item → Forgejo bot, also at #/vault/new-forgejo), the item's page with "Check
// again", Replace token and the bounds editor, and the Approvals cards: a grant request with
// narrowing, and an issue to file with its exact text. Every canonical check is in forgejo.ts;
// this file only draws. A pasted token lives in a password input and is cleared as soon as it
// is sealed, on Cancel and when the form is dropped.
import { ApiError } from "./api";
import { approvalCard, fact, reasonBox } from "./card";
import { type Child, append, h, replace } from "./dom";
import { ago, absoluteTime, countdown, duration, newestFirst, visibleText as vt } from "./format";
import { type Bounds, CAPABILITIES, HIGH_RISK_MAX_SECONDS, LEVELS, MAX_REPOSITORIES, accessHighRisk, botNameProblem, boundsProblem, defaultBounds, isHighRisk, isWildcard, levelRank, lookupCap, normalise, sortedSet, validPattern } from "./fjaccess";
import { type FJChoice, type FJDecision, type FJIssueDecision, type ForgejoCreated, type SealedToken, STANDING_CHOICES, TOKEN_BAD, catalogueMismatch, choiceProblem, describeBounds, footerNamesHost, forgejoBounds, forgejoCheck, forgejoCreate, forgejoDecision, forgejoIssueDecision, forgejoRecheck, forgejoToken, issueLink, issueShownProblem, normaliseBaseURL, tokenProblem } from "./forgejo";
import { askedAt, type QueueItem } from "./queue";
import { readyCeremony } from "./readyCard";
import { type SealView } from "./sealPanel";
import type { FJCheck, FJIssue, FJItemView, FJOwnerIssue, FJOwnerRequest, FJRecheck } from "./types";
import { type VaultSet, type VaultState, newSetId } from "./vault";
import { type Place, SLUG_RE, TITLE_RE, btn, ceremony, copyButton, slugify, type VaultHost } from "./vaultPage";

const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
const message = (e: unknown) => vt(e instanceof Error ? e.message : String(e));
const heading = (o: string, s: string, i: string) => h("h3", { class: "vault-scope" }, h("bdi", null, vt(o)), " › ", h("bdi", null, vt(s)), " › ", h("bdi", null, vt(i)));
const words = (s: number) => (s === 0 ? "off" : s % 3600 === 0 ? `${s / 3600} hour${s === 3600 ? "" : "s"}` : `${Math.round(s / 60)} minutes`);
const utf8 = new TextEncoder();
const when = (t: number) => h("time", { "data-since": String(t), datetime: new Date(t).toISOString(), title: absoluteTime(t) }, ago(t));

/** The bot account a new item suggests; the owner may name another. */
export const DEFAULT_BOT = "aqmas-agent";

/** One capability as the card names it: its name and the page's own description. */
function capLine(name: string): HTMLElement {
  const c = lookupCap(name);
  return h("li", { class: c?.high_risk ? "bad gh-cap fj-cap high" : "gh-cap fj-cap" }, h("span", { class: "mono" }, vt(name)), c?.high_risk ? h("span", { class: "badge bad" }, "high risk") : null, " ", h("span", { class: "muted" }, vt(c?.title ?? "unknown capability: do not approve")));
}
function repoLine(name: string): HTMLElement {
  return h("li", { class: isWildcard(name) ? "bad gh-repo fj-repo wildcard" : "gh-repo fj-repo" }, h("span", { class: "mono" }, vt(name)), isWildcard(name) ? h("span", { class: "badge bad" }, "every repository of this owner the bot reaches") : null);
}

/** A link out, in a new tab, without this page as its opener or referrer. */
function outLink(text: Child, href: string, cls = ""): HTMLAnchorElement {
  const a = h("a", { class: cls }, text);
  a.href = href;
  a.target = "_blank";
  a.rel = "noreferrer noopener";
  return a;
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
  return h("input", { type: "password", class: "text mono", id, autocomplete: "off", spellcheck: "false", placeholder: "the token Forgejo printed" });
}

/** The commands that make the bot account and its token (docs/FORGEJO.md §1), for `name`. */
export function botCommands(name: string): string {
  return [
    `forgejo admin user create --username ${name} --email ${name}@localhost --random-password`,
    `forgejo admin user generate-access-token --username ${name} --token-name aqmas \\`,
    `    --scopes write:issue,write:repository,read:user,read:organization,write:notification --raw`,
  ].join("\n");
}

// ---- the bounds editor ----

/** Inputs for every bound; read() gives the bounds or the reason they are refused. */
export function boundsEditor(initial: Bounds, idp: string): { el: HTMLElement; read(): Bounds | string } {
  const repos = h("textarea", { class: "mono", id: `${idp}-repos`, spellcheck: "false", autocomplete: "off", "aria-label": "Repository patterns" });
  repos.rows = 3;
  repos.value = initial.repositories.join("\n");
  const write = h("input", { type: "checkbox", id: `${idp}-write` });
  write.checked = initial.levels.includes("write");
  const wild = h("input", { type: "checkbox", id: `${idp}-wild` });
  wild.checked = initial.wildcards;
  const issues = h("input", { type: "checkbox", id: `${idp}-issues` });
  issues.checked = initial.issues;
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
  const maxRepos = num("maxrepos", initial.max_repositories, `Repositories a request (1–${MAX_REPOSITORIES})`);
  const defMin = num("defttl", initial.default_ttl_seconds / 60, "Default minutes");
  const maxMin = num("maxttl", initial.max_ttl_seconds / 60, "Longest minutes (at most 480)");
  const regURL = h("input", { type: "text", class: "text mono", id: `${idp}-registry`, spellcheck: "false", autocomplete: "off", placeholder: "https://forge.example.com:8443" });
  regURL.value = initial.registry_url ?? "";
  const standing = h("select", { class: "text", id: `${idp}-standing` });
  for (const s of sortedSet([0, ...STANDING_CHOICES, initial.standing_cap_seconds].map(String)).map(Number).sort((a, b) => a - b)) standing.append(h("option", { value: String(s) }, words(s)));
  standing.value = String(initial.standing_cap_seconds);
  const el = h(
    "div",
    { class: "gh-bounds fj-bounds" },
    h("div", { class: "field" }, h("label", { for: repos.id }, "Repositories hosts may name (one pattern a line: owner/name, owner/*, or */* for everything the bot reaches)"), repos),
    h("label", { class: "check", for: write.id }, write, " Writes may be asked for (issues, comments, pull requests, files, releases…)"),
    h("label", { class: "check", for: wild.id }, wild, " A request may name owner/* itself (otherwise only exact names)"),
    h("label", { class: "check", for: issues.id }, issues, " Hosts may ask to file issues with their exact text (each still needs your tap; same repositories)"),
    h("fieldset", { class: "gh-caps" }, h("legend", null, "Capabilities hosts may ask for (each still needs your tap; high risk: a red card, an hour at most)"), capBoxes),
    h("div", { class: "sign-limits" }, maxRepos.field, defMin.field, maxMin.field, h("label", { for: standing.id }, "Longest “don't ask again” ", standing)),
    h("div", { class: "field" }, h("label", { for: regURL.id }, "Container registry address, if not the Forgejo address (https://HOST:PORT, for example a port that bypasses an ingress that cuts long uploads; the bot's token is sent there)"), regURL),
  );
  return {
    el,
    read(): Bounds | string {
      const pats = sortedSet(repos.value.split(/\s+/).map(normalise).filter(Boolean));
      const bad = pats.find((p) => !validPattern(p));
      if (bad) return `"${bad}" is not a pattern (owner/name, owner/*, */*)`;
      const b: Bounds = {
        repositories: pats,
        levels: write.checked ? [...LEVELS] : ["read"],
        caps: sortedSet([...caps].filter(([, x]) => x.checked).map(([n]) => n)),
        wildcards: wild.checked,
        max_repositories: Math.round(Number(maxRepos.el.value)),
        default_ttl_seconds: Math.round(Number(defMin.el.value)) * 60,
        max_ttl_seconds: Math.round(Number(maxMin.el.value)) * 60,
        standing_cap_seconds: Number(standing.value),
        issues: issues.checked,
      };
      const ru = regURL.value.trim().toLowerCase().replace(/\/+$/, "");
      if (ru) b.registry_url = ru;
      return boundsProblem(b) ?? b;
    },
  };
}

// ---- what Forgejo said, in plain words ----

/** What Forgejo said about a pasted address and token, for the setup (`bot`: the name the owner
 * gave) and for Replace token (`old`: the item it would change). */
function checkReport(c: FJCheck, opts: { bot?: string; old?: FJItemView }): { el: HTMLElement; blocks: boolean } {
  const fs: Finding[] = [];
  const old = opts.old;
  if (old) {
    if (c.base_url !== old.base_url) fs.push({ severity: "bad", blocks: true, text: `This is a token of ${c.base_url}, not of ${old.base_url}: a new token keeps the address. For another Forgejo, add a new item.` });
    if (c.user_id !== old.user_id) fs.push({ severity: "bad", blocks: true, text: `This token is the account ${c.login}, not the bot ${old.login}: a new token keeps the account. For another account, add a new item.` });
    else if (c.digest === old.digest) fs.push({ severity: "bad", blocks: true, text: "This is the token the item holds already: make a new one on Forgejo." });
  } else if (opts.bot && c.login !== opts.bot) {
    fs.push({ severity: "warn", text: `The token is the account ${c.login}, not ${opts.bot} as you named the bot above. If that is not the account you meant, paste another token.` });
  }
  for (const w of c.warnings) fs.push({ severity: "warn", text: sentence(w) });
  const blocks = fs.some((f) => f.blocks);
  if (!blocks && !c.warnings.length) fs.push({ severity: "ok", text: "Forgejo accepts the token, and the account is not a site administrator." });
  const el = h(
    "div",
    { class: "gh-report fj-report" },
    h(
      "dl",
      { class: "facts" },
      fact("Forgejo", h("span", { class: "mono" }, vt(c.base_url)), c.version ? h("span", { class: "muted" }, " · version ", vt(c.version)) : null),
      fact("Bot account", h("strong", null, vt(c.login)), h("span", { class: "muted" }, ` · user ${c.user_id}`)),
      fact("Clone hosts", c.clone_hosts.length ? h("span", { class: "mono" }, vt(c.clone_hosts.join(", "))) : h("span", { class: "muted" }, "none learnt yet")),
      fact("Token", h("span", { class: "mono" }, vt(c.digest)), h("span", { class: "muted" }, " (a digest: the token itself is not shown again)")),
    ),
    h("p", null, "Everything done through this item acts as ", h("strong", null, vt(c.login)), " on Forgejo, never as you. Not the account you meant? Paste another token."),
    findingsList(fs),
    blocks ? h("p", { class: "error" }, "Not usable as it is: paste another token.") : null,
  );
  return { el, blocks };
}

// ---- Add item → Forgejo bot: the guided setup ----

const STEPS = ["What it is", "Make the bot", "Address and token", "Check", "Name and limits"];

/** The guided setup: what the bot is for, the commands that make it and its token (the name
 * filled in), the address and the token, Forgejo's answer in plain words, name and bounds, one
 * tap. Nothing is stored before that tap. */
export function newForgejo(host: VaultHost, seal: SealView, { org, service }: Place, forget: (f: () => void) => void, created?: (setId: string) => void, frozen?: HTMLElement): HTMLElement {
  const title = h("input", { type: "text", class: "text", id: "fj-title", maxlength: "64", placeholder: "Forgejo", autocomplete: "off" });
  const slug = h("input", { type: "text", class: "text mono", id: "fj-slug", maxlength: "63", placeholder: "forgejo", autocomplete: "off", spellcheck: "false" });
  const bot = h("input", { type: "text", class: "text mono", id: "fj-bot", maxlength: "40", autocomplete: "off", spellcheck: "false" });
  bot.value = DEFAULT_BOT;
  const base = h("input", { type: "url", class: "text mono", id: "fj-base", autocomplete: "off", spellcheck: "false", placeholder: "https://forgejo.example.com" });
  const token = passwordInput("fj-token");
  const clear = () => (token.value = "");
  forget(clear);
  const progress = h("ol", { class: "add-steps gh-progress", "aria-label": "Steps" });
  const checked = h("div", { class: "gh-checked fj-checked", role: "status" });
  const boundsBox = h("div", { class: "gh-bounds-box" });
  const slot = h("div", { class: "vault-slot" });
  const error = h("p", { class: "error", role: "alert" });
  const root = h("div", { class: "card vault-new-signer vault-new-forgejo gh-wizard" });
  const parent = { org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: service.id, service_slug: service.slug, service_title: service.title };
  let sealed: SealedToken | undefined;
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
      h("p", null, "aqmas keeps the token of a ", h("strong", null, "dedicated Forgejo account for agents"), " (a bot, for example ", h("span", { class: "mono" }, DEFAULT_BOT), ") in its sealed store, never your own account's. Hosts never see the token: an agent runs ", h("span", { class: "mono" }, "aqmas fj"), ", and the broker checks every API call against a grant you approved, then adds the token itself."),
      h("p", null, "Everything agents do shows as the bot. What the bot cannot reach on Forgejo (it sees only the repositories it is a collaborator on) no grant reaches. aqmas refuses a token whose account is a site administrator."),
      h("p", null, "Git stays on SSH: clones and pushes use Forgejo's SSH server with aqmas SSH certificates, as before. This item is for the API: issues, pull requests, Actions runs and logs, releases."),
      h("p", null, "You make the bot and its token on the Forgejo host, paste the address and the token here, read what Forgejo says, choose what hosts may ask for, and approve with your passkey. Nothing is stored before that tap."),
      actions(btn("Start", "approve", () => go(1))),
    ),
  );

  // 2. The bot and its token.
  const cmds = h("code", null);
  const botErr = h("p", { class: "error", role: "alert" });
  const next1 = btn("Next: address and token", "approve", () => go(2));
  const nameOf = () => bot.value.trim().toLowerCase();
  const drawCmds = () => {
    const p = botNameProblem(nameOf());
    botErr.textContent = p ? "Bot name: " + p + "." : "";
    next1.disabled = !!p;
    cmds.textContent = botCommands(p ? "NAME" : nameOf());
  };
  bot.addEventListener("input", drawCmds);
  const collab = h("span", { class: "mono fj-bot-name" });
  bot.addEventListener("input", () => (collab.textContent = nameOf() || DEFAULT_BOT));
  collab.textContent = DEFAULT_BOT;
  sections.push(
    step(
      1,
      "Make the bot account and its token",
      h("div", { class: "field" }, h("label", { for: bot.id }, "The bot's user name"), bot),
      botErr,
      h(
        "ol",
        { class: "gh-howto" },
        h("li", null, "On the Forgejo host, as an administrator, run these two commands (where Forgejo runs, as the user it runs as; in a container, inside it). The second prints the token once: copy it.", h("div", { class: "command" }, h("pre", null, cmds), copyButton(() => cmds.textContent ?? ""))),
        h("li", null, "Add ", collab, " as a collaborator on each repository agents may use: ", h("strong", null, "Read"), " where they only work on issues, ", h("strong", null, "Write"), " for code work. It sees nothing else, so no grant reaches anything else."),
        h("li", null, "Do not make it a site administrator: aqmas refuses such a token."),
      ),
      actions(btn("Back", "", () => go(0)), next1),
    ),
  );
  drawCmds();

  // 3. The address and the token.
  const check = btn("Check with Forgejo", "approve", () => void runCheck());
  const shape = h("p", { class: "error", role: "alert" });
  const ready = () => {
    let p: string | null = null;
    if (base.value.trim()) {
      try {
        normaliseBaseURL(base.value);
      } catch (e) {
        p = "Address: " + (e as Error).message + ".";
      }
    }
    if (!p && token.value) p = tokenProblem(token.value);
    shape.textContent = p ?? "";
    check.disabled = !!p || !base.value.trim() || !token.value.trim();
  };
  base.addEventListener("input", ready);
  token.addEventListener("input", ready);
  sections.push(
    step(
      2,
      "Paste the address and the token",
      h("div", { class: "field" }, h("label", { for: base.id }, "Forgejo's address (as the bastion reaches it)"), base),
      h("div", { class: "field" }, h("label", { for: token.id }, "The bot's token (paste it here)"), token),
      shape,
      h("p", { class: "hint muted" }, "The token stays in this field until you press Check with Forgejo; then it is encrypted in this tab for aqmas and the field is cleared. aqmas asks Forgejo who the token is; nothing is stored yet."),
      actions(btn("Back", "", () => go(1)), check),
    ),
  );
  ready();

  // 4. What Forgejo says.
  const next3 = btn("Continue: name and limits", "approve", () => go(4));
  next3.disabled = true;
  // One check at a time; a result that arrives after "Paste another token" is dropped.
  let run = 0;
  let busy = false;
  const again = () => {
    run++;
    sealed = undefined;
    editor = undefined;
    next3.disabled = true;
    replace(checked);
    replace(boundsBox);
    go(2);
  };
  sections.push(step(3, "What Forgejo says", checked, actions(btn("Paste another token", "", again), next3)));

  const runCheck = async () => {
    if (busy) return;
    const t = token.value, b = base.value;
    if (!t.trim() || !b.trim()) return go(2);
    busy = true;
    check.disabled = true;
    const mine = ++run;
    clear(); // sealed below; the field never holds the token longer than this click
    sealed = undefined;
    editor = undefined;
    next3.disabled = true;
    replace(boundsBox);
    go(3);
    replace(checked, h("p", { class: "muted" }, "Asking Forgejo through aqmas…"));
    try {
      const s = await forgejoCheck(host.api, seal, setId, b, t);
      if (mine !== run) return;
      const r = checkReport(s.check, { bot: nameOf() });
      replace(checked, r.el);
      next3.disabled = r.blocks;
      if (r.blocks) return;
      sealed = s;
      editor = boundsEditor(defaultBounds(), "fjn");
      replace(boundsBox, editor.el);
      if (!title.value) {
        title.value = "Forgejo";
        if (!slug.dataset["typed"]) slug.value = "forgejo";
      }
    } catch (e) {
      if (mine === run) replace(checked, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing was stored. Paste the token again."));
    } finally {
      busy = false;
      ready();
    }
  };

  // 5. Name and limits, then the tap.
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
    ceremony<ForgejoCreated>(
      slot,
      host.auth,
      "Create with passkey",
      "approve",
      () => forgejoCreate(host.api, seal, parent, set, s, b, location.hostname),
      () => [heading(org.title, service.title, set.title), h("p", null, "Everything done through this item acts as the bot ", h("strong", null, vt(s.check.login)), " on ", h("span", { class: "mono" }, vt(s.check.base_url)), ". The token stays in the sealed store; hosts reach Forgejo only through aqmas, each grant approved by you."), h("p", { class: "hint muted" }, vt(describeBounds(b)))],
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
      4,
      "Name it and choose what hosts may ask for",
      h("p", { class: "hint muted" }, "Hosts admitted to ", h("bdi", null, vt(org.title)), " may ask for it. A host uses its only Forgejo item unless told which, so one item per Forgejo in an organisation is usual."),
      h("div", { class: "vault-selects" }, h("div", { class: "field" }, h("label", { for: title.id }, "Name"), title), h("div", { class: "field" }, h("label", { for: slug.id }, "Slug (in the path agents use)"), slug)),
      h("p", { class: "hint muted" }, "These are the most any request may ask for; each grant and each issue still needs your tap. The defaults: every repository the bot reaches, read and write, every capability (high-risk ones always come on a red card and last an hour at most), no wildcards, no “don't ask again”, issues on."),
      boundsBox,
      error,
      h("p", { class: "hint muted" }, "Approve within five minutes of the check: after that aqmas has forgotten the sealed token, and you paste it again."),
      actions(btn("Back", "", () => go(3)), create),
      slot,
    ),
  );

  append(root, [h("h3", null, "Set up a Forgejo bot in ", h("bdi", null, vt(org.title)), " › ", h("bdi", null, vt(service.title))), progress, sections]);
  go(0, false);
  return root;
}

// ---- the item's page: status, check again, replace token, bounds ----

/** "Check again" answers, kept across redraws of the item. Page memory only. Each is about the
 * token the item held then (`digest`): after a Replace it no longer applies. */
const rechecks = new Map<string, { digest: string; result?: FJRecheck; error?: string; closed?: boolean }>();
function recheckOf(set: VaultSet, g: FJItemView) {
  const r = rechecks.get(set.set_id);
  if (r && r.digest !== g.digest) {
    rechecks.delete(set.set_id);
    return undefined;
  }
  return r;
}

function statusPanel(host: VaultHost, set: VaultSet, g: FJItemView, openReplace: () => void): HTMLElement {
  const panel = h("section", { class: "gh-status fj-status", "aria-label": "Status" });
  const result = h("div", { class: "gh-recheck fj-recheck", role: "status" });
  const draw = () => {
    const r = recheckOf(set, g);
    if (!r) return replace(result);
    if (r.closed) return replace(result, h("p", { class: "warn" }, "Not checked: this item's bucket is closed, so aqmas cannot use the token right now (that says nothing about the token). It opens with your next Forgejo approval for this item, or reopen it under ", inPage("Security → Buckets", "#/security"), "."));
    if (r.error) return replace(result, h("p", { class: "error" }, "Not checked: ", vt(r.error), "."));
    const x = r.result!;
    // Only a refusal, an administrator or another account says the token is bad; Forgejo being
    // away or failing says nothing about it.
    const bad = TOKEN_BAD.includes(x.status);
    const lines: Finding[] = x.ok ? [{ severity: "ok", text: `Forgejo confirms: the token works as ${g.login}.` }] : [];
    for (const p of x.problems) lines.push({ severity: bad ? "bad" : "warn", text: sentence(p) });
    replace(result, h("p", { class: "muted" }, "Checked again ", when(x.checked_at), ":"), findingsList(lines), bad ? h("div", { class: "actions start" }, btn("Replace the token…", "approve small", openReplace)) : null);
  };
  const again = btn("Check again", "small", async () => {
    again.disabled = true;
    replace(result, h("p", { class: "muted" }, "Asking Forgejo through aqmas…"));
    const digest = g.digest;
    try {
      rechecks.set(set.set_id, { digest, result: await forgejoRecheck(host.api, set) });
    } catch (e) {
      rechecks.set(set.set_id, { digest, closed: e instanceof ApiError && e.status === 423, error: message(e) });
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
      fact("Forgejo", h("span", { class: "mono" }, vt(g.base_url))),
      fact("Acts as the bot", h("strong", null, vt(g.login)), h("span", { class: "muted" }, ` · user ${g.user_id}`)),
      fact("Token", h("span", { class: "mono" }, vt(g.digest)), h("span", { class: "muted" }, " (a digest; the token cannot be revealed)")),
      fact("Clone hosts", g.clone_hosts.length ? h("span", { class: "mono" }, vt(g.clone_hosts.join(", "))) : h("span", { class: "muted" }, "none learnt")),
      fact("Last checked", g.checked_at ? when(g.checked_at) : h("span", { class: "muted" }, "unknown"), h("span", { class: "muted" }, " (when sealed, or the last Check again that succeeded)")),
    ),
    h("div", { class: "actions start" }, again, btn("Replace token…", "small", openReplace)),
    h("p", { class: "hint muted" }, "Check again asks Forgejo who the sealed token is now: no tap, nothing changes. It works while the item's bucket is open (during a grant, or after a Reopen)."),
    result,
  ]);
  draw();
  return panel;
}

/** Replace token: a new token of the same bot, checked, one tap. */
function replaceFlow(host: VaultHost, seal: SealView, set: VaultSet, g: FJItemView, forget: (f: () => void) => void, card: HTMLElement): HTMLDetailsElement {
  const box = h("details", { class: "vault-more gh-replace-box fj-replace-box" });
  const token = passwordInput(`fjr-token-${set.set_id}`);
  const clear = () => (token.value = "");
  forget(clear);
  const report = h("div", { class: "gh-checked fj-checked", role: "status" });
  const slot = h("div", { class: "vault-slot" });
  let sealed: SealedToken | undefined;
  const check = btn("Check with Forgejo", "small", async () => {
    const t = token.value;
    clear();
    sealed = undefined;
    go.disabled = true;
    check.disabled = true;
    replace(report, h("p", { class: "muted" }, "Asking Forgejo through aqmas…"));
    try {
      const s = await forgejoCheck(host.api, seal, set.set_id, g.base_url, t);
      const r = checkReport(s.check, { old: g });
      replace(report, r.el);
      go.disabled = r.blocks;
      if (!r.blocks) sealed = s;
    } catch (e) {
      replace(report, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing changed. Paste the token again."));
    }
  });
  check.disabled = true;
  token.addEventListener("input", () => (check.disabled = !!tokenProblem(token.value)));
  const go = btn("Replace with passkey…", "approve small", () => {
    const s = sealed;
    if (!s) return;
    ceremony(
      slot,
      host.auth,
      "Replace with passkey",
      "approve",
      () => forgejoToken(host.api, seal, set, s, location.hostname),
      (detail) => [h("p", null, vt(detail)), h("p", { class: "hint muted" }, "Afterwards, delete the old token on Forgejo (the bot's Settings → Applications, or as an administrator).")],
      () => {
        sealed = undefined;
        rechecks.delete(set.set_id); // about the old token
        host.changed();
      },
      () => (go.disabled = false),
      card,
    );
  });
  go.disabled = true;
  append(box, [
    h("summary", null, "Replace the token"),
    h("p", { class: "hint muted" }, "A new token of the same bot, ", h("strong", null, vt(g.login)), ", on the same Forgejo. Make the new one before deleting the old: the old one keeps working until you delete it. At the Replace this item's grants, “don't ask again” rules and waiting requests end; agents simply ask again."),
    h("div", { class: "command" }, h("pre", null, h("code", null, `forgejo admin user generate-access-token --username ${g.login} --token-name aqmas-${new Date().toISOString().slice(0, 10)} \\\n    --scopes write:issue,write:repository,read:user,read:organization,write:notification --raw`))),
    h("div", { class: "field" }, h("label", { for: token.id }, "New token"), token),
    h("div", { class: "actions start" }, check),
    report,
    h("div", { class: "actions start" }, go),
    slot,
  ]);
  return box;
}

export function forgejoView(host: VaultHost, seal: SealView, set: VaultSet, forget: (f: () => void) => void): HTMLElement {
  const card = h("article", { class: "card vault-signer vault-forgejo" });
  const g = set.forgejo;
  if (!g) {
    append(card, [heading(set.org_title, set.service_title, set.set_title), h("p", { class: "error" }, "This server did not describe the Forgejo item. Reload.")]);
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
  const cmds = [`aqmas fj issue list --item ${p} --repo OWNER/NAME --why "…"`, `aqmas fj issue create --item ${p} --repo OWNER/NAME --title "…" --body-file notes.md --why "…"`, `aqmas fj api --item ${p} --access write -X PATCH /repos/OWNER/NAME/issues/3 -f state=closed --why "…"`];
  append(card, [
    heading(set.org_title, set.service_title, set.set_title),
    h("p", { class: "muted" }, h("span", { class: "mono" }, vt(p)), " · Forgejo bot · revision ", String(set.revision)),
    statusPanel(host, set, g, openReplace),
    h("p", { class: "hint muted" }, "The token never leaves the sealed store and cannot be revealed. Git (clones and pushes) goes over SSH with aqmas certificates, not through this item."),
    h("h4", null, "What hosts may ask for"),
    h("p", null, vt(describeBounds(g.bounds))),
    h("h4", null, "Use it on a host"),
    cmds.map((c) => h("div", { class: "command" }, h("pre", null, h("code", null, vt(c))), copyButton(() => c))),
  ]);
  const ed = boundsEditor(g.bounds, `fjb-${set.set_id}`);
  const error = h("p", { class: "error", role: "alert" });
  const save = btn("Review bounds…", "approve small", () => {
    const nb = ed.read();
    if (typeof nb === "string") {
      error.textContent = nb;
      return;
    }
    error.textContent = "";
    ceremony(slot, host.auth, "Change with passkey", "approve", () => forgejoBounds(host.api, seal, set, nb, location.hostname), (detail) => [h("p", null, vt(detail))], () => host.changed(), undefined, card);
  });
  card.append(h("details", { class: "vault-more gh-edit fj-edit" }, h("summary", null, "Edit what hosts may ask for"), ed.el, error, h("div", { class: "actions start" }, save)), rotate, slot);
  return card;
}

// ---- grant requests, grants and rules ----

const actsAs = (login: string, set: VaultSet) => h("p", { class: "target gh-acts fj-acts" }, "Calls act as the bot ", h("strong", null, vt(login)), " on Forgejo", set.forgejo ? [" (", h("span", { class: "mono" }, vt(set.forgejo.base_url)), ")"] : null, ", not as you: everything shows as that account, and it reaches only the repositories it is a collaborator on.");

function grantCard(host: VaultHost, seal: SealView, state: VaultState, req: FJOwnerRequest): HTMLElement {
  const set = state.sets.find((s) => s.set_id === req.set_id);
  const live = req.status === "approved";
  const slot = h("div", { class: "vault-slot" });
  const high = live ? (req.grant_caps ?? []).some(isHighRisk) : req.caps.some(isHighRisk);
  const kind = live ? (req.standing_until ? "Forgejo grant · don't ask again" : "Forgejo grant") : "Forgejo request";
  const base = {
    kind,
    high: high ? "High risk" : undefined,
    host: req.host,
    address: req.address,
    ref: req.id.slice(-6).toUpperCase(),
    className: "forgejo-card" + (high ? " key-leaves" : ""),
    setId: req.set_id,
    attrs: { "data-id": req.id } as Record<`data-${string}`, string>,
  };
  if (!set || set.kind !== "forgejo")
    return approvalCard({ ...base, what: h("p", { class: "target mono" }, vt(req.path)), warnings: [h("p", { class: "error" }, "This page does not know that Forgejo item. Reload; do not approve.")], actions: [] });
  const mismatch = catalogueMismatch(state.forgejo_capabilities);
  const above = [heading(set.org_title, set.service_title, set.set_title)];
  if (mismatch) return approvalCard({ ...base, above, what: h("p", { class: "target mono" }, vt(pathOf(set))), warnings: [h("p", { class: "error" }, mismatch)], actions: [] });
  const level = live ? (req.grant_level ?? "") : req.level;
  const repos = live ? (req.grant_repositories ?? []) : req.repositories;
  const caps = live ? (req.grant_caps ?? []) : req.caps;
  const registry = live ? (req.grant_registry ?? []) : (req.registry ?? []);
  above.push(h("p", { class: "mono" }, vt(pathOf(set))));
  const what = actsAs(req.login, set);
  const warnings = set.forgejo && req.login !== set.forgejo.login ? [h("p", { class: "error" }, `This request names the bot ${req.login}, but the item acts as ${set.forgejo.login}. Reload; do not approve.`)] : [];
  const facts = [
    fact("Class", vt(req.class)),
    h("dt", null, "Level"),
    h("dd", { class: level === "write" ? "warn" : "" }, level === "write" ? "write (and read)" : "read"),
    fact("Duration", live && req.until ? ["ends in ", countdown(req.until)] : duration(req.ttl_seconds)),
  ];
  const more = [
    h("h4", null, repos.length === 1 ? "Repository" : `${repos.length} repositories`),
    repos.length ? h("ul", { class: "gh-repos fj-repos" }, repos.map(repoLine)) : h("p", { class: "muted" }, "none (account-level capabilities only)"),
    caps.length ? [h("h4", null, "Capabilities"), h("ul", { class: "gh-caps-list fj-caps-list" }, caps.map(capLine))] : null,
    registry.length
      ? [
          h("h4", null, "Container registry of"),
          h("ul", { class: "gh-repos fj-registry" }, registry.map((o) => h("li", { class: "mono" }, vt(o)))),
          h("p", { class: level === "write" ? "warn" : "muted" }, level === "write" ? "Pushes images to these owners' registry as the bot, which other hosts may then pull and run; deleting needs packages." : "Pulls these owners' images as the bot."),
        ]
      : null,
    level === "write" ? h("p", { class: "warn gh-write-warn" }, "Writes can create commits, branches and tags through the API, which may start workflows that use the repository's secrets.") : null,
    h("p", { class: "hint muted" }, "The token stays on the bastion; revoking stops the next call."),
  ];
  const decide = (action: FJDecision, choice: FJChoice | undefined, cls: string, label: string) =>
    ceremony(slot, host.auth, label, cls, () => forgejoDecision(host.api, seal, set, req, action, choice, location.hostname), (detail) => [h("p", { class: action === "forgejo-approve" && accessHighRisk({ caps: choice?.caps ?? [] }) ? "bad" : "warn" }, vt(detail))], () => host.changed(), () => (el.querySelector<HTMLElement>(".actions")!.hidden = false), el, action === "forgejo-deny");
  const hide = () => (el.querySelector<HTMLElement>(".actions")!.hidden = true);
  let el: HTMLElement;
  if (live) {
    const actions = [btn("Revoke…", "deny", () => (hide(), decide("forgejo-revoke", undefined, "deny", "Revoke with passkey")))];
    if (req.standing_until) actions.push(btn("Stop don't ask again…", "deny", () => (hide(), decide("forgejo-standing-revoke", undefined, "deny", "Stop with passkey"))));
    el = approvalCard({
      ...base,
      above,
      what,
      warnings,
      facts,
      more: [
        ...more,
        h("p", { class: "muted" }, `${req.calls} call${req.calls === 1 ? "" : "s"}, ${req.writes} write${req.writes === 1 ? "" : "s"} so far.`, req.rule ? " Approved by a “don't ask again” rule." : ""),
        req.standing_until ? h("p", { class: "warn" }, "“Don't ask again” for this host until ", new Date(req.standing_until).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }), ".") : null,
      ],
      reason: reasonBox(req.reason),
      actions,
      after: [slot],
    });
    return el;
  }
  // Pending: narrowing controls, nothing preselected beyond what was asked; "don't ask again" off.
  const repoBoxes = req.repositories.map((r) => {
    const x = h("input", { type: "checkbox", id: `fjq-r-${req.id}-${r}` });
    x.checked = true;
    x.value = r;
    return x;
  });
  const capBoxes = req.caps.map((c) => {
    const x = h("input", { type: "checkbox", id: `fjq-c-${req.id}-${c}` });
    x.checked = true;
    x.value = c;
    return x;
  });
  const regBoxes = (req.registry ?? []).map((o) => {
    const x = h("input", { type: "checkbox", id: `fjq-o-${req.id}-${o}` });
    x.checked = true;
    x.value = o;
    return x;
  });
  const lvl = h("select", { class: "text", id: `fjq-l-${req.id}` }, LEVELS.filter((l) => levelRank(l) <= levelRank(req.level)).map((l) => h("option", { value: l }, l)));
  lvl.value = req.level;
  const minutes = h("input", { type: "number", class: "text num", id: `fjq-m-${req.id}`, inputmode: "numeric" });
  const maxMin = Math.max(1, Math.floor(req.ttl_seconds / 60));
  minutes.value = String(maxMin);
  minutes.min = "1";
  minutes.max = String(maxMin);
  const st = h("select", { class: "text", id: `fjq-s-${req.id}` });
  const blunt = h("p", { class: "warn" });
  const choice = (): FJChoice => ({
    repositories: sortedSet(repoBoxes.filter((x) => x.checked).map((x) => x.value)),
    level: lvl.value,
    caps: sortedSet(capBoxes.filter((x) => x.checked).map((x) => x.value)),
    ttl_seconds: Math.round(Number(minutes.value) * 60),
    standing_seconds: Number(st.value || 0),
    ...(regBoxes.length ? { registry: sortedSet(regBoxes.filter((x) => x.checked).map((x) => x.value)) } : {}),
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
    const p = choiceProblem(req, choice());
    blunt.className = p ? "error" : hi ? "bad" : "warn";
    const on = [c.repositories.join(", "), c.registry?.length ? `the registry of ${c.registry.join(", ")}` : ""].filter(Boolean).join(" and ");
    blunt.textContent = p ? "Not possible: " + p : `${req.host} may act as the bot ${req.login} on ${on || "no repository"} at ${c.level}${c.caps.length ? ` with ${c.caps.join(", ")}` : ""} for ${duration(c.ttl_seconds)}.`;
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
          return forgejoDecision(host.api, seal, set, req, "forgejo-approve", c, location.hostname);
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
  for (const x of [...repoBoxes, ...capBoxes, ...regBoxes]) x.addEventListener("change", chose);
  for (const x of [lvl, minutes, st]) x.addEventListener("input", chose);
  lvl.addEventListener("change", chose);
  st.addEventListener("change", chose);
  el = approvalCard({
    ...base,
    above,
    what,
    warnings,
    facts,
    more,
    reason: reasonBox(req.reason),
    controls: [
      h(
        "details",
        { class: "gh-narrow" },
        h("summary", null, "Approve less"),
        repoBoxes.length ? h("fieldset", null, h("legend", null, "Repositories"), repoBoxes.map((x) => h("label", { class: "check", for: x.id }, x, " ", h("span", { class: "mono" }, vt(x.value))))) : null,
        capBoxes.length ? h("fieldset", null, h("legend", null, "Capabilities"), capBoxes.map((x) => h("label", { class: "check" + (isHighRisk(x.value) ? " bad" : ""), for: x.id }, x, " ", h("span", { class: "mono" }, vt(x.value))))) : null,
        regBoxes.length ? h("fieldset", null, h("legend", null, "Container registry of (with the registry capability)"), regBoxes.map((x) => h("label", { class: "check", for: x.id }, x, " ", h("span", { class: "mono" }, vt(x.value))))) : null,
        h("div", { class: "sign-limits" }, h("label", { for: lvl.id }, "Level ", lvl), h("label", { for: minutes.id }, "Minutes (at most ", String(maxMin), ") ", minutes)),
      ),
      h("div", { class: "sign-limits" }, h("label", { for: st.id }, "Don't ask again ", st)),
      blunt,
    ],
    actions: [
      btn("Deny…", "deny", () => (hide(), decide("forgejo-deny", undefined, "deny", "Deny with passkey"))),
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
            decide("forgejo-approve", c, accessHighRisk(c) ? "deny" : "approve", "Approve with passkey");
          }),
    ],
    after: rc ? [rc.ready.alerts, rc.ready.status, rc.error, rc.ready.details, slot] : [slot],
  });
  draw();
  return el;
}

// ---- issues filed with their exact text ----

/** Issues decided on this page and what came of them, so the result stays in sight after the
 * card's request is no longer listed. Page memory only; each goes after an hour or Dismiss. */
const decidedIssues = new Map<string, { issue: FJOwnerIssue; result: FJIssue; at: number }>();
const RESULT_KEEP_MS = 3_600_000;
function liveResults(): { issue: FJOwnerIssue; result: FJIssue; at: number }[] {
  for (const [id, x] of decidedIssues) if (Date.now() - x.at > RESULT_KEEP_MS) decidedIssues.delete(id);
  return [...decidedIssues.values()];
}

/** "Filed #12" with its link (on the item's own Forgejo only), or why it was not filed. */
function filedLine(set: VaultSet | undefined, r: FJIssue): HTMLElement {
  if (r.status === "filed") {
    const link = set ? issueLink(set, r.url) : null;
    const num = `#${r.number}`;
    return h("p", { class: "fj-filed", role: "status" }, "Filed ", link ? outLink(num, link) : h("strong", null, num), " in ", h("span", { class: "mono" }, vt(r.repository)), ".", link ? null : r.url ? [" ", h("span", { class: "mono muted" }, vt(r.url))] : null);
  }
  return h("p", { class: "error fj-failed", role: "alert" }, "Not filed: ", vt(r.error || "Forgejo did not say why"), ". The agent may ask again.");
}

function resultCard(host: VaultHost, state: VaultState, x: { issue: FJOwnerIssue; result: FJIssue }): HTMLElement {
  const set = state.sets.find((s) => s.set_id === x.issue.set_id);
  const filed = x.result.status === "filed";
  return approvalCard({
    kind: filed ? "Forgejo issue · filed" : "Forgejo issue · not filed",
    host: x.issue.host,
    address: x.issue.address,
    ref: x.issue.id.slice(-6).toUpperCase(),
    className: "forgejo-issue-card fj-result",
    attrs: { "data-id": x.issue.id },
    above: set ? [heading(set.org_title, set.service_title, set.set_title)] : undefined,
    what: filedLine(set, x.result),
    facts: [...fact("Title", h("bdi", null, vt(x.issue.title))), ...fact("Repository", h("span", { class: "mono" }, vt(x.issue.repository)))],
    actions: [
      btn("Dismiss", "small", () => {
        decidedIssues.delete(x.issue.id);
        host.changed();
      }),
    ],
  });
}

/** "Exactly what your passkey signs": the canonical, as other cards show it. */
const signedText = (canonical: string) => h("details", { class: "signed" }, h("summary", null, "Exactly what your passkey signs"), h("pre", { class: "cmd" }, vt(canonical)));

function issueCard(host: VaultHost, seal: SealView, state: VaultState, issue: FJOwnerIssue): HTMLElement {
  const set = state.sets.find((s) => s.set_id === issue.set_id);
  const slot = h("div", { class: "vault-slot" });
  const result = h("div", { class: "fj-issue-result" });
  const base = {
    kind: "Forgejo issue",
    host: issue.host,
    address: issue.address,
    ref: issue.id.slice(-6).toUpperCase(),
    className: "forgejo-issue-card",
    setId: issue.set_id,
    attrs: { "data-id": issue.id } as Record<`data-${string}`, string>,
  };
  if (!set || set.kind !== "forgejo" || !set.forgejo)
    return approvalCard({ ...base, what: h("p", { class: "target mono" }, vt(issue.path)), warnings: [h("p", { class: "error" }, "This page does not know that Forgejo item. Reload; do not approve.")], actions: [] });
  const g = set.forgejo;
  const labels = sortedSet(issue.labels ?? []);
  const bytes = utf8.encode(issue.body).length;
  const problem = h("div", { class: "fj-issue-problem" });
  const warnings: Child[] = [problem];
  if (issue.login !== g.login) warnings.push(h("p", { class: "error" }, `This issue names the bot ${issue.login}, but the item acts as ${g.login}. Reload; do not approve.`));
  if (!footerNamesHost(issue)) warnings.push(h("p", { class: "warn" }, "The body does not end with the footer naming ", h("bdi", null, vt(issue.host)), ": read it to the end."));
  const above = [heading(set.org_title, set.service_title, set.set_title), h("p", { class: "mono" }, vt(pathOf(set)))];
  const what = h("p", { class: "target fj-issue-what" }, "File an issue in ", h("span", { class: "mono" }, vt(issue.repository)), " as the bot ", h("strong", null, vt(issue.login)), ", with exactly this text. It is filed as the bot, not as you.");
  const facts = [
    fact("Repository", h("span", { class: "mono" }, vt(issue.repository))),
    fact("Title", h("strong", { class: "fj-issue-title", dir: "auto" }, vt(issue.title))),
    fact("Labels", labels.length ? h("ul", { class: "gh-scopes fj-labels" }, labels.map((l) => h("li", null, vt(l)))) : h("span", { class: "muted" }, "none")),
    fact("Forgejo", h("span", { class: "mono" }, vt(g.base_url))),
    fact("Class", vt(issue.class)),
  ];
  const more = [
    h("h4", null, "Body, exactly as it will be filed"),
    h("p", { class: "hint muted" }, "Plain text, as the agent wrote it (Forgejo shows it as Markdown once filed). Invisible and direction-changing characters are shown as ⟨U+…⟩. The last lines are the footer aqmas adds, naming the host that asked."),
    h("pre", { class: "fj-issue-body" }, vt(issue.body)),
    h("p", { class: "muted small" }, `${bytes.toLocaleString("en-GB")} bytes · SHA-256 `, h("span", { class: "mono" }, vt(issue.body_sha256))),
    h("p", { class: "hint muted" }, "The text cannot be changed here. To have it changed, deny with a reason: the agent sees it and may ask again."),
  ];
  const decide = (action: FJIssueDecision, label: string, cls: string) => {
    let canonical = "";
    ceremony<FJIssue | null>(
      slot,
      host.auth,
      label,
      cls,
      async () => {
        const p = await forgejoIssueDecision(host.api, seal, set, issue, action, location.hostname);
        canonical = p.canonical;
        return p;
      },
      (detail) => [h("p", { class: "warn" }, vt(detail)), signedText(canonical)],
      (out) => {
        el.querySelector<HTMLElement>(".actions")!.hidden = true;
        if (out) {
          decidedIssues.set(issue.id, { issue, result: out, at: Date.now() });
          replace(result, filedLine(set, out));
        } else replace(result, h("p", { class: "muted", role: "status" }, "Denied: nothing was filed."));
        host.changed();
      },
      () => (el.querySelector<HTMLElement>(".actions")!.hidden = false),
      el,
      action === "forgejo-issue-deny",
    );
  };
  const hide = () => (el.querySelector<HTMLElement>(".actions")!.hidden = true);
  const approve = btn("Approve and file…", "approve", () => (hide(), decide("forgejo-issue-approve", "Approve and file with passkey", "approve")));
  const el: HTMLElement = approvalCard({
    ...base,
    above,
    what,
    warnings,
    facts,
    more,
    reason: reasonBox(issue.reason),
    actions: [btn("Deny…", "deny", () => (hide(), decide("forgejo-issue-deny", "Deny with passkey", "deny"))), approve],
    after: [slot, result],
  });
  // The form and the server's own hash, checked against the text shown (asynchronous: a hash).
  issueShownProblem(issue).then(
    (p) => {
      if (!p) return;
      approve.disabled = true;
      replace(problem, h("p", { class: "error" }, "Not as shown: ", vt(p), ". Do not approve; deny it."));
    },
    () => {
      approve.disabled = true;
      replace(problem, h("p", { class: "error" }, "The body could not be checked. Do not approve; deny it."));
    },
  );
  return el;
}

/** Forgejo requests, live grants and rules, issues waiting and issues just decided, as
 * Approvals page items. */
export function forgejoItems(host: VaultHost, seal: SealView, state: VaultState): QueueItem[] {
  const issues = (state.forgejo_issues ?? []).filter((x) => x.status === "pending");
  const waiting = new Set(issues.map((x) => x.id));
  return [
    ...(state.forgejo ?? []).map((r) => ({ id: r.id, at: askedAt(r.id), waiting: r.status === "pending", data: r, card: () => grantCard(host, seal, state, r) })),
    ...issues.map((x) => ({ id: x.id, at: askedAt(x.id), waiting: true, data: x, card: () => issueCard(host, seal, state, x) })),
    ...liveResults()
      .filter((x) => !waiting.has(x.issue.id))
      .map((x) => ({ id: x.issue.id, at: askedAt(x.issue.id), waiting: false, data: x.result, card: () => resultCard(host, state, x) })),
  ];
}

/** Pending requests and issues first, then what was just filed, then live grants and rules.
 * `only`: one item's (its page). */
export function forgejoCards(host: VaultHost, seal: SealView, state: VaultState, only?: string): HTMLElement[] {
  type One = { id: string; order: number; card: () => HTMLElement };
  const mine = (x: { set_id: string }) => !only || x.set_id === only;
  const issues = (state.forgejo_issues ?? []).filter((x) => x.status === "pending" && mine(x));
  const waiting = new Set(issues.map((x) => x.id));
  const all: One[] = [
    ...(state.forgejo ?? []).filter(mine).map((r) => ({ id: r.id, order: r.status === "pending" ? 0 : 2, card: () => grantCard(host, seal, state, r) })),
    ...issues.map((x) => ({ id: x.id, order: 0, card: () => issueCard(host, seal, state, x) })),
    ...liveResults()
      .filter((x) => !waiting.has(x.issue.id) && mine(x.issue))
      .map((x) => ({ id: x.issue.id, order: 1, card: () => resultCard(host, state, x) })),
  ];
  return all.sort((a, b) => a.order - b.order || newestFirst(a, b)).map((x) => x.card());
}

/** Forget the issue results this page keeps (page memory). */
export function forgetIssueResults(): void {
  decidedIssues.clear();
}
