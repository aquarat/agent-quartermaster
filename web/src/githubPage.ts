// GitHub items and requests on the page (docs/GITHUB.md §1-2): the guided setup (Vault → Add
// item → GitHub, also at #/vault/new-github), the item's status panel with "Check again" and the
// guided Replace, the bounds editor, and the approval cards with narrowing. Every canonical
// check is in github.ts and every judgement of a token in ghscopes.ts; this file only draws.
// Pasted tokens live in password inputs and are cleared as soon as they are sealed, on Cancel
// and when the form is dropped.
import { ApiError } from "./api";
import { approvalCard, fact, reasonBox } from "./card";
import { type Child, append, h, replace } from "./dom";
import { ago, absoluteTime, countdown, duration, newestFirst, visibleText as vt } from "./format";
import { type Bounds, CAPABILITIES, CAP_WORKFLOWS, HIGH_RISK_MAX_SECONDS, LEVELS, MAX_REPOSITORIES, accessHighRisk, boundsProblem, defaultBounds, isHighRisk, isWildcard, levelRank, lookupCap, normalise, sortedSet, validPattern } from "./ghaccess";
import { type Finding, GITHUB_TOKENS, RECOMMENDED_SCOPES, WORKFLOW_SCOPE, capsLacking, covers, expiryShort, mainTokenURL, missingScopes, pairFindings, scopeDrift, tokenFindings, tokenShape, workflowTokenURL } from "./ghscopes";
import { type GHChoice, type GHDecision, type GHOwnerRequest, type GHRecheck, type GHTokenRecord, type GitHubCreated, type SealedTokens, STANDING_CHOICES, catalogueMismatch, choiceProblem, describeBounds, githubBounds, githubCheck, githubCreate, githubDecision, githubRecheck, githubReplace, workflowCapable } from "./github";
import { type SealView } from "./sealPanel";
import { askedAt, type QueueItem } from "./queue";
import { readyCeremony } from "./readyCard";
import { type VaultSet, type VaultState, newSetId } from "./vault";
import { type Place, SLUG_RE, TITLE_RE, btn, ceremony, slugify, type VaultHost } from "./vaultPage";

const pathOf = (s: { org_slug: string; service_slug: string; set_slug: string }) => `${s.org_slug}/${s.service_slug}/${s.set_slug}`;
const message = (e: unknown) => vt(e instanceof Error ? e.message : String(e));
const heading = (o: string, s: string, i: string) => h("h3", { class: "vault-scope" }, h("bdi", null, vt(o)), " › ", h("bdi", null, vt(s)), " › ", h("bdi", null, vt(i)));
const words = (s: number) => (s === 0 ? "off" : s % 3600 === 0 ? `${s / 3600} hour${s === 3600 ? "" : "s"}` : `${Math.round(s / 60)} minutes`);

/** One capability as the card names it: its name and the page's own description. */
function capLine(name: string): HTMLElement {
  const c = lookupCap(name);
  return h("li", { class: c?.high_risk ? "bad gh-cap high" : "gh-cap" }, h("span", { class: "mono" }, vt(name)), c?.high_risk ? h("span", { class: "badge bad" }, "high risk") : null, " ", h("span", { class: "muted" }, vt(c?.title ?? "unknown capability: do not approve")));
}
function repoLine(name: string): HTMLElement {
  return h("li", { class: isWildcard(name) ? "bad gh-repo wildcard" : "gh-repo" }, h("span", { class: "mono" }, vt(name)), isWildcard(name) ? h("span", { class: "badge bad" }, "every repository of this owner") : null);
}

/** A link to GitHub in a new tab, without this page as its opener or referrer. */
function ghLink(text: Child, href: string, cls = "btn small gh-link"): HTMLAnchorElement {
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

const SEVERITY_WORD: Record<Finding["severity"], string> = { ok: "OK", info: "Note", warn: "Check", bad: "Problem" };
/** Findings as a list, each with its weight in a word (never colour alone). */
function findingsList(fs: Finding[]): HTMLElement | null {
  return fs.length ? h("ul", { class: "gh-findings" }, fs.map((f) => h("li", { class: `gh-f gh-f-${f.severity}` }, h("span", { class: "badge" }, SEVERITY_WORD[f.severity]), " ", vt(f.text)))) : null;
}

/** Scope names as chips; with `granted`, each marked as there (✓) or missing (✗). */
function scopeChips(scopes: readonly string[], granted?: readonly string[]): HTMLElement {
  return h(
    "ul",
    { class: "gh-scopes" },
    scopes.map((s) => {
      const has = granted ? covers(granted, s) : undefined;
      return h("li", { class: "mono" + (has === false ? " missing" : has ? " has" : "") }, has === false ? "✗ " : has ? "✓ " : "", s);
    }),
  );
}

function passwordInput(id: string, placeholder: string): HTMLInputElement {
  return h("input", { type: "password", class: "text mono", id, autocomplete: "off", spellcheck: "false", placeholder });
}

/** Shows what a pasted string looks like (GitHub's prefixes) as it is typed; `changed` gets
 * whether it may go on. Nothing is sent. */
function watchShape(input: HTMLInputElement, out: HTMLElement, changed: (ok: boolean) => void, required: boolean): void {
  input.addEventListener("input", () => {
    const f = tokenShape(input.value);
    replace(out, f ? findingsList([f]) : null);
    changed(!f?.blocks && (!required || !!input.value.trim()));
  });
}

// ---- the bounds editor ----

/** Inputs for every bound; read() gives the bounds or the reason they are refused. `lacking`
 * marks the capabilities the token cannot serve (its missing scopes): GitHub would refuse them. */
export function boundsEditor(initial: Bounds, workflows: boolean, idp: string, lacking?: Map<string, string[]>): { el: HTMLElement; read(): Bounds | string } {
  const repos = h("textarea", { class: "mono", id: `${idp}-repos`, spellcheck: "false", autocomplete: "off", "aria-label": "Repository patterns" });
  repos.rows = 3;
  repos.value = initial.repositories.join("\n");
  const write = h("input", { type: "checkbox", id: `${idp}-write` });
  write.checked = initial.levels.includes("write");
  const wild = h("input", { type: "checkbox", id: `${idp}-wild` });
  wild.checked = initial.wildcards;
  const caps = new Map<string, HTMLInputElement>();
  const capBoxes = CAPABILITIES.map((c) => {
    const el = h("input", { type: "checkbox", id: `${idp}-cap-${c.name}` });
    el.checked = initial.caps.includes(c.name);
    if (c.name === CAP_WORKFLOWS && !workflows) {
      el.checked = false;
      el.disabled = true;
    }
    caps.set(c.name, el);
    const lacks = lacking?.get(c.name);
    return h("label", { class: "check" + (c.high_risk ? " bad" : ""), for: el.id }, el, " ", h("span", { class: "mono" }, c.name), c.high_risk ? " (high risk)" : "", h("span", { class: "muted" }, " — ", c.title), lacks ? h("span", { class: "gh-lacks" }, ` — the token lacks ${lacks.join(", ")}: GitHub refuses some of it`) : null);
  });
  const num = (id: string, value: number, label: string) => {
    const el = h("input", { type: "number", class: "text num", id: `${idp}-${id}`, inputmode: "numeric" });
    el.value = String(value);
    return { el, field: h("label", { for: el.id }, label, " ", el) };
  };
  const maxRepos = num("maxrepos", initial.max_repositories, `Repositories a request (1–${MAX_REPOSITORIES})`);
  const defMin = num("defttl", initial.default_ttl_seconds / 60, "Default minutes");
  const maxMin = num("maxttl", initial.max_ttl_seconds / 60, "Longest minutes (at most 480)");
  const standing = h("select", { class: "text", id: `${idp}-standing` });
  for (const s of sortedSet([0, ...STANDING_CHOICES, initial.standing_cap_seconds].map(String)).map(Number).sort((a, b) => a - b)) standing.append(h("option", { value: String(s) }, words(s)));
  standing.value = String(initial.standing_cap_seconds);
  const el = h(
    "div",
    { class: "gh-bounds" },
    h("div", { class: "field" }, h("label", { for: repos.id }, "Repositories hosts may name (one pattern a line: owner/name, owner/*, or */* for everything your account reaches)"), repos),
    h("label", { class: "check", for: write.id }, write, " Writes may be asked for (pushes, issues, pull requests…)"),
    h("label", { class: "check", for: wild.id }, wild, " A request may name owner/* itself (otherwise only exact names)"),
    h("fieldset", { class: "gh-caps" }, h("legend", null, "Capabilities hosts may ask for (each still needs your tap; high risk: a red card, an hour at most)"), capBoxes, workflows ? null : h("p", { class: "hint muted" }, "workflows needs a token with the workflow scope.")),
    h("div", { class: "sign-limits" }, maxRepos.field, defMin.field, maxMin.field, h("label", { for: standing.id }, "Longest “don't ask again” ", standing)),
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
        caps: sortedSet([...caps].filter(([, x]) => x.checked && !x.disabled).map(([n]) => n)),
        wildcards: wild.checked,
        max_repositories: Math.round(Number(maxRepos.el.value)),
        default_ttl_seconds: Math.round(Number(defMin.el.value)) * 60,
        max_ttl_seconds: Math.round(Number(maxMin.el.value)) * 60,
        standing_cap_seconds: Number(standing.value),
      };
      return boundsProblem(b, workflows) ?? b;
    },
  };
}

// ---- the checked tokens, in plain words ----

/** What GitHub said about pasted tokens, for the setup and for Replace. `old` is the item a
 * Replace would change. Returns the report and whether the owner may go on. */
function checkReport(check: SealedTokens["check"], old?: VaultSet): { el: HTMLElement; blocks: boolean; ack: HTMLInputElement | null } {
  const c = check;
  const fsMain = tokenFindings("main", c.main);
  const fsWf = c.workflow.digest ? tokenFindings("workflow", c.workflow) : [];
  const pair = pairFindings(c.main, c.workflow);
  const extra: Finding[] = [];
  if (old) {
    if (c.user_id !== old.user_id) extra.push({ severity: "bad", blocks: true, text: `These tokens belong to ${c.login}, not to ${old.login ?? "the item's account"}: Replace keeps the account. For another account, add a new item.` });
    const sameMain = c.main.digest === old.main?.digest, sameWf = c.workflow.digest === (old.workflow?.digest ?? "");
    if (sameMain && sameWf) extra.push({ severity: "bad", blocks: true, text: "These are the tokens the item holds already: make new ones on GitHub." });
    else if (sameMain) extra.push({ severity: "info", text: "The main token stays the same; only the workflow token changes." });
    else {
      const d = scopeDrift(old.main?.scopes ?? [], c.main.scopes);
      extra.push(d.added.length || d.removed.length ? { severity: "info", text: `Compared with the old main token: ${[d.added.length ? "adds " + d.added.join(", ") : "", d.removed.length ? "drops " + d.removed.join(", ") : ""].filter(Boolean).join("; ")}.` } : { severity: "ok", text: "The same scopes as the old main token." });
    }
    if (old.bounds?.caps.includes(CAP_WORKFLOWS) && !workflowCapable(c.main, c.workflow)) extra.push({ severity: "bad", blocks: true, text: "This item offers the workflows capability, so it needs a workflow token: paste one, or first remove workflows under “Edit what hosts may ask for”." });
  }
  const all = [...extra, ...fsMain, ...fsWf, ...pair];
  const blocks = all.some((f) => f.blocks);
  const needAck = all.some((f) => f.ack === "main-workflow");
  const ack = needAck ? h("input", { type: "checkbox", id: `gh-ack-${old?.set_id ?? "new"}` }) : null;
  const el = h(
    "div",
    { class: "gh-report" },
    h("dl", { class: "facts" }, h("dt", null, "GitHub account"), h("dd", null, h("strong", null, vt(c.login)), h("span", { class: "muted" }, ` · user ${c.user_id}`))),
    h("p", null, "Everything done through this item acts as ", h("strong", null, vt(c.login)), " on GitHub. Not the account you meant? Paste other tokens."),
    findingsList(extra),
    h("h5", null, "Main token ", h("span", { class: "mono muted" }, vt(c.main.digest))),
    scopeChips(RECOMMENDED_SCOPES, c.main.scopes),
    findingsList(fsMain),
    h("h5", null, "Workflow token ", c.workflow.digest ? h("span", { class: "mono muted" }, vt(c.workflow.digest)) : null),
    findingsList([...fsWf, ...pair]),
    ack ? h("label", { class: "check bad gh-ack", for: ack.id }, ack, " I understand: with workflow on the main token, any write grant can change workflow files.") : null,
    blocks ? h("p", { class: "error" }, "Not usable as it is: fix the problems above on GitHub, then paste other tokens.") : null,
  );
  return { el, blocks, ack };
}

// ---- Add item → GitHub: the guided setup ----

const STEPS = ["What it is", "Main token", "Workflow token", "Check", "Name and limits"];

/** The guided setup: what the token is for, GitHub's new-token page with the scopes filled in,
 * paste, the optional workflow token, GitHub's answer in plain words, name and bounds, one tap.
 * Nothing is stored before that tap. */
export function newGitHub(host: VaultHost, seal: SealView, { org, service }: Place, forget: (f: () => void) => void, created?: (setId: string) => void, frozen?: HTMLElement): HTMLElement {
  const where = `${org.slug}/${service.slug}`;
  const title = h("input", { type: "text", class: "text", id: "gh-title", maxlength: "64", placeholder: "GitHub", autocomplete: "off" });
  const slug = h("input", { type: "text", class: "text mono", id: "gh-slug", maxlength: "63", placeholder: "github", autocomplete: "off", spellcheck: "false" });
  const main = passwordInput("gh-main", "ghp_…");
  const wf = passwordInput("gh-workflow", "optional: ghp_… with the workflow scope");
  const clear = () => (main.value = wf.value = "");
  forget(clear);
  const progress = h("ol", { class: "add-steps gh-progress", "aria-label": "Steps" });
  const checked = h("div", { class: "gh-checked", role: "status" });
  const boundsBox = h("div", { class: "gh-bounds-box" });
  const slot = h("div", { class: "vault-slot" });
  const error = h("p", { class: "error", role: "alert" });
  const root = h("div", { class: "card vault-new-signer vault-new-github gh-wizard" });
  const parent = { org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: service.id, service_slug: service.slug, service_title: service.title };
  let sealed: SealedTokens | undefined;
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

  // 1. What it is, and why a classic token.
  sections.push(
    step(
      0,
      "What you are setting up",
      h("p", null, "aqmas keeps one classic personal access token of your GitHub account in its sealed store. Hosts never see it: an agent runs git, gh or curl through ", h("span", { class: "mono" }, "aqmas gh"), ", and the broker checks every call against a grant you approved, then adds the token itself. Everything acts as you: pushes, pull requests, comments and approvals show your account."),
      h("p", null, "Why a classic token: fine-grained tokens and GitHub Apps reach only organisations whose owners approve them, so they cannot cover organisations you belong to but do not run. A classic token reaches everything your account reaches; aqmas narrows each use to the repositories, level and capabilities you approve."),
      h("p", null, "You make the token on GitHub (two, with the optional workflow token), paste it here, read what GitHub says about it, choose what hosts may ask for, and approve with your passkey. Nothing is stored before that tap."),
      h("p", { class: "hint muted" }, "Organisations with SAML single sign-on need the token authorised for them on GitHub; an organisation may also forbid classic tokens."),
      actions(btn("Start", "approve", () => go(1))),
    ),
  );

  // 2. The main token.
  const mainShape = h("div", { class: "gh-shape" });
  const next1 = btn("Next: workflow token", "approve", () => go(2));
  next1.disabled = true;
  watchShape(main, mainShape, (ok) => (next1.disabled = !ok), true);
  sections.push(
    step(
      1,
      "Create the main token on GitHub",
      h(
        "ol",
        { class: "gh-howto" },
        h("li", null, ghLink("Open GitHub: new classic token ↗", mainTokenURL(where)), " GitHub's form opens in a new tab with a note and the scopes ticked. Sign in to GitHub if it asks."),
        h("li", null, "Check the ticks against this list. ", h("strong", null, "Do not tick workflow."), scopeChips(RECOMMENDED_SCOPES)),
        h("li", null, h("strong", null, "Expiration: 90 days."), " aqmas reminds you ten days before it ends, on this item and by notification; then you make a new one and Replace. “No expiration” works, but a leaked token then stays valid until you delete it."),
        h("li", null, "“Generate token”, then copy it. GitHub shows it only once: keep its tab open until aqmas has created the item."),
        h("li", null, "Organisations with SAML single sign-on: on GitHub's list of tokens, “Configure SSO”, then “Authorize” each of them."),
      ),
      h("p", { class: "hint muted" }, "If the link does not tick the scopes, choose “Generate new token (classic)” on GitHub and tick them by hand."),
      h("div", { class: "field" }, h("label", { for: main.id }, "Main token (paste it here)"), main),
      mainShape,
      h("p", { class: "hint muted" }, "It stays in this field until you press Check with GitHub; then it is encrypted in this tab for aqmas and the field is cleared."),
      actions(btn("Back", "", () => go(0)), next1),
    ),
  );

  // 3. The optional workflow token.
  const wfShape = h("div", { class: "gh-shape" });
  const check = btn("Check with GitHub", "approve", () => void runCheck());
  watchShape(wf, wfShape, (ok) => (check.disabled = !ok), false);
  sections.push(
    step(
      2,
      "Optional: a workflow token",
      h("p", null, "GitHub refuses a push that adds or changes files under .github/workflows unless the token has the workflow scope. aqmas cannot see which files a push changes (a pushed pack only makes sense together with the repository), so it lets GitHub enforce this: ordinary grants use the main token, which has no workflow scope, and only grants with the high-risk workflows capability use a second token that has it."),
      h("p", null, "Skip it if agents never need to change workflow files: then they cannot, whatever you approve. You can add one later with Replace."),
      h(
        "ol",
        { class: "gh-howto" },
        h("li", null, ghLink("Open GitHub: new classic token with workflow ↗", workflowTokenURL(where)), " The same scopes plus workflow."),
        h("li", null, "Expiration: the same as the main token, so that you rotate both together."),
        h("li", null, "“Generate token”, copy it and paste it below."),
      ),
      h("div", { class: "field" }, h("label", { for: wf.id }, "Workflow token (optional)"), wf),
      wfShape,
      actions(btn("Back", "", () => go(1)), check),
    ),
  );

  // 4. What GitHub says.
  const next3 = btn("Continue: name and limits", "approve", () => go(4));
  next3.disabled = true;
  // One check at a time; a result that arrives after "Paste other tokens" is dropped.
  let run = 0;
  let busy = false;
  const again = () => {
    run++;
    sealed = undefined;
    editor = undefined;
    next3.disabled = true;
    replace(checked);
    replace(boundsBox);
    go(1);
  };
  sections.push(step(3, "What GitHub says", checked, actions(btn("Paste other tokens", "", again), next3)));

  const runCheck = async () => {
    if (busy) return;
    const m = main.value, w = wf.value;
    if (!m.trim()) return go(1);
    busy = true;
    check.disabled = true;
    const mine = ++run;
    clear(); // sealed below; the fields never hold a token longer than this click
    replace(mainShape);
    replace(wfShape);
    next1.disabled = true;
    sealed = undefined;
    editor = undefined;
    next3.disabled = true;
    replace(boundsBox);
    go(3);
    replace(checked, h("p", { class: "muted" }, "Asking GitHub through aqmas…"));
    try {
      const s = await githubCheck(host.api, seal, setId, m, w);
      if (mine !== run) return;
      const r = checkReport(s.check);
      replace(checked, r.el);
      const update = () => (next3.disabled = r.blocks || (!!r.ack && !r.ack.checked));
      r.ack?.addEventListener("change", update);
      update();
      if (r.blocks) return;
      sealed = s;
      const workflows = workflowCapable(s.check.main, s.check.workflow);
      editor = boundsEditor(defaultBounds(workflows), workflows, "ghn", capsLacking(s.check.main.scopes));
      replace(boundsBox, editor.el);
      if (!title.value) {
        title.value = "GitHub";
        if (!slug.dataset["typed"]) slug.value = "github";
      }
    } catch (e) {
      if (mine === run) replace(checked, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing was stored. Paste the token again."));
    } finally {
      busy = false;
      check.disabled = false;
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
    ceremony<GitHubCreated>(
      slot,
      host.auth,
      "Create with passkey",
      "approve",
      () => githubCreate(host.api, seal, parent, set, s, b, location.hostname),
      () => [heading(org.title, service.title, set.title), h("p", null, "Everything done through this item acts as ", h("strong", null, vt(s.check.login)), " on GitHub. The tokens stay in the sealed store; hosts reach GitHub only through aqmas, each grant approved by you."), h("p", { class: "hint muted" }, vt(describeBounds(b)))],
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
      h("p", { class: "hint muted" }, "Hosts admitted to ", h("bdi", null, vt(org.title)), " may ask for it. A host uses its only GitHub item unless told which, so one item per account in an organisation is usual."),
      h("div", { class: "vault-selects" }, h("div", { class: "field" }, h("label", { for: title.id }, "Name"), title), h("div", { class: "field" }, h("label", { for: slug.id }, "Slug (in the path agents use)"), slug)),
      h("p", { class: "hint muted" }, "These are the most any request may ask for; each grant still needs your tap. The defaults: every repository your account reaches, read and write, every capability the tokens can serve (high-risk ones always come on a red card and last an hour at most), no wildcards, no “don't ask again”. A capability marked “lacks” is refused by GitHub until the token has that scope."),
      boundsBox,
      error,
      h("p", { class: "hint muted" }, "Approve within five minutes of the check: after that aqmas has forgotten the sealed tokens, and you paste them again."),
      actions(btn("Back", "", () => go(3)), create),
      slot,
    ),
  );

  append(root, [h("h3", null, "Set up GitHub in ", h("bdi", null, vt(org.title)), " › ", h("bdi", null, vt(service.title))), progress, sections]);
  go(0, false);
  return root;
}

// ---- the item view: status, check again, guided Replace ----

/** "Check again" answers, kept across redraws of the item (a check that succeeded moves
 * `checked_at`, and the page rebuilds the item when its state moves). Page memory only. Each
 * is about the tokens the item held then (`tokens`): after a Replace it no longer applies. */
const rechecks = new Map<string, { tokens: string; result?: GHRecheck; error?: string; closed?: boolean }>();
const tokensOf = (set: VaultSet) => `${set.main?.digest ?? ""}|${set.workflow?.digest ?? ""}`;
/** The item's last "Check again" answer, if it is about the tokens the item holds now. */
function recheckOf(set: VaultSet) {
  const r = rechecks.get(set.set_id);
  if (r && r.tokens !== tokensOf(set)) {
    rechecks.delete(set.set_id);
    return undefined;
  }
  return r;
}
/** Tokens a Replace retired that the owner still has to delete on GitHub. Page memory only. */
const rotated = new Map<string, { main: string; workflow: string; path: string }>();

function tokenStatus(label: string, rec: GHTokenRecord | undefined, role: "main" | "workflow"): Child {
  if (!rec?.digest) return [h("dt", null, label), h("dd", { class: "muted" }, role === "workflow" ? "none: agents cannot change files under .github/workflows through aqmas" : "none")];
  const miss = role === "main" ? missingScopes(rec.scopes) : [];
  const hasWf = rec.scopes.includes(WORKFLOW_SCOPE);
  const exp = expiryShort(rec.expires_at);
  const soon = !rec.expires_at || Date.parse(rec.expires_at) - Date.now() <= 10 * 86_400_000;
  return [
    h("dt", null, label),
    h(
      "dd",
      null,
      h("span", { class: "mono" }, vt(rec.digest)),
      h("div", { class: "hint muted" }, "Scopes: ", h("span", { class: "mono" }, vt(rec.scopes.join(", ") || "none"))),
      role === "main"
        ? h("div", { class: "gh-scope-sum" + (miss.length ? " warn" : "") }, miss.length ? `${RECOMMENDED_SCOPES.length - miss.length} of ${RECOMMENDED_SCOPES.length} recommended scopes; missing ${miss.map((m) => m.scope).join(", ")}` : `All ${RECOMMENDED_SCOPES.length} recommended scopes.`)
        : h("div", { class: "gh-scope-sum" + (hasWf ? "" : " bad") }, hasWf ? "Has the workflow scope." : "No workflow scope: it adds nothing."),
      h("div", { class: "gh-expiry" + (soon && rec.expires_at ? " warn" : "") }, exp.charAt(0).toUpperCase() + exp.slice(1)),
      role === "main" && hasWf ? h("p", { class: "bad gh-main-workflow" }, "The main token has the workflow scope: GitHub no longer keeps workflow files behind the workflows capability; any write grant can change them.") : null,
    ),
  ];
}

function statusPanel(host: VaultHost, set: VaultSet, openReplace: () => void): HTMLElement {
  const panel = h("section", { class: "gh-status", "aria-label": "Status" });
  const result = h("div", { class: "gh-recheck", role: "status" });
  const draw = () => {
    const r = recheckOf(set);
    if (!r) return replace(result);
    if (r.closed)
      return replace(result, h("p", { class: "warn" }, "Not checked: this item's bucket is closed, so aqmas cannot use the token right now (that says nothing about the token). It opens with your next GitHub approval for this item, or reopen it under ", inPage("Security → Buckets", "#/security"), "."));
    if (r.error) return replace(result, h("p", { class: "error" }, "Not checked: ", vt(r.error), "."));
    const x = r.result!;
    const lines: Finding[] = [];
    if (x.ok && !x.problems.length) lines.push({ severity: "ok", text: `GitHub confirms: ${set.workflow?.digest ? "both tokens work" : "the token works"} as ${set.login ?? "the item's account"}, with the scopes and expiry they were sealed with.` });
    // Only a refusal (401) or another account says the token is bad; GitHub being busy, rate
    // limiting or out of reach says nothing about it.
    const bad = (s: string) => s === "refused" || s === "other_user";
    const tokenBad = bad(x.main_status) || bad(x.workflow_status);
    for (const p of x.problems) lines.push({ severity: tokenBad ? "bad" : "warn", text: p.charAt(0).toUpperCase() + p.slice(1) + "." });
    // Scopes changed on GitHub are judged as at setup: a scope removed there disables what it served.
    if (x.main_status === "ok" && x.main.scopes.join() !== (set.main?.scopes ?? []).join())
      lines.push(...tokenFindings("main", x.main).filter((f) => (f.severity === "warn" || f.severity === "bad") && f.topic !== "expiry").map((f) => ({ ...f, text: "Now on GitHub: " + f.text })));
    const refused = tokenBad;
    replace(
      result,
      h("p", { class: "muted" }, "Checked again ", h("time", { "data-since": String(x.checked_at), datetime: new Date(x.checked_at).toISOString(), title: absoluteTime(x.checked_at) }, ago(x.checked_at)), ":"),
      findingsList(lines),
      refused ? h("div", { class: "actions start" }, btn("Replace the tokens…", "approve small", openReplace)) : null,
    );
  };
  const again = btn("Check again", "small", async () => {
    again.disabled = true;
    replace(result, h("p", { class: "muted" }, "Asking GitHub through aqmas…"));
    const tokens = tokensOf(set);
    try {
      rechecks.set(set.set_id, { tokens, result: await githubRecheck(host.api, set) });
    } catch (e) {
      rechecks.set(set.set_id, { tokens, closed: e instanceof ApiError && e.status === 423, error: message(e) });
    }
    again.disabled = false;
    draw();
    host.changed();
  });
  const todo = [...(set.main?.digest ? tokenFindings("main", set.main) : []), ...(set.workflow?.digest ? tokenFindings("workflow", set.workflow) : []), ...(set.main?.digest && set.workflow ? pairFindings(set.main, set.workflow) : [])].filter((f) => f.severity === "warn" || f.severity === "bad");
  const expiring = [set.main, set.workflow].some((t) => t?.expires_at && Date.parse(t.expires_at) - Date.now() <= 10 * 86_400_000);
  const old = rotated.get(set.set_id);
  const reminder: HTMLElement | null = old
    ? h(
        "div",
        { class: "gh-rotated warn", role: "status" },
        h("p", null, h("strong", null, "Replaced. Now delete the old token" + (old.main && old.workflow ? "s" : "") + " on GitHub"), ", so that no copy of it works anywhere:"),
        h(
          "ul",
          null,
          old.main ? h("li", null, "the old main token (aqmas knew it as ", h("span", { class: "mono" }, vt(old.main)), "; on GitHub its note starts “aqmas main token (", vt(old.path.split("/").slice(0, 2).join("/")), ")” if the setup made it)") : null,
          old.workflow ? h("li", null, "the old workflow token (", h("span", { class: "mono" }, vt(old.workflow)), "; its note starts “aqmas workflow token”)") : null,
        ),
        h("p", { class: "hint muted" }, "GitHub lists tokens with their notes and when each was last used: the new ones show “Last used” once a grant has used them."),
        h("div", { class: "actions start" }, ghLink("Open your tokens on GitHub ↗", GITHUB_TOKENS), btn("Done: deleted", "small", () => (rotated.delete(set.set_id), reminder?.remove()))),
      )
    : null;
  append(panel, [
    h("h4", null, "Status"),
    reminder,
    h(
      "dl",
      { class: "facts" },
      h("dt", null, "Acts as"),
      h("dd", null, h("strong", null, vt(set.login ?? "?")), h("span", { class: "muted" }, ` · user ${set.user_id ?? "?"}`)),
      tokenStatus("Main token", set.main, "main"),
      tokenStatus("Workflow token", set.workflow, "workflow"),
      h("dt", null, "Last checked"),
      h("dd", null, set.checked_at ? h("time", { "data-since": String(set.checked_at), datetime: new Date(set.checked_at).toISOString(), title: absoluteTime(set.checked_at) }, ago(set.checked_at)) : h("span", { class: "muted" }, "unknown"), h("span", { class: "muted" }, " (when sealed, or the last Check again that succeeded)")),
    ),
    todo.length ? [h("h5", null, "To look at"), findingsList(todo)] : h("p", { class: "gh-ok" }, "Nothing to fix."),
    h("div", { class: "actions start" }, again, btn(expiring ? "Replace now…" : "Replace (rotate)…", expiring ? "approve small" : "small", openReplace)),
    h("p", { class: "hint muted" }, "Check again asks GitHub who the sealed tokens are now: no tap, nothing changes. It works while the item's bucket is open (during a grant, or after a Reopen)."),
    result,
  ]);
  draw();
  return panel;
}

/** Replace, guided: new tokens on GitHub, paste, check, one tap, then delete the old ones. */
function replaceFlow(host: VaultHost, seal: SealView, set: VaultSet, forget: (f: () => void) => void, card: HTMLElement): HTMLDetailsElement {
  const box = h("details", { class: "vault-more gh-replace-box" });
  const main = passwordInput(`ghr-main-${set.set_id}`, "ghp_…");
  const wf = passwordInput(`ghr-wf-${set.set_id}`, set.workflow?.digest ? "empty: drop the workflow token" : "optional: ghp_… with the workflow scope");
  const clear = () => (main.value = wf.value = "");
  forget(clear);
  const mainShape = h("div", { class: "gh-shape" });
  const wfShape = h("div", { class: "gh-shape" });
  const report = h("div", { class: "gh-checked", role: "status" });
  const slot = h("div", { class: "vault-slot" });
  const path = pathOf(set);
  const hasWf = !!set.workflow?.digest;
  const needWf = !!set.bounds?.caps.includes(CAP_WORKFLOWS) && !set.main?.scopes.includes(WORKFLOW_SCOPE);
  let sealed: SealedTokens | undefined;
  let okMain = false, okWf = true;
  const check = btn("Check with GitHub", "small", async () => {
    const m = main.value, w = wf.value;
    clear();
    replace(mainShape);
    replace(wfShape);
    sealed = undefined;
    go.disabled = true;
    check.disabled = true;
    replace(report, h("p", { class: "muted" }, "Asking GitHub through aqmas…"));
    try {
      const s = await githubCheck(host.api, seal, set.set_id, m, w);
      const r = checkReport(s.check, set);
      replace(report, r.el);
      const update = () => (go.disabled = r.blocks || (!!r.ack && !r.ack.checked));
      r.ack?.addEventListener("change", update);
      update();
      if (!r.blocks) sealed = s;
    } catch (e) {
      replace(report, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Nothing changed. Paste the token again."));
    }
    okMain = false;
    check.disabled = true;
  });
  check.disabled = true;
  const ready = () => (check.disabled = !(okMain && okWf));
  watchShape(main, mainShape, (ok) => ((okMain = ok), ready()), true);
  watchShape(wf, wfShape, (ok) => ((okWf = ok), ready()), false);
  const go = btn("Replace with passkey…", "approve small", () => {
    const s = sealed;
    if (!s) return;
    const old = { main: s.check.main.digest !== set.main?.digest ? (set.main?.digest ?? "") : "", workflow: hasWf && s.check.workflow.digest !== set.workflow?.digest ? set.workflow!.digest : "", path };
    ceremony(
      slot,
      host.auth,
      "Replace with passkey",
      "approve",
      () => githubReplace(host.api, seal, set, s, location.hostname),
      (detail) => [h("p", null, vt(detail)), h("p", { class: "hint muted" }, "Afterwards, delete the old token(s) on GitHub: this page reminds you which.")],
      () => {
        sealed = undefined;
        if (old.main || old.workflow) rotated.set(set.set_id, old);
        rechecks.delete(set.set_id); // about the old tokens

        host.changed();
      },
      () => (go.disabled = false),
      card,
    );
  });
  go.disabled = true;
  append(box, [
    h("summary", null, "Replace (rotate) the tokens"),
    h("p", { class: "hint muted" }, "New tokens of the same GitHub account. Make the new ones before deleting the old: the old ones keep working until you delete them, so nothing stops in between. At the Replace this item's grants, “don't ask again” rules and waiting requests end; agents simply ask again."),
    h(
      "ol",
      { class: "gh-howto gh-rotate" },
      h(
        "li",
        null,
        h("strong", null, "A new main token. "),
        ghLink("Open GitHub: new classic token ↗", mainTokenURL(set.org_slug + "/" + set.service_slug)),
        " The recommended scopes are ticked; no workflow; 90 days. Use “Generate new token”, not “Regenerate” on the old one: regenerating changes the old token's value at once, and calls through aqmas fail until you Replace here.",
        h("div", { class: "field" }, h("label", { for: main.id }, "New main token"), main),
        mainShape,
      ),
      h(
        "li",
        null,
        h("strong", null, hasWf ? "A new workflow token. " : "A workflow token, optional. "),
        ghLink("Open GitHub: new token with workflow ↗", workflowTokenURL(set.org_slug + "/" + set.service_slug)),
        hasWf ? (needWf ? " This item offers the workflows capability, so it needs one." : " Leave it empty to drop the workflow token: agents then cannot change workflow files.") : " Only if agents should be able to change workflow files.",
        h("div", { class: "field" }, h("label", { for: wf.id }, hasWf ? "New workflow token" : "Workflow token (optional)"), wf),
        wfShape,
      ),
      h("li", null, h("strong", null, "Check. "), "aqmas asks GitHub who the new tokens are; nothing changes yet.", h("div", { class: "actions start" }, check), report),
      h("li", null, h("strong", null, "Replace, then delete the old tokens on GitHub. "), "One passkey tap; afterwards this item reminds you which tokens to delete.", h("div", { class: "actions start" }, go), slot),
    ),
  ]);
  return box;
}

export function githubView(host: VaultHost, seal: SealView, set: VaultSet, forget: (f: () => void) => void): HTMLElement {
  const card = h("article", { class: "card vault-signer vault-github" });
  const slot = h("div", { class: "vault-slot" });
  const b = set.bounds;
  const workflows = workflowCapable(set.main, set.workflow);
  const cmd = `aqmas gh --item ${pathOf(set)} --why "…" --access write -- git push`;
  const rotate = replaceFlow(host, seal, set, forget, card);
  const openReplace = () => {
    rotate.open = true;
    rotate.scrollIntoView?.({ block: "start", behavior: "smooth" });
    rotate.querySelector<HTMLInputElement>("input[type=password]")?.focus();
  };
  append(card, [
    heading(set.org_title, set.service_title, set.set_title),
    h("p", { class: "muted" }, h("span", { class: "mono" }, vt(pathOf(set))), " · GitHub · revision ", String(set.revision)),
    statusPanel(host, set, openReplace),
    h("p", { class: "hint muted" }, "The tokens never leave the sealed store and cannot be revealed. Organisations with SSO need the token authorised for them on GitHub; an organisation may forbid classic tokens."),
    h("h4", null, "What hosts may ask for"),
    b ? h("p", null, vt(describeBounds(b))) : h("p", { class: "error" }, "This server did not send the bounds."),
    h("h4", null, "Use it on a host"),
    h("div", { class: "command" }, h("pre", null, h("code", null, cmd))),
  ]);
  // Edit the bounds.
  const ed = b ? boundsEditor(b, workflows, `ghb-${set.set_id}`, set.main ? capsLacking(set.main.scopes) : undefined) : undefined;
  const error = h("p", { class: "error", role: "alert" });
  const save = btn("Review bounds…", "approve small", () => {
    const nb = ed!.read();
    if (typeof nb === "string") {
      error.textContent = nb;
      return;
    }
    error.textContent = "";
    ceremony(slot, host.auth, "Change with passkey", "approve", () => githubBounds(host.api, seal, set, nb, location.hostname), (detail) => [h("p", null, vt(detail))], () => host.changed(), undefined, card);
  });
  card.append(h("details", { class: "vault-more gh-edit" }, h("summary", null, "Edit what hosts may ask for"), ed?.el, error, h("div", { class: "actions start" }, save)), rotate, slot);
  return card;
}

/** Where the UI says GitHub is not set up: a pointer to the guided setup. */
export function githubSetupPointer(text = "GitHub is not set up: agents cannot use aqmas gh yet."): HTMLElement {
  const a = h("a", { class: "btn small approve" }, "Set up GitHub…");
  a.href = "#/vault/new-github";
  return h("p", { class: "gh-setup-pointer" }, vt(text), " ", a);
}

// ---- requests, grants and rules ----

function card(host: VaultHost, seal: SealView, state: VaultState, req: GHOwnerRequest): HTMLElement {
  const set = state.sets.find((s) => s.set_id === req.set_id);
  const live = req.status === "approved";
  const slot = h("div", { class: "vault-slot" });
  const high = live ? (req.grant_caps ?? []).some(isHighRisk) : req.caps.some(isHighRisk);
  const kind = live ? (req.standing_until ? "GitHub grant · don't ask again" : "GitHub grant") : "GitHub request";
  const base = {
    kind,
    high: high ? "High risk" : undefined,
    host: req.host,
    address: req.address,
    ref: req.id.slice(-6).toUpperCase(),
    className: "github-card" + (high ? " key-leaves" : ""),
    setId: req.set_id,
    attrs: { "data-id": req.id } as Record<`data-${string}`, string>,
  };
  if (!set || set.kind !== "github")
    return approvalCard({ ...base, what: h("p", { class: "target mono" }, vt(req.path)), warnings: [h("p", { class: "error" }, "This page does not know that GitHub item. Reload; do not approve.")], actions: [] });
  const mismatch = catalogueMismatch(state.capabilities);
  const above = [heading(set.org_title, set.service_title, set.set_title)];
  if (mismatch) return approvalCard({ ...base, above, what: h("p", { class: "target mono" }, vt(pathOf(set))), warnings: [h("p", { class: "error" }, mismatch)], actions: [] });
  const level = live ? (req.grant_level ?? "") : req.level;
  const repos = live ? (req.grant_repositories ?? []) : req.repositories;
  const caps = live ? (req.grant_caps ?? []) : req.caps;
  above.push(h("p", { class: "mono" }, vt(pathOf(set))));
  const what = h("p", { class: "target gh-acts" }, "Acts as you: ", h("strong", null, vt(set.login ?? "?")), " on GitHub. Pushes, pull requests, comments and approvals show your account.");
  const facts = [
    fact("Class", vt(req.class)),
    h("dt", null, "Level"),
    h("dd", { class: level === "write" ? "warn" : "" }, level === "write" ? "write (and read)" : "read"),
    fact("Duration", live && req.until ? ["ends in ", countdown(req.until)] : duration(req.ttl_seconds)),
  ];
  const more = [
    h("h4", null, repos.length === 1 ? "Repository" : `${repos.length} repositories`),
    repos.length ? h("ul", { class: "gh-repos" }, repos.map(repoLine)) : h("p", { class: "muted" }, "none (account-level capabilities only)"),
    caps.length ? [h("h4", null, "Capabilities"), h("ul", { class: "gh-caps-list" }, caps.map(capLine))] : null,
    level === "write" ? h("p", { class: "warn gh-write-warn" }, "Pushes start workflows, which may use the repository's secrets.", req.main_has_workflow_scope ? " The main token has the workflow scope: at write, workflow files can be changed too." : "") : null,
    h("p", { class: "hint muted" }, "The token stays on the bastion; revoking stops the next call."),
  ];
  const decide = (action: GHDecision, choice: GHChoice | undefined, text: string, cls: string, label: string) =>
    ceremony(slot, host.auth, label, cls, () => githubDecision(host.api, seal, set, req, action, choice, location.hostname), (detail) => [h("p", { class: action === "github-approve" && accessHighRisk({ caps: choice?.caps ?? [] }) ? "bad" : "warn" }, vt(detail)), text ? h("p", { class: "hint muted" }, vt(text)) : null], () => host.changed(), () => (el.querySelector<HTMLElement>(".actions")!.hidden = false), el, action === "github-deny");
  const hide = () => (el.querySelector<HTMLElement>(".actions")!.hidden = true);
  let el: HTMLElement;
  if (live) {
    const actions = [btn("Revoke…", "deny", () => (hide(), decide("github-revoke", undefined, "", "deny", "Revoke with passkey")))];
    if (req.standing_until) actions.push(btn("Stop don't ask again…", "deny", () => (hide(), decide("github-standing-revoke", undefined, "", "deny", "Stop with passkey"))));
    el = approvalCard({
      ...base,
      above,
      what,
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
    const x = h("input", { type: "checkbox", id: `ghq-r-${req.id}-${r}` });
    x.checked = true;
    x.value = r;
    return x;
  });
  const capBoxes = req.caps.map((c) => {
    const x = h("input", { type: "checkbox", id: `ghq-c-${req.id}-${c}` });
    x.checked = true;
    x.value = c;
    return x;
  });
  const lvl = h("select", { class: "text", id: `ghq-l-${req.id}` }, LEVELS.filter((l) => levelRank(l) <= levelRank(req.level)).map((l) => h("option", { value: l }, l)));
  lvl.value = req.level;
  const minutes = h("input", { type: "number", class: "text num", id: `ghq-m-${req.id}`, inputmode: "numeric" });
  const maxMin = Math.max(1, Math.floor(req.ttl_seconds / 60));
  minutes.value = String(maxMin);
  minutes.min = "1";
  minutes.max = String(maxMin);
  const st = h("select", { class: "text", id: `ghq-s-${req.id}` });
  const blunt = h("p", { class: "warn" });
  const choice = (): GHChoice => ({
    repositories: sortedSet(repoBoxes.filter((x) => x.checked).map((x) => x.value)),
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
    const p = choiceProblem(req, choice());
    blunt.className = p ? "error" : hi ? "bad" : "warn";
    blunt.textContent = p ? "Not possible: " + p : `${req.host} may act as ${set.login} on ${c.repositories.length ? c.repositories.join(", ") : "no repository"} at ${c.level}${c.caps.length ? ` with ${c.caps.join(", ")}` : ""} for ${duration(c.ttl_seconds)}.`;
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
          return githubDecision(host.api, seal, set, req, "github-approve", c, location.hostname);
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
  for (const x of [...repoBoxes, ...capBoxes]) x.addEventListener("change", chose);
  for (const x of [lvl, minutes, st]) x.addEventListener("input", chose);
  lvl.addEventListener("change", chose);
  st.addEventListener("change", chose);
  el = approvalCard({
    ...base,
    above,
    what,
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
        h("div", { class: "sign-limits" }, h("label", { for: lvl.id }, "Level ", lvl), h("label", { for: minutes.id }, "Minutes (at most ", String(maxMin), ") ", minutes)),
      ),
      h("div", { class: "sign-limits" }, h("label", { for: st.id }, "Don't ask again ", st)),
      blunt,
    ],
    actions: [
      btn("Deny…", "deny", () => (hide(), decide("github-deny", undefined, "", "deny", "Deny with passkey"))),
      rc ? rc.ready.button : btn("Approve…", high ? "deny" : "approve", () => {
        const c = choice();
        const p = choiceProblem(req, c);
        if (p) {
          replace(slot, h("p", { class: "error", role: "alert" }, "Not possible: ", vt(p), "."));
          return;
        }
        hide();
        decide("github-approve", c, "", accessHighRisk(c) ? "deny" : "approve", "Approve with passkey");
      }),
    ],
    after: rc ? [rc.ready.alerts, rc.ready.status, rc.error, rc.ready.details, slot] : [slot],
  });
  draw();
  return el;
}

/** GitHub requests, live grants and rules, as Approvals page items. */
export function githubItems(host: VaultHost, seal: SealView, state: VaultState): QueueItem[] {
  return (state.github ?? []).map((r) => ({ id: r.id, at: askedAt(r.id), waiting: r.status === "pending", data: r, card: () => card(host, seal, state, r) }));
}

/** Pending GitHub requests first, then live grants and rules. */
export function githubCards(host: VaultHost, seal: SealView, state: VaultState): HTMLElement[] {
  const order = (r: GHOwnerRequest) => (r.status === "pending" ? 0 : 1);
  return [...(state.github ?? [])].sort((a, b) => order(a) - order(b) || newestFirst(a, b)).map((r) => card(host, seal, state, r));
}
