// GitHub items and requests on the page (docs/GITHUB.md §1-2): the Add-item form, the item
// view (tokens, bounds, Replace, Edit bounds) and the approval cards with narrowing. Every
// canonical check is in github.ts; this file only draws. Pasted tokens live in password inputs
// and are cleared as soon as they are sealed, on Cancel and when the form is dropped.
import { type Child, append, h, replace } from "./dom";
import { countdown, duration, visibleText as vt } from "./format";
import { type Bounds, CAPABILITIES, CAP_WORKFLOWS, HIGH_RISK_MAX_SECONDS, LEVELS, MAX_REPOSITORIES, accessHighRisk, boundsProblem, defaultBounds, isHighRisk, isWildcard, levelRank, lookupCap, normalise, sortedSet, validPattern } from "./ghaccess";
import { type GHChoice, type GHDecision, type GHOwnerRequest, type GitHubCreated, type SealedTokens, STANDING_CHOICES, catalogueMismatch, choiceProblem, describeBounds, expiryWarning, githubBounds, githubCheck, githubCreate, githubDecision, githubReplace, workflowCapable } from "./github";
import { type SealView } from "./sealPanel";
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
function tokenFacts(label: string, rec: { digest: string; expires_at: string; scopes: string[] } | undefined, main: boolean): Child {
  if (!rec?.digest) return [h("dt", null, label), h("dd", { class: "muted" }, "none")];
  const warn = expiryWarning(rec);
  const wf = main && rec.scopes.includes("workflow");
  return [
    h("dt", null, label),
    h(
      "dd",
      null,
      h("span", { class: "mono" }, vt(rec.digest)),
      h("div", { class: "hint muted" }, "Scopes: ", h("span", { class: "mono" }, vt(rec.scopes.join(", ") || "none")), rec.expires_at ? ` · expires ${new Date(rec.expires_at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}` : " · no expiry"),
      warn ? h("p", { class: "warn gh-expiry" }, "This token: ", vt(warn), ".") : null,
      wf ? h("p", { class: "bad gh-main-workflow" }, "The main token has the workflow scope: GitHub no longer keeps workflow files behind the workflows capability; any write grant can change them.") : null,
    ),
  ];
}

// ---- the bounds editor ----

/** Inputs for every bound; read() gives the bounds or the reason they are refused. */
export function boundsEditor(initial: Bounds, workflows: boolean, idp: string): { el: HTMLElement; read(): Bounds | string } {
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

// ---- Add item → GitHub ----

/** Paste the token(s), check them with GitHub through the broker, set the bounds, then one tap. */
export function newGitHub(host: VaultHost, seal: SealView, { org, service }: Place, forget: (f: () => void) => void, created?: (setId: string) => void, frozen?: HTMLElement): HTMLElement {
  const title = h("input", { type: "text", class: "text", id: "gh-title", maxlength: "64", placeholder: "GitHub (me)", autocomplete: "off" });
  const slug = h("input", { type: "text", class: "text mono", id: "gh-slug", maxlength: "63", placeholder: "github", autocomplete: "off", spellcheck: "false" });
  const main = h("input", { type: "password", class: "text mono", id: "gh-main", autocomplete: "off", spellcheck: "false", placeholder: "ghp_…" });
  const wf = h("input", { type: "password", class: "text mono", id: "gh-workflow", autocomplete: "off", spellcheck: "false", placeholder: "optional: ghp_… with the workflow scope" });
  const clear = () => (main.value = wf.value = "");
  forget(clear);
  const checked = h("div", { class: "gh-checked" });
  const boundsBox = h("div", { class: "gh-bounds-box" });
  const slot = h("div", { class: "vault-slot" });
  const error = h("p", { class: "error", role: "alert" });
  const root = h("div", { class: "card vault-new-signer vault-new-github" });
  const parent = { org_id: org.id, org_slug: org.slug, org_title: org.title, service_id: service.id, service_slug: service.slug, service_title: service.title };
  let sealed: SealedTokens | undefined;
  let editor: ReturnType<typeof boundsEditor> | undefined;
  const setId = newSetId();
  title.addEventListener("input", () => {
    if (!slug.dataset["typed"]) slug.value = slugify(title.value);
  });
  slug.addEventListener("input", () => (slug.dataset["typed"] = slug.value ? "1" : ""));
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
  create.disabled = true;
  const check = btn("Check with GitHub", "small", async () => {
    error.textContent = "";
    check.disabled = true;
    replace(checked, h("p", { class: "muted", role: "status" }, "Asking GitHub through aqmas…"));
    try {
      const m = main.value, w = wf.value;
      clear(); // sealed below; the fields never hold a token longer than this click
      sealed = await githubCheck(host.api, seal, setId, m, w);
      const c = sealed.check;
      const workflows = workflowCapable(c.main, c.workflow);
      replace(
        checked,
        h("dl", { class: "facts" }, h("dt", null, "GitHub account"), h("dd", null, h("strong", null, vt(c.login)), h("span", { class: "muted" }, ` · user ${c.user_id}`)), tokenFacts("Main token", c.main, true), tokenFacts("Workflow token", c.workflow, false)),
        c.warnings.length ? h("ul", { class: "warn" }, c.warnings.map((x) => h("li", null, vt(x)))) : null,
        h("p", { class: "hint muted" }, "Not what you meant? Paste again and check again."),
      );
      editor = boundsEditor(defaultBounds(workflows), workflows, "ghn");
      replace(boundsBox, h("h4", null, "What hosts may ask for"), editor.el);
      create.disabled = false;
    } catch (e) {
      sealed = undefined;
      create.disabled = true;
      replace(checked, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), ". Paste the token again."));
    } finally {
      check.disabled = false;
    }
  });
  append(root, [
    h("h3", null, "New GitHub item in ", h("bdi", null, vt(org.title)), " › ", h("bdi", null, vt(service.title))),
    h("p", { class: "hint muted" }, "A classic personal access token of your GitHub account. It stays in the sealed store and never reaches a host: agents run git and gh through aqmas, which checks every call against a grant you approved and adds the token itself. Everything acts as you."),
    h("p", { class: "hint muted" }, "Recommended scopes for the main token: repo, read:org, gist, notifications, user, read:packages, project, delete_repo, admin:repo_hook, admin:org, admin:public_key, admin:gpg_key, admin:ssh_signing_key, codespace — not workflow. Optionally a second token with the same scopes plus workflow: only grants with the workflows capability use it, and GitHub then refuses workflow-file changes under any other grant."),
    h("div", { class: "vault-selects" }, h("div", { class: "field" }, h("label", { for: title.id }, "Name"), title), h("div", { class: "field" }, h("label", { for: slug.id }, "Slug (in the path agents use)"), slug)),
    h("div", { class: "field" }, h("label", { for: main.id }, "Main token (pasted once)"), main),
    h("div", { class: "field" }, h("label", { for: wf.id }, "Workflow token (optional)"), wf),
    h("p", { class: "hint muted" }, "Encrypted in this tab for aqmas, which asks GitHub who the tokens belong to, then cleared from these fields."),
    h("div", { class: "actions start" }, check),
    checked,
    boundsBox,
    error,
    h("div", { class: "actions" }, create),
    slot,
  ]);
  return root;
}

// ---- the item view ----

export function githubView(host: VaultHost, seal: SealView, set: VaultSet, forget: (f: () => void) => void): HTMLElement {
  const card = h("article", { class: "card vault-signer vault-github" });
  const slot = h("div", { class: "vault-slot" });
  const b = set.bounds;
  const workflows = workflowCapable(set.main, set.workflow);
  const cmd = `aqmas gh --item ${pathOf(set)} --why "…" --access write -- git push`;
  append(card, [
    heading(set.org_title, set.service_title, set.set_title),
    h("p", { class: "muted" }, h("span", { class: "mono" }, vt(pathOf(set))), " · GitHub · revision ", String(set.revision)),
    h("dl", { class: "facts" }, h("dt", null, "Acts as"), h("dd", null, h("strong", null, vt(set.login ?? "?")), h("span", { class: "muted" }, ` · user ${set.user_id ?? "?"}`)), tokenFacts("Main token", set.main, true), tokenFacts("Workflow token", set.workflow, false)),
    h("p", { class: "hint muted" }, "The tokens never leave the sealed store and cannot be revealed. Organisations with SSO need the token authorised for them on GitHub; an organisation may forbid classic tokens."),
    h("h4", null, "What hosts may ask for"),
    b ? h("p", null, vt(describeBounds(b))) : h("p", { class: "error" }, "This server did not send the bounds."),
    h("h4", null, "Use it on a host"),
    h("div", { class: "command" }, h("pre", null, h("code", null, cmd))),
  ]);
  // Replace the tokens.
  const replaceBox = h("div", { class: "gh-replace" });
  const main = h("input", { type: "password", class: "text mono", id: `ghr-main-${set.set_id}`, autocomplete: "off", spellcheck: "false" });
  const wf = h("input", { type: "password", class: "text mono", id: `ghr-wf-${set.set_id}`, autocomplete: "off", spellcheck: "false" });
  const clear = () => (main.value = wf.value = "");
  forget(clear);
  const go = btn("Check and replace…", "approve small", async () => {
    const m = main.value, w = wf.value;
    clear();
    go.disabled = true;
    try {
      const sealed = await githubCheck(host.api, seal, set.set_id, m, w);
      ceremony(slot, host.auth, "Replace with passkey", "approve", () => githubReplace(host.api, seal, set, sealed, location.hostname), (detail) => [h("p", null, vt(detail)), h("p", { class: "hint muted" }, "Delete the old token on GitHub afterwards.")], () => host.changed(), () => (go.disabled = false), card);
    } catch (e) {
      replace(slot, h("p", { class: "error", role: "alert" }, "Not checked: ", message(e), "."));
      go.disabled = false;
    }
  });
  replace(replaceBox, h("div", { class: "field" }, h("label", { for: main.id }, "New main token"), main), h("div", { class: "field" }, h("label", { for: wf.id }, "New workflow token (optional; empty = none)"), wf), h("div", { class: "actions start" }, go));
  // Edit the bounds.
  const ed = b ? boundsEditor(b, workflows, `ghb-${set.set_id}`) : undefined;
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
  card.append(
    h("details", { class: "vault-more gh-edit" }, h("summary", null, "Edit what hosts may ask for"), ed?.el, error, h("div", { class: "actions start" }, save)),
    h("details", { class: "vault-more gh-replace-box" }, h("summary", null, "Replace the token(s)"), h("p", { class: "hint muted" }, "New tokens of the same GitHub account. Live grants and rules end."), replaceBox),
    slot,
  );
  return card;
}

// ---- requests, grants and rules ----

function card(host: VaultHost, seal: SealView, state: VaultState, req: GHOwnerRequest): HTMLElement {
  const set = state.sets.find((s) => s.set_id === req.set_id);
  const live = req.status === "approved";
  const slot = h("div", { class: "vault-slot" });
  const high = live ? (req.grant_caps ?? []).some(isHighRisk) : req.caps.some(isHighRisk);
  const el = h("article", { class: "card request github-card" + (high ? " high key-leaves" : "") });
  el.setAttribute("data-id", req.id);
  const badge = live ? (req.standing_until ? "GitHub grant · don't ask again" : "GitHub grant") : "GitHub request";
  el.append(h("div", { class: "card-top" }, h("span", { class: "badge" }, badge), h("span", { class: "muted" }, "Ref ", h("span", { class: "mono" }, vt(req.id.slice(-6).toUpperCase())))));
  if (high) el.append(h("p", { class: "root-band" }, "HIGH RISK"));
  if (!set || set.kind !== "github") {
    el.append(h("p", { class: "mono" }, vt(req.path)), h("p", { class: "error" }, "This page does not know that GitHub item. Reload; do not approve."));
    return el;
  }
  const mismatch = catalogueMismatch(state.capabilities);
  el.append(heading(set.org_title, set.service_title, set.set_title), h("p", { class: "mono" }, vt(pathOf(set))));
  if (mismatch) {
    el.append(h("p", { class: "error" }, mismatch));
    return el;
  }
  const level = live ? (req.grant_level ?? "") : req.level;
  const repos = live ? (req.grant_repositories ?? []) : req.repositories;
  const caps = live ? (req.grant_caps ?? []) : req.caps;
  append(el, [
    h("p", { class: "gh-acts" }, "Acts as you: ", h("strong", null, vt(set.login ?? "?")), " on GitHub. Pushes, pull requests, comments and approvals show your account."),
    h(
      "dl",
      { class: "facts" },
      h("dt", null, "From"),
      h("dd", null, h("bdi", null, vt(req.host)), h("span", { class: "muted" }, ` · ${req.class} · `, h("span", { class: "mono" }, vt(req.address)))),
      h("dt", null, "Level"),
      h("dd", { class: level === "write" ? "warn" : "" }, level === "write" ? "write (and read)" : "read"),
      h("dt", null, "Duration"),
      h("dd", null, live && req.until ? ["ends in ", countdown(req.until)] : duration(req.ttl_seconds)),
    ),
    h("h4", null, repos.length === 1 ? "Repository" : `${repos.length} repositories`),
    repos.length ? h("ul", { class: "gh-repos" }, repos.map(repoLine)) : h("p", { class: "muted" }, "none (account-level capabilities only)"),
    caps.length ? [h("h4", null, "Capabilities"), h("ul", { class: "gh-caps-list" }, caps.map(capLine))] : null,
    level === "write" ? h("p", { class: "warn gh-write-warn" }, "Pushes start workflows, which may use the repository's secrets.", req.main_has_workflow_scope ? " The main token has the workflow scope: at write, workflow files can be changed too." : "") : null,
    h("p", { class: "hint muted" }, "The token stays on the bastion; revoking stops the next call."),
    h("p", { class: "agent-says" }, h("span", { class: "muted" }, "Requester's explanation (unverified): "), h("bdi", null, vt(req.reason))),
  ]);
  const decide = (action: GHDecision, choice: GHChoice | undefined, text: string, cls: string, label: string) =>
    ceremony(slot, host.auth, label, cls, () => githubDecision(host.api, seal, set, req, action, choice, location.hostname), (detail) => [h("p", { class: action === "github-approve" && accessHighRisk({ caps: choice?.caps ?? [] }) ? "bad" : "warn" }, vt(detail)), text ? h("p", { class: "hint muted" }, vt(text)) : null], () => host.changed(), () => (actions.hidden = false), el);
  const actions = h("div", { class: "actions" });
  if (live) {
    el.append(h("p", { class: "muted" }, `${req.calls} call${req.calls === 1 ? "" : "s"}, ${req.writes} write${req.writes === 1 ? "" : "s"} so far.`, req.rule ? " Approved by a “don't ask again” rule." : ""));
    actions.append(btn("Revoke…", "deny", () => ((actions.hidden = true), decide("github-revoke", undefined, "", "deny", "Revoke with passkey"))));
    if (req.standing_until) actions.append(btn("Stop don't ask again…", "deny", () => ((actions.hidden = true), decide("github-standing-revoke", undefined, "", "deny", "Stop with passkey"))));
    if (req.standing_until) el.append(h("p", { class: "warn" }, "“Don't ask again” for this host until ", new Date(req.standing_until).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }), "."));
    el.append(actions, slot);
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
  for (const x of [...repoBoxes, ...capBoxes]) x.addEventListener("change", draw);
  for (const x of [lvl, minutes, st]) x.addEventListener("input", draw);
  lvl.addEventListener("change", draw);
  st.addEventListener("change", draw);
  el.append(
    h(
      "details",
      { class: "gh-narrow" },
      h("summary", null, "Approve less"),
      repoBoxes.length ? h("fieldset", null, h("legend", null, "Repositories"), repoBoxes.map((x) => h("label", { class: "check", for: x.id }, x, " ", h("span", { class: "mono" }, vt(x.value))))) : null,
      capBoxes.length ? h("fieldset", null, h("legend", null, "Capabilities"), capBoxes.map((x) => h("label", { class: "check" + (isHighRisk(x.value) ? " bad" : ""), for: x.id }, x, " ", h("span", { class: "mono" }, vt(x.value))))) : null,
      h("div", { class: "sign-limits" }, h("label", { for: lvl.id }, "Level ", lvl), h("label", { for: minutes.id }, "Minutes (at most ", String(maxMin), ") ", minutes)),
    ),
    h("div", { class: "sign-limits" }, h("label", { for: st.id }, "Don't ask again ", st)),
  );
  draw();
  actions.append(
    btn("Deny…", "deny", () => ((actions.hidden = true), decide("github-deny", undefined, "", "deny", "Deny with passkey"))),
    btn("Approve…", high ? "deny" : "approve", () => {
      const c = choice();
      const p = choiceProblem(req, c);
      if (p) {
        replace(slot, h("p", { class: "error", role: "alert" }, "Not possible: ", vt(p), "."));
        return;
      }
      actions.hidden = true;
      decide("github-approve", c, "", accessHighRisk(c) ? "deny" : "approve", "Approve with passkey");
    }),
  );
  el.append(blunt, actions, slot);
  return el;
}

/** Pending GitHub requests first, then live grants and rules. */
export function githubCards(host: VaultHost, seal: SealView, state: VaultState): HTMLElement[] {
  const order = (r: GHOwnerRequest) => (r.status === "pending" ? 0 : 1);
  return [...(state.github ?? [])].sort((a, b) => order(a) - order(b) || (a.id < b.id ? -1 : 1)).map((r) => card(host, seal, state, r));
}
