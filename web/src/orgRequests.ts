// Organisation requests on the Approvals page (docs/API.md "Organisation requests"): a host
// asks to join an organisation or proposes a new one. The card re-derives what is true from
// the catalogue each time it is drawn (the broker checks again at challenge and apply):
//
//   * the organisation exists: Admit… is the ordinary org_host:admit, exactly as on Hosts;
//   * it does not: Create and admit… is one org_request:create over the organisation (with
//     the policy chosen here) and the host's admission;
//   * Deny… is org_request:deny, always offered.
//
// The host's reason is shown as unverified text only; it is never part of what is signed.
import { h, type Child } from "./dom";
import type { ActionChoice, ActionTarget } from "./flows";
import { visibleText as vt } from "./format";
import { NEW_ORG_POLICY, POLICY_WORDS, admissionProposal, withoutForever, planString, policyWire, type CatHost, type Catalogue, type Duration, type Org, type Policy } from "./catalogue";
import { newSetId } from "./vault";
import { approvalCard, reasonBox } from "./card";
import { ORG_REQUEST_SETTINGS_ID, type OrgRequestSettings, type OrgScopeKey } from "./orgplan";

/** What the card knows about the organisations' scope keys and how it stages a new one. */
export type ScopeDeps = {
  /** The seal's scopes (absent: a store that is not sealed, nothing to say). */
  scopes?: { scope: string; has_key: boolean; tested?: boolean }[];
  /** Stages the new organisation's scope key for the signed-in passkey (null: create it
   * without, e.g. a passkey that opens only from a remembered browser). */
  stage?(r: OrgRequest, orgId: string): Promise<OrgScopeKey | null>;
  /** The installation and epoch the key tap's descriptor must name. */
  seal?: { installation: string; epoch: string };
};

/** "none", "untested" or "ready" for an organisation of a sealed store; undefined otherwise. */
export function scopeStateOf(deps: ScopeDeps | undefined, org: string): "none" | "untested" | "ready" | undefined {
  if (!deps?.scopes) return undefined;
  const s = deps.scopes.find((x) => x.scope === org);
  if (!s || !s.has_key) return "none";
  return s.tested ? "ready" : "untested";
}

/** The broker-wide settings as GET /api/ui/org-requests gives them (revision 0: never set). */
export type SettingsView = OrgRequestSettings & { revision: number };

/** A pending request as GET /api/ui/org-requests lists it. */
export type OrgRequest = {
  id: string;
  ref: string;
  host: string;
  address: string;
  slug: string;
  title: string;
  reason: string;
  create: boolean;
  status: string;
  created_at: number;
  expires_at: number;
  org: string;
  /** The organisation was created for this request (never for a pending one). */
  org_created: boolean;
  /** The host's row as an admission to a new organisation signs it; null once the host's
   * enrolment ended or was replaced. */
  host_node: CatHost | null;
  /** An archived organisation has the slug: it can be neither joined nor created again. */
  slug_archived: boolean;
};

/** Opens the confirmation. `fallback` is what to sign instead when this passkey cannot do
 * the first (a keyed "Create and admit" whose passkey returns no PRF result here). */
export type Sign = (t: ActionTarget, c: ActionChoice, fallback?: { target: ActionTarget; choice: ActionChoice }, note?: string) => void;

/** What the card offers, from the catalogue as it is now. */
export type Situation =
  | { kind: "join"; org: Org; host: CatHost } // asks to join an organisation that exists
  | { kind: "propose-existing"; org: Org; host: CatHost } // proposes one whose name is taken
  | { kind: "create" } // proposes one that does not exist
  | { kind: "join-missing" } // asks to join one that does not exist
  | { kind: "archived" }
  | { kind: "already"; org: Org } // the host is admitted there already
  | { kind: "gone" }; // the host can no longer be admitted

export function situation(r: OrgRequest, cat: Catalogue): Situation {
  if (r.slug_archived) return { kind: "archived" };
  const org = cat.organisations.find((o) => o.slug === r.slug);
  if (!r.host_node) return { kind: "gone" };
  if (org) {
    const host = org.hosts.find((x) => x.row_id === r.host_node!.row_id && x.enrollment === r.host_node!.enrollment);
    if (!host) return { kind: "gone" };
    if (host.active) return { kind: "already", org };
    return { kind: r.create ? "propose-existing" : "join", org, host };
  }
  return { kind: r.create ? "create" : "join-missing" };
}

/** The record the owner signs: the request without its reason, in api.OrgRequestRecord order. */
export function requestRecord(r: OrgRequest) {
  return { id: r.id, ref: r.ref, host: r.host, address: r.address, slug: r.slug, title: r.title, create: r.create };
}

/** "Create and admit": the new organisation as organisation:create signs it and the host as
 * org_host:admit signs it, with no access granted without asking (a new organisation has none). */
export function createProposal(cat: Catalogue, r: OrgRequest, org: { id: string; title: string }, policy: Policy, scopeKey?: OrgScopeKey | null, seal?: { installation: string; epoch: string }): { target: ActionTarget; choice: ActionChoice } {
  const h0 = r.host_node!;
  const plan = {
    owner_id: cat.owner_id,
    request: requestRecord(r),
    organisation: { id: org.id, slug: r.slug, title: org.title, revision: 0 },
    new_policy: policyWire(policy),
    result_revision: 1,
    host: { row_id: h0.row_id, enrollment: h0.enrollment, name: h0.name, fingerprint: h0.fingerprint, class: h0.class, active: false, generation: 0 },
    admission_generation: 1,
    auto_access: [],
    // The organisation's scope key, created in the same tap (credential, salt, public key as
    // the broker staged them), or nothing (a store that is not sealed; a passkey that opens
    // only from a remembered browser: its key is then created right after, as before).
    ...(scopeKey ? { scope_key: { credential_id: scopeKey.credential_id, salt: scopeKey.salt, public: scopeKey.public } } : {}),
  };
  return { target: { object: "org_request", id: r.id, facts: { plan: planString(plan) }, ...(scopeKey && seal ? { seal } : {}) }, choice: { action: "create" } };
}

export function denyProposal(cat: Catalogue, r: OrgRequest): { target: ActionTarget; choice: ActionChoice } {
  return { target: { object: "org_request", id: r.id, facts: { plan: planString({ owner_id: cat.owner_id, request: requestRecord(r) }) } }, choice: { action: "deny" } };
}

const TITLE_RE = /^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$/;

/** The card's headline and what it says about the situation, in the owner's words. */
export function requestWords(r: OrgRequest, s: Situation): { headline: string; note: string } {
  const who = `${r.host} (${r.address})`;
  switch (s.kind) {
    case "join":
      return { headline: `${who} asks to join ${s.org.title} (${s.org.slug}).`, note: "Admitting signs exactly what admitting it from Hosts signs, including what it may then get without asking." };
    case "propose-existing":
      return { headline: `${who} proposes a new organisation ${r.slug}; one with that name already exists: ${s.org.title}.`, note: "You can admit it to that organisation, or deny. A second organisation of that name cannot be created." };
    case "create":
      return { headline: `${who} proposes a new organisation ${r.slug} titled “${r.title}”.`, note: "Create and admit makes the organisation with the policy below and admits this host to it, with one passkey tap." };
    case "join-missing":
      return { headline: `${who} asks to join ${r.slug}, which does not exist.`, note: "You can create it and admit this host with one passkey tap, or deny (which tells the host nothing about whether it exists)." };
    case "archived":
      return { headline: `${who} asks ${r.create ? "for a new organisation" : "to join"} ${r.slug}; an archived organisation has that name.`, note: "It can be neither joined nor created again. Deny it." };
    case "already":
      return { headline: `${who} asks ${r.create ? "for a new organisation" : "to join"} ${r.slug}; it is already admitted to ${s.org.title}.`, note: "Nothing to admit. Deny it, or let it expire." };
    case "gone":
      return { headline: `${who} asked about the organisation ${r.slug}, but its enrolment has ended or was replaced.`, note: "It can no longer be admitted. Deny it (it expires by itself too)." };
  }
}

/** The durations and switches of a policy as form fields that edit `policy` in place. */
function policyFields(policy: Policy, prefix: string): { durations: HTMLElement[]; switches: HTMLElement } {
  const durations = (Object.keys(POLICY_WORDS) as Duration[]).map((key) => {
    const v = policy[key];
    const field = h("input", { type: typeof v === "boolean" ? "checkbox" : "number", class: typeof v === "boolean" ? undefined : "text num", "data-policy": key });
    if (typeof v === "boolean") {
      field.checked = v;
      field.onchange = () => Object.assign(policy, { [key]: field.checked });
      return h("label", { class: "check" }, field, " ", POLICY_WORDS[key]);
    }
    field.value = String(v);
    field.oninput = () => Object.assign(policy, { [key]: field.valueAsNumber });
    return h("label", { class: "policy-num" }, POLICY_WORDS[key], " ", field);
  });
  const list = h("input", { type: "checkbox", id: `${prefix}-discovery`, "data-policy": "discovery" });
  list.checked = !!policy.discovery;
  list.onchange = () => (policy.discovery = list.checked);
  const get = h("input", { type: "checkbox", id: `${prefix}-get`, "data-policy": "get" });
  get.checked = !policy.deny_get;
  get.onchange = () => (policy.deny_get = !get.checked);
  const switches = h(
    "div",
    { class: "policy-switches" },
    h("label", { class: "check", for: list.id }, list, " Hosts may list what they can ask for"),
    h("label", { class: "check", for: get.id }, get, " Hosts may ask for a secret's value itself (aqmas get)"),
  );
  return { durations, switches };
}

/** A policy's numbers are whole seconds, the defaults within their caps; else the problem. */
function policyProblem(policy: Policy): string | null {
  const nums = [policy.default_seconds, policy.soft_cap_seconds, policy.standing_default_seconds, policy.standing_soft_cap_seconds];
  if (nums.some((n) => !Number.isSafeInteger(n) || n < 0) || policy.default_seconds <= 0 || policy.default_seconds > policy.soft_cap_seconds || policy.standing_default_seconds > policy.standing_soft_cap_seconds)
    return "Each default must be a whole number of seconds, above zero for grants, and no longer than its longest duration.";
  return null;
}

/** What the owner typed on a card, kept across redraws (keyed by request ID by the page). */
export type CardDraft = { title: string; policy: Policy };

/** A title as it reads: case and separators ignored, the usual ASCII look-alikes folded (as
 * aqmasd's titleSkeleton). */
export function titleSkeleton(t: string): string {
  return t
    .toLowerCase()
    .replace(/[ ._-]/g, "")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w")
    .replace(/[1i]/g, "l")
    .replace(/0/g, "o")
    .replace(/5/g, "s");
}

/** The new organisation's title and policy, prefilled from the owner's default policy for
 * proposed organisations, or as "Create organisation" starts when there is none; or from the
 * draft the owner left on this card. */
function createForm(cat: Catalogue, r: OrgRequest, error: HTMLElement, template?: Policy, drafts?: Map<string, CardDraft>) {
  let d = drafts?.get(r.id);
  if (!d) {
    d = { title: r.title || r.slug, policy: withoutForever(template ?? NEW_ORG_POLICY) };
    drafts?.set(r.id, d);
  }
  const draft = d;
  const policy = d.policy;
  const title = h("input", { type: "text", class: "text", id: `orgreq-title-${r.id}`, maxlength: "64", autocomplete: "off" });
  title.value = d.title;
  title.oninput = () => (draft.title = title.value);
  const { durations: fields, switches } = policyFields(policy, `orgreq-${r.id}`);
  const el = h(
    "details",
    { class: "policy-form org-request-form", open: true },
    h("summary", null, "The new organisation"),
    h("label", { class: "policy-num", for: title.id }, "Title ", title),
    h("p", { class: "hint muted" }, "Its name is ", h("span", { class: "mono" }, vt(r.slug)), ", as the host asked; the title is what cards show first. ", template ? "The policy starts from your default for proposed organisations (Settings → Organisations); what you sign is what is shown here." : "The policy starts from the defaults of Create organisation; what you sign is what is shown here."),
    h("div", { class: "policy-fields" }, fields),
    switches,
  );
  /** The chosen organisation, or null with the problem said. */
  const read = (): { org: { id: string; title: string }; policy: Policy } | null => {
    const t = title.value.trim();
    error.textContent = "";
    if (!TITLE_RE.test(t)) {
      error.textContent = "A title is 1 to 64 letters, digits, spaces, dots, underscores and hyphens.";
      return null;
    }
    const clash = cat.organisations.find((o) => titleSkeleton(o.title) === titleSkeleton(t));
    if (clash) {
      error.textContent = `Another organisation is titled ${clash.title}, which reads the same: choose another title, so their cards cannot be confused.`;
      return null;
    }
    const problem = policyProblem(policy);
    if (problem) {
      error.textContent = problem;
      return null;
    }
    return { org: { id: newSetId(), title: t }, policy: { ...policy } };
  };
  return { el, read };
}

const btn = (text: string, cls: string, click: () => void) => h("button", { class: `btn ${cls}`, type: "button", on: { click } }, text);

/** One request's card. */
export function orgRequestCard(r: OrgRequest, cat: Catalogue, sign: Sign, template?: Policy, drafts?: Map<string, CardDraft>, deps?: ScopeDeps): HTMLElement {
  const s = situation(r, cat);
  const w = requestWords(r, s);
  const error = h("p", { class: "error", role: "alert" });
  const actions: Child[] = [];
  let form: Child = null;
  let keyNote: Child = null;
  if (s.kind === "join" || s.kind === "propose-existing") {
    const st = scopeStateOf(deps, s.org.id);
    if (st === "none" || st === "untested")
      keyNote = h(
        "p",
        { class: "warn org-request-key" },
        st === "none"
          ? [h("bdi", null, vt(s.org.title)), " has no encryption key yet, so nothing can be stored in it. After admitting, this page offers Create its key… (or Security → Buckets → Create)."]
          : [h("bdi", null, vt(s.org.title)), "'s encryption key has not been tested yet, so nothing can be stored in it. After admitting, this page offers Test its key… (one tap; or Security → Passkeys → Test)."],
      );
    actions.push(
      btn("Admit…", "approve", () => {
        const p = admissionProposal(cat, s.org, s.host);
        sign(p.target, p.choice);
      }),
    );
  } else if (s.kind === "create" || s.kind === "join-missing") {
    const f = createForm(cat, r, error, template, drafts);
    form = f.el;
    if (deps?.scopes)
      keyNote = h("p", { class: "hint muted org-request-key" }, "Your passkey also creates its encryption key in this tap; one more tap right after (Test) lets values be stored in it. Two taps in all.");
    const go = btn("Create and admit…", "approve", () => {
      const got = f.read();
      if (!got) return;
      if (!deps?.stage) {
        const p = createProposal(cat, r, got.org, got.policy);
        return sign(p.target, p.choice);
      }
      go.disabled = true;
      error.textContent = "";
      // Without the key (a passkey that returns no PRF result here, or a key that could not be
      // prepared) the organisation is created as before and its key step follows.
      const keyless = createProposal(cat, r, got.org, got.policy);
      deps.stage(r, got.org.id).then(
        (key) => {
          go.disabled = false;
          const p = createProposal(cat, r, got.org, got.policy, key, deps.seal);
          if (key) sign(p.target, p.choice, keyless);
          else sign(p.target, p.choice);
        },
        (e: unknown) => {
          go.disabled = false;
          const note = `Could not prepare the organisation's key (${(e as Error).message}): it is created without one, and its key step follows.`;
          // Said on the card and on the sheet that opens over it.
          error.textContent = note;
          sign(keyless.target, keyless.choice, undefined, note);
        },
      );
    });
    actions.push(go);
  }
  // Deny… first and the approval last, as on every card.
  actions.unshift(
    btn("Deny…", "deny", () => {
      const p = denyProposal(cat, r);
      sign(p.target, p.choice);
    }),
  );
  const until = new Date(r.expires_at);
  return approvalCard({
    kind: r.create ? "New organisation" : "Join organisation",
    host: r.host,
    address: r.address,
    ref: r.ref,
    expires: h("time", { datetime: Number.isFinite(until.getTime()) ? until.toISOString() : "" }, Number.isFinite(until.getTime()) ? until.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "?"),
    className: "org-request",
    attrs: { "data-id": r.id, "data-org-request": r.id, "data-situation": s.kind },
    what: h("h3", { class: "target org-request-headline" }, vt(w.headline)),
    warnings: [h("p", { class: "muted org-request-note" }, vt(w.note))],
    reason: reasonBox(r.reason),
    controls: [form, keyNote, error, h("p", { class: "muted" }, "Never approved by an approval window or a batch: each decision is its own tap.")],
    actions,
  });
}

/** A request is waiting but the catalogue is not loaded (or could not be): the card says so
 * and offers nothing to sign. */
export function orgRequestPlaceholder(r: OrgRequest): HTMLElement {
  return h(
    "article",
    { class: "card org-request", "data-id": r.id, "data-org-request": r.id },
    h("h3", null, vt(`${r.host} asks about the organisation ${r.slug} · Ref ${r.ref}`)),
    h("p", { class: "muted" }, "Loading the organisations…"),
  );
}

/** What a key step does: "untested" chains the Test of the new key (one tap); "none" runs
 * the Vault wizard's own key step (create, enrol, test). */
export type KeyStepActions = {
  test?(scope: string, review: HTMLElement): Promise<void>;
  create?(scope: string, review: HTMLElement): Promise<void>;
};

/** After "Create and admit" (or an admission to an organisation without a tested key): the
 * step that makes the organisation able to store values, on the same page. `auto` starts it at
 * once (the passkey prompt still needs its own tap). */
export function orgKeyStep(org: { id: string; title: string; host: string }, state: "none" | "untested", actions: KeyStepActions, later: () => void, auto = false): HTMLElement {
  const review = h("div", { role: "status", class: "wizard-step" });
  const error = (e: unknown) => h("p", { class: "error", role: "alert" }, vt((e as Error).message));
  const testing = state === "untested";
  const run = (b?: HTMLButtonElement) => {
    if (b) b.disabled = true;
    const f = testing ? actions.test : actions.create;
    (f?.(org.id, review) ?? Promise.reject(Error(testing ? "Test it under Security → Passkeys → Test." : "Create the key under Security → Buckets."))).catch((e: unknown) => {
      if (b) b.disabled = false;
      review.replaceChildren(error(e));
    });
  };
  const go = h("button", { class: "btn approve", type: "button", on: { click: (ev: Event) => run(ev.currentTarget as HTMLButtonElement) } }, testing ? "Test its key…" : "Create its key…");
  const el = h(
    "article",
    { class: "card org-key-step", "data-id": "key-" + org.id, "data-org-key": org.id, "data-key-state": state },
    h("h3", null, vt(`${org.title}: ${org.host} is admitted.`)),
    testing
      ? h("p", { class: "warn" }, "One more tap: test ", h("bdi", null, vt(org.title)), "'s new encryption key. Your passkey made it in the last tap; until a passkey has opened it once, nothing can be stored in ", h("bdi", null, vt(org.title)), " (agents hear scope_untested).")
      : h("p", { class: "warn" }, h("bdi", null, vt(org.title)), " has no encryption key yet, so nothing can be stored in it (agents hear scope_missing). Your signed-in passkey creates it and becomes the first that can open its items, then tests it."),
    h("p", { class: "hint muted" }, testing ? "If you skip it, nothing can be stored there until you do it: Security → Passkeys → Test, or this button." : "If you skip it, nothing can be stored there until you do it: Security → Buckets → Create, or this button."),
    h("div", { class: "actions start" }, go, btn("Later", "", later)),
    review,
  );
  if (auto) queueMicrotask(() => run(go));
  return el;
}

/** The settings as the broker encodes them: the default policy only when there is one. */
function settingsWire(s: OrgRequestSettings): OrgRequestSettings {
  return s.default_policy ? { hosts_see_org_names: s.hosts_see_org_names, default_policy: policyWire(s.default_policy) } : { hosts_see_org_names: s.hosts_see_org_names };
}

/** The signed replacement of the settings: old as read, new as chosen, the next revision. */
export function settingsProposal(cat: Catalogue, cur: SettingsView, next: OrgRequestSettings): { target: ActionTarget; choice: ActionChoice } {
  const plan = { owner_id: cat.owner_id, old: settingsWire(cur), new: settingsWire(next), result_revision: cur.revision + 1 };
  return { target: { object: "org_request_settings", id: ORG_REQUEST_SETTINGS_ID, facts: { plan: planString(plan) } }, choice: { action: "replace" } };
}

/** Settings → Organisations: whether hosts may see organisation names, and the policy the card
 * of a proposed organisation starts from. One passkey tap over the shown text saves both. */
/** What the owner changed in the settings panel, kept across redraws while the stored
 * settings are still the revision it started from. */
export type SettingsDraft = { revision: number; names: boolean; use: boolean; policy: Policy; open: boolean };

export function settingsDraft(cur: SettingsView, old?: SettingsDraft): SettingsDraft {
  if (old && old.revision === cur.revision) return old;
  return { revision: cur.revision, names: cur.hosts_see_org_names, use: !!cur.default_policy, policy: withoutForever(cur.default_policy ?? NEW_ORG_POLICY), open: old?.open ?? false };
}

export function orgRequestSettingsPanel(cat: Catalogue, cur: SettingsView, sign: Sign, draft: SettingsDraft = settingsDraft(cur)): HTMLElement {
  const error = h("p", { class: "error", role: "alert" });
  const names = h("input", { type: "checkbox", id: "orgreq-settings-names", "data-setting": "names" });
  names.checked = draft.names;
  names.onchange = () => (draft.names = names.checked);
  const policy = draft.policy;
  const use = h("input", { type: "checkbox", id: "orgreq-settings-default", "data-setting": "default" });
  use.checked = draft.use;
  const { durations, switches } = policyFields(policy, "orgreq-settings");
  const form = h("div", { class: "org-request-default" }, h("div", { class: "policy-fields" }, durations), switches);
  form.hidden = !use.checked;
  use.onchange = () => {
    draft.use = use.checked;
    form.hidden = !use.checked;
  };
  const panel = h(
    "details",
    { class: "policy-form org-request-settings", open: draft.open },
    h("summary", null, "Organisations hosts ask for"),
    h("label", { class: "check", for: names.id }, names, " Hosts may see organisation names"),
    h(
      "p",
      { class: "hint muted" },
      "On: every enrolled host, admitted to an organisation or not, can list the name and title of every organisation that is not archived (aqmas org ls), so an agent can ask to join the right one. Nothing else about an organisation it is not admitted to is shown, and every other answer stays the same. Off (the default): a host lists only the organisations it is admitted to. Revoked hosts and expired certificates never see anything.",
    ),
    h("label", { class: "check", for: use.id }, use, " Start the card of a proposed organisation from this policy"),
    h("p", { class: "hint muted" }, "Without it the card starts from the defaults of Create organisation. Either way you can change the policy on the card; what you sign is what the card shows."),
    form,
    error,
    h(
      "div",
      { class: "actions start" },
      btn("Review settings…", "", () => {
        error.textContent = "";
        if (use.checked) {
          const problem = policyProblem(policy);
          if (problem) {
            error.textContent = problem;
            return;
          }
        }
        const next: OrgRequestSettings = use.checked ? { hosts_see_org_names: names.checked, default_policy: { ...policy } } : { hosts_see_org_names: names.checked };
        if (JSON.stringify(settingsWire(next)) === JSON.stringify(settingsWire(cur))) {
          error.textContent = "Nothing changes.";
          return;
        }
        const p = settingsProposal(cat, cur, next);
        sign(p.target, p.choice);
      }),
    ),
  );
  panel.addEventListener("toggle", () => (draft.open = panel.open));
  return panel;
}
