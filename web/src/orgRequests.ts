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
import { NEW_ORG_POLICY, POLICY_WORDS, admissionProposal, planString, policyWire, type CatHost, type Catalogue, type Duration, type Org, type Policy } from "./catalogue";
import { newSetId } from "./vault";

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
  /** The host's row as an admission to a new organisation signs it; null once the host's
   * enrolment ended or was replaced. */
  host_node: CatHost | null;
  /** An archived organisation has the slug: it can be neither joined nor created again. */
  slug_archived: boolean;
};

export type Sign = (t: ActionTarget, c: ActionChoice) => void;

/** What the card offers, from the catalogue as it is now. */
export type Situation =
  | { kind: "join"; org: Org; host: CatHost } // asks to join an organisation that exists
  | { kind: "propose-existing"; org: Org; host: CatHost } // proposes one whose name is taken
  | { kind: "create" } // proposes one that does not exist
  | { kind: "join-missing" } // asks to join one that does not exist
  | { kind: "archived" }
  | { kind: "gone" }; // the host can no longer be admitted

export function situation(r: OrgRequest, cat: Catalogue): Situation {
  if (r.slug_archived) return { kind: "archived" };
  const org = cat.organisations.find((o) => o.slug === r.slug);
  if (!r.host_node) return { kind: "gone" };
  if (org) {
    const host = org.hosts.find((x) => x.row_id === r.host_node!.row_id && x.enrollment === r.host_node!.enrollment);
    if (!host || host.active) return { kind: "gone" };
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
export function createProposal(cat: Catalogue, r: OrgRequest, org: { id: string; title: string }, policy: Policy): { target: ActionTarget; choice: ActionChoice } {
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
  };
  return { target: { object: "org_request", id: r.id, facts: { plan: planString(plan) } }, choice: { action: "create" } };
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
    case "gone":
      return { headline: `${who} asked about the organisation ${r.slug}, but its enrolment has ended or was replaced.`, note: "It can no longer be admitted. Deny it (it expires by itself too)." };
  }
}

/** The new organisation's title and policy, prefilled as "Create organisation" starts. */
function createForm(cat: Catalogue, r: OrgRequest, error: HTMLElement) {
  const policy: Policy = { ...NEW_ORG_POLICY };
  const title = h("input", { type: "text", class: "text", id: `orgreq-title-${r.id}`, maxlength: "64", autocomplete: "off" });
  title.value = r.title || r.slug;
  const fields = (Object.keys(POLICY_WORDS) as Duration[]).map((key) => {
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
  const list = h("input", { type: "checkbox", id: `orgreq-discovery-${r.id}`, "data-policy": "discovery" });
  list.onchange = () => (policy.discovery = list.checked);
  const get = h("input", { type: "checkbox", id: `orgreq-get-${r.id}`, "data-policy": "get" });
  get.checked = true;
  get.onchange = () => (policy.deny_get = !get.checked);
  const el = h(
    "details",
    { class: "policy-form org-request-form", open: true },
    h("summary", null, "The new organisation"),
    h("label", { class: "policy-num", for: title.id }, "Title ", title),
    h("p", { class: "hint muted" }, "Its name is ", h("span", { class: "mono" }, vt(r.slug)), ", as the host asked; the title is what cards show first. Indefinite is never preselected for a grant you approve."),
    h("div", { class: "policy-fields" }, fields),
    h(
      "div",
      { class: "policy-switches" },
      h("label", { class: "check", for: list.id }, list, " Hosts may list what they can ask for"),
      h("label", { class: "check", for: get.id }, get, " Hosts may ask for a secret's value itself (aqmas get)"),
    ),
  );
  /** The chosen organisation, or null with the problem said. */
  const read = (): { org: { id: string; title: string }; policy: Policy } | null => {
    const t = title.value.trim();
    error.textContent = "";
    if (!TITLE_RE.test(t)) {
      error.textContent = "A title is 1 to 64 letters, digits, spaces, dots, underscores and hyphens.";
      return null;
    }
    const clash = cat.organisations.find((o) => o.title.toLowerCase() === t.toLowerCase());
    if (clash) {
      error.textContent = `Another organisation is titled ${clash.title}: choose another title, so their cards cannot be confused.`;
      return null;
    }
    const nums = [policy.default_seconds, policy.soft_cap_seconds, policy.standing_default_seconds, policy.standing_soft_cap_seconds];
    if (nums.some((n) => !Number.isSafeInteger(n) || n < 0) || policy.default_seconds <= 0 || policy.default_seconds > policy.soft_cap_seconds || policy.standing_default_seconds > policy.standing_soft_cap_seconds) {
      error.textContent = "Each default must be a whole number of seconds, above zero for grants, and no longer than its longest duration.";
      return null;
    }
    return { org: { id: newSetId(), title: t }, policy: { ...policy } };
  };
  return { el, read };
}

const btn = (text: string, cls: string, click: () => void) => h("button", { class: `btn ${cls}`, type: "button", on: { click } }, text);

/** One request's card. */
export function orgRequestCard(r: OrgRequest, cat: Catalogue, sign: Sign): HTMLElement {
  const s = situation(r, cat);
  const w = requestWords(r, s);
  const error = h("p", { class: "error", role: "alert" });
  const actions: Child[] = [];
  let form: Child = null;
  if (s.kind === "join" || s.kind === "propose-existing") {
    actions.push(
      btn("Admit…", "approve", () => {
        const p = admissionProposal(cat, s.org, s.host);
        sign(p.target, p.choice);
      }),
    );
  } else if (s.kind === "create" || s.kind === "join-missing") {
    const f = createForm(cat, r, error);
    form = f.el;
    actions.push(
      btn("Create and admit…", "approve", () => {
        const got = f.read();
        if (!got) return;
        const p = createProposal(cat, r, got.org, got.policy);
        sign(p.target, p.choice);
      }),
    );
  }
  actions.push(
    btn("Deny…", "deny", () => {
      const p = denyProposal(cat, r);
      sign(p.target, p.choice);
    }),
  );
  const until = new Date(r.expires_at);
  return h(
    "article",
    { class: "card org-request", "data-id": r.id, "data-org-request": r.id, "data-situation": s.kind },
    h("p", { class: "card-top" }, h("span", { class: "kind" }, r.create ? "New organisation" : "Join organisation"), " ", h("span", { class: "mono" }, `Ref ${vt(r.ref)}`)),
    h("h3", { class: "org-request-headline" }, vt(w.headline)),
    h("p", { class: "muted org-request-note" }, vt(w.note)),
    h("p", { class: "agent org-request-reason" }, "Requester's explanation (unverified): “", vt(r.reason), "”"),
    form,
    error,
    h("p", { class: "muted" }, "Expires ", h("time", { datetime: Number.isFinite(until.getTime()) ? until.toISOString() : "" }, Number.isFinite(until.getTime()) ? until.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "?"), ". Never approved by an approval window or a batch: each decision is its own tap."),
    h("div", { class: "actions" }, actions),
  );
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

/** After "Create and admit": the new organisation has no encryption key yet. Creating it is the
 * Vault wizard's own step (three taps: create, enrol this passkey, test); it can wait. */
export function orgKeyStep(org: { id: string; title: string; host: string }, createScope: ((scope: string, review: HTMLElement) => Promise<void>) | undefined, later: () => void): HTMLElement {
  const review = h("div", { role: "status", class: "wizard-step" });
  const error = (e: unknown) => h("p", { class: "error", role: "alert" }, vt((e as Error).message));
  return h(
    "article",
    { class: "card org-key-step", "data-id": "key-" + org.id, "data-org-key": org.id },
    h("h3", null, vt(`${org.title} is created and ${org.host} is admitted.`)),
    h("p", { class: "warn" }, h("bdi", null, vt(org.title)), " has no encryption key yet, so nothing can be stored in it. Your signed-in passkey creates it and becomes the first that can open its items; enable your other passkeys afterwards under Security."),
    h("p", { class: "hint muted" }, "You can also do this later under Security → Buckets."),
    h(
      "div",
      { class: "actions start" },
      h(
        "button",
        {
          class: "btn approve",
          type: "button",
          on: {
            click: (ev: Event) => {
              const b = ev.currentTarget as HTMLButtonElement;
              b.disabled = true;
              (createScope?.(org.id, review) ?? Promise.reject(Error("Create the key under Security → Buckets."))).catch((e: unknown) => {
                b.disabled = false;
                review.replaceChildren(error(e));
              });
            },
          },
        },
        "Create its key…",
      ),
      btn("Later", "", later),
    ),
    review,
  );
}
