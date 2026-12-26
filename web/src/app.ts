// The approval UI. Rendering only; the security-relevant logic lives in flows.ts,
// canonical.ts and webauthn.ts.
//
// Untrusted text (reason, requester fields, and for safety every server string) is shown
// through text nodes only, with invisible/bidi characters made visible (visibleText).

import { ApiError, createApi, type Api } from "./api";
import { FILTERS, actor, classify, detailUntrusted, groupByDay, matches, objectRef, rowKey, type Filter } from "./audit";
import { execFacts, shortId, sshUnbound, SSH_UNBOUND_WARNING, type Part } from "./canonical";
import { AQMAS_SELF_HELPER, execCard, execConfirmBlock, execSummary, standingChoices } from "./exec";
import { isHigh } from "./execspec";
import { ReadyTap, ready } from "./ready";
import { execTemplatesForm } from "./execTemplates";
import type { ExecTemplates } from "./types";
import { $, h, own, replace, type Child } from "./dom";
import { reasonField } from "./reason";
import {
  FlowError,
  LOGIN_OPTIONS_MAX_AGE_MS,
  PASSKEY_TARGET,
  authorizeAddPasskey,
  completeAction,
  completeLogin,
  completeRegistration,
  explainError,
  nicknameProblem,
  nothingChanged,
  afterFailure,
  type Fallback,
  prepareAction,
  prepareLogin,
  prepareRegistrationWithCode,
  targetForGrant,
  targetForPasskey,
  targetForPending,
  targetForStanding,
  type ActionChoice,
  type ActionTarget,
  type PreparedAction,
  type PreparedLogin,
  type PreparedRegistration,
} from "./flows";
import {
  STANDING_PRESETS,
  absoluteTime,
  ago,
  countdown,
  dayLabel,
  duration,
  eventTime,
  hours,
  isPlainName,
  kindLabel,
  shortDate,
  ttlChoices,
  newestFirst,
  visibleText as vt,
} from "./format";
import { CF_GUARDS, CF_RISKS, cfScope, paramPairs, parseScopeParams, riskLabel, sentenceCase, unusualParams, type CFScopeDesc } from "./cfscopes";
import { chevronIcon, cloudIcon, eventIcon, navIcon, passkeyIcon, syncIcon } from "./icons";
import type { AuditEntry, BastionDecision, GrantSummary, PasskeyChange, PasskeyInfo, PendingCloudflare, PendingItem, RegisterResult, StandingApproval, UIState } from "./types";
import { hostCard, type HostInfo } from './admin';
import { FleetPanel } from './fleet';
import { WorkloadsPanel } from './workloads';
import { TreePanel } from './tree';
import { SetupPage, setupSummary } from './setupPage';
import { VettingPage } from './vettingPage';
import type { SetupView } from './setup';
import { helpPage, type HelpConfig } from './help';
import { admissionButton, admissionProposal, admitOffer, joinAdmitPlan, policyForm, type Catalogue } from './catalogue';
import { bucketsPanel, sealBanner, serving, type SealView } from './sealPanel';
import { capabilityForm, createScope, howItOpens, testAfterRekey, testScope, type BrowserContext } from './capabilities';
import { BrowserKeys } from './browserKey';
import { approvalCard, reasonBox } from "./card";
import { browserPath, type BrowserOpener } from './buckets';
import { recoveryPanel } from './recoveryPanel';
import { opensList } from './approvals';
import {TabWindow,envOrdinary,multiPanel,windowAdmin} from './approvals';
import {envItems,type EnvState} from './envsets';
import { arrange, askedAt, type QueueItem } from './queue';
import { signItems } from './vaultPage';
import { githubItems } from './githubPage';
import { forgejoItems } from './forgejoPage';
import { linearItems } from './linearPage';
import { itemDeleteItems } from './itemDelete';
import { describeProposalCard } from './describePage';
import { descriptionsKey, setDescriptions } from './describe';
import { BastionPanel, bastionCard, bastionChoice, bastionSummary, decisionLines, queuedTaskCard, rootConfirmBlock, syncRootBanner } from './bastion';
import { ruleMaxSeconds, type VaultState } from './vault';
import { VaultView, type VaultViewHost } from './vaultView';
import type { VaultCF } from './vaultItems';
import { buildItems } from './vaultItems';
import { PAGES, navBar, pageTitle, parseRoute, updateNav, type PageId } from './nav';
import { readiness, readinessHeadline, readinessPanel } from './readiness';
import { SearchBox } from './search';
import { NotificationOffer, NotificationsPanel, closePendingNotifications, startServiceWorker } from './notifications';
import { Tray } from './tray';
import { sessionsCard } from './sessions';
import { configPinSummary, configReviewCard, type ConfigView } from './configReview';
import { targetProposalCard, webTargetsPanel, type OwnerTargets } from './targetProposals';
import { kindBusy, kindContext, kindItems, kindWaiting, loadKinds, type KindDeps } from './queueKinds';
import { autoApprovalList } from './autoApprovals';
import type { AutoApprovalView } from './autoapprovalplan';
import { orgKeyStep, orgRequestCard, orgRequestPlaceholder, orgRequestSettingsPanel, scopeStateOf, settingsDraft, type CardDraft, type OrgRequest, type ScopeDeps, type SettingsDraft, type SettingsView } from './orgRequests';

const route = () => parseRoute(location.hash);
function nav(label:string,hash:string,title:string) { const a=h('a',{title,'aria-label':title},label); a.href=hash; return a; }
/** A Cloudflare item on a card: the signed path (the slugs agents use; titles are not unique
 * across organisations) and the signed account from the scope binding, then the account's name
 * and the token's digest as context the broker adds, not signed. */
function cfItemFacts(f: Record<string, string | number> | undefined, item: string | undefined, cf?: PendingCloudflare): Child[] {
  const signedPath = f && f.org_slug !== undefined ? `${f.org_slug}/${f.service_slug}/${f.set_slug}` : "";
  const path = signedPath || item || "";
  const acct = f?.account_id !== undefined ? String(f.account_id) : (cf?.account_id ?? "");
  const ctx = (label: string, v: string) => fact(label, h("span", { class: "mono" }, vt(v)), " ", h("span", { class: "muted ctx" }, "(context, not signed)"));
  return [
    path ? fact("Item", h("bdi", { class: "mono cf-path" }, vt(path)), signedPath ? null : h("span", { class: "muted ctx" }, " (not signed)")) : null,
    signedPath && item && item !== signedPath ? h("p", { class: "warn" }, "The broker names another item (", h("bdi", { class: "mono" }, vt(item)), ") than the signed one.") : null,
    acct ? fact("Account", h("span", { class: "mono" }, vt(acct)), f?.account_id !== undefined ? null : h("span", { class: "muted ctx" }, " (not signed)")) : null,
    cf?.account_name ? fact("Account name", h("bdi", null, vt(cf.account_name)), " ", h("span", { class: "muted ctx" }, "(context, not signed)")) : null,
    cf?.token_digest ? ctx("Token digest", cf.token_digest) : null,
  ];
}
function scopeHeading(f?:Record<string,string|number>){return f?h('h3',null,...['org_title','service_title','set_title'].map((k,i)=>h('span',null,i?' › ':'',h('bdi',null,vt(String(f[k]??'?')))))):null;}
import { browserAuthenticator, type Authenticator } from "./webauthn";

const POLL_MS = 5000;
/** Login options are refreshed this often while the sign-in page is open, so a tap can call
 * navigator.credentials.get at once (Safari needs the call inside the tap, before any await). */
const LOGIN_REFRESH_MS = 45_000;
/** Lists don't re-render for this long after a touch, so cards don't move under a finger. */
const TOUCH_SETTLE_MS = 1500;
/** How long an ordinary result stays in the notice before it goes by itself (not while the
 * pointer is on it or focus is in it). Mutable for the tests only. */
export const noticeTiming = { ms: 8000 };
/** A list redrawn this soon after the owner's own decision keeps focus near the decided card,
 * whatever kind of focus it was (the refresh after a decision can wait for the next poll). */
const DECISION_FOCUS_MS = 3 * POLL_MS;

/** What had focus, remembered so focus can land somewhere sensible when that element is
 * redrawn or removed (a decided card leaves its list). `index` is the card's place among the
 * section's cards. */
type FocusMark = { el: HTMLElement; card?: string; index?: number; label: string; section?: string };

/** The cards of a section, in order (a card's own inner [data-id] elements are not cards). */
function cardsIn(sec: ParentNode): HTMLElement[] {
  return [...sec.querySelectorAll<HTMLElement>("[data-id]")].filter((x) => !x.parentElement?.closest("[data-id]"));
}

function focusMark(el: Element | null): FocusMark | null {
  if (!el || !(el instanceof HTMLElement) || el === document.body) return null;
  const card = el.closest<HTMLElement>("[data-id]");
  const sec = el.closest<HTMLElement>("section.section");
  const index = card && sec ? cardsIn(sec).indexOf(card) : -1;
  return { el, card: card?.dataset["id"], index: index >= 0 ? index : undefined, label: el.textContent ?? "", section: sec?.id || undefined };
}

/** Focus the owner moved with the keyboard (where the browser can tell). */
function keyboardFocus(el: Element | null): boolean {
  try {
    return !!el && el.matches(":focus-visible");
  } catch {
    return false;
  }
}

function usable(el: HTMLElement | null | undefined): el is HTMLElement {
  return !!el && el.isConnected && !el.closest("dialog:not([open]), [hidden]") && !(el as HTMLButtonElement).disabled;
}

/** Focus without scrolling: a redraw must never move the page under the owner. */
function focusOn(el: HTMLElement): void {
  if (!el.matches("button, a[href], input, select, textarea, [tabindex]")) el.setAttribute("tabindex", "-1");
  el.focus({ preventScroll: true });
}

/** Focus after a redraw or a closed sheet, never <body>: the same element if it is still
 * there; else, for a control on a card, the same button on that card redrawn or, when the
 * card is gone (decided), on the card that took its place, so a keyboard user works down the
 * queue; else the same button in the section; else the section's heading; else main.
 * Never a button that starts the passkey prompt in one press (a ready card's approval, an
 * open confirmation) on another card than the one focus was on: focus goes to that card
 * itself, so the next key press cannot sign a request the owner did not move to
 * (docs/decisions/261224-202421-01-click-bound-to-its-card.md). */
function refocus(root: ParentNode, m: FocusMark): void {
  if (usable(m.el)) return focusOn(m.el);
  const sec = m.section ? root.querySelector<HTMLElement>(`#${CSS.escape(m.section)}`) : null;
  const sameIn = (box: ParentNode, signing = false) => (m.label ? [...box.querySelectorAll<HTMLElement>("button, a[href]")].find((c) => c.textContent === m.label && usable(c) && (signing || !c.matches(".ready-tap, .confirm"))) : undefined);
  if (m.card) {
    const card = root.querySelector<HTMLElement>(`[data-id="${CSS.escape(m.card)}"]`);
    const cards = sec ? cardsIn(sec).filter((c) => usable(c)) : [];
    const next = usable(card) ? card : m.index !== undefined && cards.length ? cards[Math.min(m.index, cards.length - 1)] : undefined;
    if (next) return focusOn(sameIn(next, next === card) ?? next);
  } else if (sec) {
    // Not on a card (e.g. "Add a passkey" under the list).
    const same = sameIn(sec);
    if (same) return focusOn(same);
  }
  const heading = sec?.querySelector<HTMLElement>("h2");
  const to = usable(heading) ? heading : root.querySelector<HTMLElement>("main");
  if (to) focusOn(to);
}

/** Short reference shown on cards; the CLI prints the same so the owner can match them. */
export function refCode(id: string): string {
  return id.slice(-6).toUpperCase();
}

/** The access requests and the hosts asking to join, newest first: what the Approvals page
 * draws, and what renderSectionsIfDeferred compares with what it drew. */
/** The value of the chosen radio in a group (null: none, or no group). */
function picked(group: HTMLElement | null): string | undefined {
  return [...(group?.querySelectorAll<HTMLInputElement>("input") ?? [])].find((i) => i.checked)?.value;
}

/** The choices of an approval (how long, auto-approve the same request), as one group of
 * controls, and the choice they make now. The same controls are on a ready card and on the
 * sheet's confirmation (decision 261210-140000-01); the rules are those of the old first step. */
export function approveChoices(p: PendingItem, where: "card" | "sheet" = "card"): { el: HTMLElement | null; read: () => ActionChoice } {
  if (p.kind === "exec") {
    const choices = standingChoices(p);
    const set = choices.length > 1
      ? h(
          "fieldset",
          { class: "chips" },
          h("legend", null, "Don't ask again for exactly this command (", h("bdi", null, vt(p.requesting_host)), ", same address)"),
          choices.map((s) => h("label", { class: "chip" }, h("input", { type: "radio", name: `${where}-standing-${p.id}`, value: String(s), checked: s === 0 }), h("span", null, s === 0 ? "No" : `for ${duration(s)}`))),
        )
      : null;
    return {
      el: set ? h("div", { class: "approve-choices" }, set) : null,
      read: () => ({ action: "approve", ttl_seconds: 60, standing_seconds: Number(picked(set) ?? 0) }),
    };
  }
  const cf = p.kind === "cloudflare" ? p.cloudflare : undefined;
  const cfDesc = cf ? cfScope(cf.scope) : undefined;
  // Never offer more than the card's ttl_max, nor (Cloudflare) the scope's built-in maximum.
  const maxTTL = cfDesc && !p.scoped_facts ? Math.min(p.ttl_max > 0 ? p.ttl_max : cfDesc.maxTTL, cfDesc.maxTTL) : p.ttl_max;
  const { options, def } = ttlChoices(p.ttl_requested, maxTTL);
  // The card's and the sheet's groups have their own names: radios of one name are one group
  // across the page, and a sheet opened for this request must not uncheck the card's choice.
  const name = (k: string) => `${where}-${k}-${p.id}`;
  const ttlSet = h(
    "fieldset",
    { class: "chips" },
    h("legend", null, "How long"),
    options.map((t) =>
      h("label", { class: "chip" }, h("input", { type: "radio", name: name("ttl"), value: String(t), checked: t === def }), h("span", null, duration(t), t === p.ttl_requested ? h("small", null, " requested") : null)),
    ),
  );
  // SSH: aqmasd refuses standing approvals for high-risk requests (high_risk target, root,
  // > 4 h). Cloudflare: only when the server allows it for this scope AND this page's own
  // table does, and only in proxy mode (never cf.admin, never a token).
  const offerStanding = (p.scoped_facts ? Boolean(p.scoped_facts.offers_standing) : true) && (cf ? cf.standing_allowed === true && cf.mode === "proxy" && cfDesc?.standing === true : p.risk !== "high");
  const standLegend: Child[] = cf
    ? ["Also auto-approve the same Cloudflare request (", h("bdi", null, vt(p.requesting_host)), ", ", h("bdi", null, vt(cf.scope)), cf.scope_params ? [" ", h("bdi", null, vt(cf.scope_params))] : null, ")"]
    : ["Also auto-approve the same request (", h("bdi", null, vt(p.requesting_host)), " to ", h("bdi", null, vt(p.ssh?.login_user ?? "?")), "@", h("bdi", null, vt(p.ssh?.target_host ?? "?")), ")"];
  const standSet = !offerStanding
    ? null
    : h(
        "fieldset",
        { class: "chips" },
        h("legend", null, standLegend),
        [...new Set([...STANDING_PRESETS, p.max_standing_hours ?? 8])].filter((n) => n <= (p.max_standing_hours ?? 8)).sort((a, b) => a - b).map((n) =>
          h("label", { class: "chip" }, h("input", { type: "radio", name: name("standing"), value: String(n), checked: n === 0 }), h("span", null, n === 0 ? "No" : `for ${hours(n)}`)),
        ),
      );
  if (p.scoped_facts?.offers_indefinite) ttlSet.append(h("label", null, h("input", { type: "radio", name: name("ttl"), value: "-1" }), " Indefinite — until revoked"));
  const standard = Number(p.scoped_facts?.standing_default ?? 0);
  if (standard > 0 && standard <= (p.max_standing_hours ?? 0) * 3600) standSet?.append(h("label", null, h("input", { type: "radio", name: name("standing"), value: "default" }), ` Policy default: ${duration(standard)}`));
  if (p.scoped_facts?.offers_standing_indefinite) standSet?.append(h("label", null, h("input", { type: "radio", name: name("standing"), value: "-1" }), " Indefinite standing — until revoked"));
  return {
    el: h("div", { class: "approve-choices" }, ttlSet, standSet),
    read: () => {
      const ttl = Number(picked(ttlSet) ?? def);
      const selected = picked(standSet);
      const standing = selected === "default" ? 0 : Number(selected ?? 0);
      return { action: "approve", ttl_seconds: Math.max(0, ttl), standing_hours: Math.max(0, standing), standing_seconds: selected === "default" ? standard : 0, indefinite: ttl === -1, standing_indefinite: standing === -1 };
    },
  };
}

/** Whether a request is approved straight from its card, with its text prepared beforehand
 * (decision 261210-140000-01). Ordinary SSH, Cloudflare and command requests are; anything high
 * risk, break-glass, root, on the bastion or a setup task keeps the sheet's "check, then
 * confirm", as the batch keeps them out too. */
export function oneClick(p: PendingItem): boolean {
  if (p.risk === "high") return false;
  if (p.kind === "ssh") return !!p.ssh && p.ssh.login_user !== "root" && !sshUnbound({ kind: p.kind, cert_profile: p.scoped_facts?.cert_profile });
  if (p.kind === "cloudflare") {
    const cf = p.cloudflare;
    // A real API token leaves aqmas: its own confirmation.
    if (!cf || cf.scope === "cf.admin" || cf.mode !== "proxy") return false;
    const v = cfView(cf.scope, cf.scope_params, cf.mode);
    const risk = v.scope?.risk ?? cfRisk(cf.risk);
    return !v.problem && risk !== "high" && risk !== "admin";
  }
  if (p.kind === "exec") {
    const x = p.exec;
    return !!x && !x.analysis_refused && x.tier === "ordinary" && x.login_user !== "root" && !x.stdin && !isHigh(x.exec_flags ?? []) && x.exec_helper !== AQMAS_SELF_HELPER;
  }
  return false;
}

/** A card on the Approvals page in the middle of something, by kind: a passkey step or a
 * confirm open, a form being typed in, a queued task being approved. Such a card is left as it
 * is while its request is listed; the other cards are drawn around it. */
const BUSY: Record<string, string> = {
  request: ".queued-run.busy, .is-tapping, details.ready-signed[open], [data-chosen]",
  signing: ".vault-confirm, .is-tapping, details.ready-signed[open], [data-chosen]",
  github: ".vault-confirm, .is-tapping, details.ready-signed[open], [data-chosen]",
  forgejo: ".vault-confirm, .is-tapping, details.ready-signed[open], [data-chosen]",
  linear: ".vault-confirm, .is-tapping, details.ready-signed[open], [data-chosen]",
  itemdelete: ".vault-confirm, .is-tapping",
  env: "[role=status] button, .is-tapping, details.ready-signed[open], [data-chosen]",
  describe: ".vault-confirm, .describe-edit, .is-tapping, details.ready-signed[open], [data-chosen]",
  orgreq: "button.confirm, .vault-confirm, input:focus, .remember-offer",
  // A preview open (its actions) or being read; an error left alone does not hold the card.
  target: ".target-review > .actions, .target-review > p.muted",
};

/** A card of a list drawn card by card: `key` is what it is drawn from. */
interface KeyedCard {
  id: string;
  key: string;
  build: () => HTMLElement;
  busy?: string;
}

/** Marks a card with its kind on the Approvals page (the busy checks look for it). */
function withQueue(el: HTMLElement, q: string): HTMLElement {
  el.setAttribute("data-queue", q);
  return el;
}

function queueLists(s: UIState): { requests: PendingItem[]; enrolls: PendingItem[] } {
  const all = s.pending ?? [];
  return { requests: all.filter((p) => p.kind !== "enrollment").sort(newestFirst), enrolls: all.filter((p) => p.kind === "enrollment").sort(newestFirst) };
}

export class App {
  readonly api: Api;
  readonly auth: Authenticator;
  private root: HTMLElement;
  private state: UIState | null = null;
  private lastOk = 0;
  private offline = false;
  private view: "loading" | "signin" | "main" = "loading";
  private pollTimer: number | undefined;
  private refreshing = false;
  private page: PageId = route().page;
  private seal?: SealView;
  private tab=new TabWindow();
  private envState?:EnvState;
  /** descriptionsKey of the descriptions the cards were last drawn with. */
  private describedKey = "";
  /** Sections to draw once more (their cards show descriptions) when they are next not busy. */
  private redrawWanted = new Set<string>();
  /** Credential sets (docs/API.md "Vault"): undefined when this server has none. */
  private vaultState?: VaultState;
  /** Cloudflare items and the personal item, for the Vault's list and search (when there are any). */
  private vaultCF: VaultCF = {};
  private vaultView?: VaultView;
  private vaultHost(): VaultViewHost {
    return {
      api: this.api,
      auth: this.auth,
      changed: () => this.changed(),
      propose: (t, c) => this.sheet.openCatalogue(t, c),
      createScope: (scope, review) => createScope(this.api, this.auth, this.seal!, this.state?.passkeys ?? [], scope, review, () => this.changed(), this.browser),
      readinessNote: () => this.readinessNote(),
      ruleMax: () => ruleMaxSeconds(this.vaultState),
    };
  }
  private tray?: Tray;
  private search = new SearchBox(() => ({
    items: buildItems(this.vaultState, this.catalogue, this.seal, this.vaultCF),
    hosts: this.hosts,
    passkeys: this.state?.passkeys ?? [],
    pending: this.state?.pending ?? [],
    signing: (this.vaultState?.requests ?? []).filter((r) => r.status === "pending"),
    releases: (this.envState?.releases ?? []).filter((r) => r.status === "pending"),
    proposals: this.envState?.proposals ?? [],
    orgRequests: this.orgRequests,
    github: (this.vaultState?.github ?? []).filter((r) => r.status === "pending"),
    forgejo: [...(this.vaultState?.forgejo ?? []).filter((r) => r.status === "pending"), ...(this.vaultState?.forgejo_issues ?? []).filter((r) => r.status === "pending")],
    linear: (this.vaultState?.linear ?? []).filter((r) => r.status === "pending"),
    canAdd: !!this.vaultState,
    toEnable: readiness(this.seal)?.fixable.length ?? 0,
  }), () => void this.loadDirectory());
  /** Which page hosts and the catalogue were last loaded for ("" = never). */
  private directoryAt = 0;
  private hosts: HostInfo[]=[];
  /** Admin: a one-line summary of Settings → Setup (null = this server has none). */
  private setupView?: SetupView | null;
  /** The Setup page polls and redraws by itself while it is open. */
  private setupPage?: SetupPage;
  /** Settings → Shadow votes: loads and polls by itself while it is open. */
  private vettingPage?: VettingPage;
  /** Settings → Bastion access: polls and redraws by itself while Admin is open. */
  private bastionPanel?: BastionPanel;
  /** Settings → Notifications: reloads and redraws by itself after each action. */
  private notifyPanel?: NotificationsPanel;
  /** Hosts → aqmas on each host: loads and redraws by itself while Hosts is open. */
  private fleetPanel?: FleetPanel;
  /** Hosts → Workloads: launchers, resources and workload grants (docs/WORKLOADS.md). */
  private workloadsPanel?: WorkloadsPanel;
  /** Hosts → agents reading and changing aqmas (docs/TREE.md). */
  private treePanel?: TreePanel;
  private catalogue?: Catalogue|null;
  /** Organisation requests waiting for the owner (docs/API.md "Organisation requests"). */
  private orgRequests: OrgRequest[] = [];
  /** SSH targets hosts propose, and those added on the page (GET /api/ui/targets). */
  private targetsView?: OwnerTargets;
  /** The views of the Approvals page's external kinds (queueKinds.ts), by kind. */
  private kindViews = new Map<string, unknown>();
  /** Automatic approvals of policies and their time limits (undefined: this broker has none). */
  private autoView?: AutoApprovalView;
  /** Their broker-wide settings (undefined: this broker has none). */
  private orgReqSettings?: SettingsView;
  /** What the owner typed on "Create and admit" cards, by request ID, kept across redraws. */
  private orgReqDrafts = new Map<string, CardDraft>();
  /** What the owner changed in the settings panel (and whether it is open), across redraws. */
  private orgSettingsDraft?: SettingsDraft;
  /** Organisations made by "Create and admit" on this page whose key step is still offered. */
  private newOrgs: { id: string; title: string; host: string; auto: boolean }[] = [];
  /** Settings → Configuration changed: the waiting review (loaded on Settings). */
  private configView?: ConfigView | null;
  /** Settings: every organisation's command templates (null = this broker has none). */
  private execTemplates?: ExecTemplates[]|null;
  private migration?:{id:string;plan:string;recovery_sha256:string}|null;
  private help?: HelpConfig;
  private rendered = new Map<string, string>();
  private login: PreparedLogin | null = null;
  private loginTimer: number | undefined;
  private sheet: Sheet;
  /** Results of confirmed actions (docs/decisions/261130-233338-01-no-confirm-modal.md and
   * 261130-235146-01-notice-review-fixes.md). Two regions, both always in the page so what is put
   * in them is announced, each announcing once: ordinary results (polite, one at a time, go
   * by themselves) and warnings (assertive, each kept until dismissed; an ordinary result
   * never replaces one). */
  private okNotice = h("div", { id: "notice", class: "notice-slot", role: "status", "aria-live": "polite", "aria-atomic": "true" });
  private warnNotice = h("div", { id: "notice-warn", class: "notice-slot", "aria-live": "assertive", "aria-atomic": "false", "aria-relevant": "additions" });
  private notices = h("div", { class: "notices" }, this.warnNotice, this.okNotice);
  private okTimer: number | undefined;
  /** Bumped for every ordinary result: an older result's timer never clears a newer one. */
  private okSeq = 0;
  private okHeld = { hover: false, focus: false };
  /** When the owner's last decision went through (focus follows the decided card). */
  private decidedAt = 0;
  private focusId: string | null = null;
  private pointerDown = false;
  private lastTouch = 0;
  /** Activity filter and which rows are expanded (kept across re-renders). */
  private filter: Filter = "all";
  private expanded = new Set<string>();
  private evSeq = 0;
  /** The Approvals page's lists as drawn, card by card: element and key by card id. */
  private keyed = new Map<string, Map<string, { el: HTMLElement; key: string }>>();
  /** Cards that were busy when descriptions changed: drawn again once free. */
  private staleCards = new Map<string, Set<string>>();
  /** Draw the Approvals page's lists now, even right after a touch (see `later`). */
  private drawNow = false;
  /** The last draw of the Approvals page came during a touch: tick draws again after it. */
  private touchDeferred = false;

  /** This profile's browser key (docs/BUCKETS.md §13): read at every refresh, so a key lost
   * to cleared site data or storage eviction shows as "not remembered" at once. */
  private browser: BrowserContext;

  constructor(root: HTMLElement, api: Api = createApi(), auth: Authenticator = browserAuthenticator(), keys: BrowserKeys = new BrowserKeys()) {
    this.root = root;
    this.api = api;
    this.auth = auth;
    this.browser = { keys };
    // Every tap in the app can take the remembered-browser path through these two.
    browserPath.keys = keys;
    browserPath.release = (body) => this.api.sealPost!('browser/release', body);
    this.sheet = new Sheet(this);
    this.focusId = route().focus ?? null;
    // An ordinary result does not go while the owner is reading it (pointer on it, focus in it).
    const hold = (k: "hover" | "focus", on: boolean) => {
      this.okHeld[k] = on;
      if (on) window.clearTimeout(this.okTimer);
      else if (!this.okHeld.hover && !this.okHeld.focus && this.okNotice.firstChild) this.armOk(this.okSeq);
    };
    this.okNotice.addEventListener("mouseenter", () => hold("hover", true));
    this.okNotice.addEventListener("mouseleave", () => hold("hover", false));
    this.okNotice.addEventListener("focusin", () => hold("focus", true));
    this.okNotice.addEventListener("focusout", (e) => {
      if (!this.okNotice.contains(e.relatedTarget as Node | null)) hold("focus", false);
    });
  }

  start(): void {
    window.addEventListener('pagehide',()=>{this.tab.end();this.vaultView?.clearSecrets();});this.search.bindKeys();window.addEventListener('pageshow',ev=>{if(ev.persisted){this.tab.forget();location.reload()}});
    window.addEventListener('hashchange',()=>{
      this.sheet.close(true); this.focusId=route().focus ?? null;
      if(this.view!=='main') return;
      // Moving inside the Vault (another item, Add item) redraws at once from what is loaded.
      if(route().page===this.page&&this.page==='vault') this.renderSections();
      void this.refresh();
    });
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState !== "visible") return;
      if (this.view === "main") void this.refresh();
      if (this.view === "signin") this.prefetchLogin();
    });
    const down = () => {
      this.pointerDown = true;
      this.lastTouch = Date.now();
    };
    const up = () => {
      this.pointerDown = false;
      this.lastTouch = Date.now();
    };
    this.root.addEventListener("pointerdown", down, { passive: true });
    this.root.addEventListener("touchstart", down, { passive: true });
    for (const ev of ["pointerup", "pointercancel", "touchend", "touchcancel"]) window.addEventListener(ev, up, { passive: true });
    window.setInterval(() => this.tick(), 1000);
    // Web Push: the service worker only shows pushes and follows clicks; no prompt here.
    startServiceWorker();
    void this.refresh();
  }

  // ---- data ----

  async refresh(): Promise<void> {
    if (this.refreshing) return;
    this.refreshing = true;
    const requested=route().page;
    try {
      const s = await this.api.state();
      this.seal=s.seal_enabled?await this.api.sealStatus!():undefined;
      this.browser.local=await this.browser.keys.current();
      this.envState=serving(this.seal)?await this.api.envState!():undefined;
      this.vaultState=serving(this.seal)&&s.catalogue_enabled&&this.api.vaultState?await this.api.vaultState().catch((e)=>{if(e instanceof ApiError&&e.status===404)return undefined;throw e;}):undefined;
      // Item descriptions are drawn on every card about an item (unsigned context): when one
      // changed, those cards are drawn again once.
      {const k=descriptionsKey(this.vaultState?.descriptions);setDescriptions(this.vaultState?.descriptions);if(k!==this.describedKey){this.describedKey=k;for(const n of ['pending','decided'])this.redrawWanted.add(n);}}
      // Organisation requests (404: a broker without them, or before the switch to organisations).
      const orq=s.catalogue_enabled&&this.api.orgRequests?await this.api.orgRequests().catch((e)=>{if(e instanceof ApiError&&e.status===404)return undefined;throw e;}):undefined;
      this.orgRequests=orq?.requests??[];this.orgReqSettings=orq?.settings;
      // SSH target proposals (404: a broker before them).
      this.targetsView=s.catalogue_enabled&&this.api.targets?await this.api.targets().catch((e)=>{if(e instanceof ApiError&&e.status===404)return undefined;throw e;}):undefined;
      // Kinds with a route of their own (workloads, ...): on Approvals like any other request.
      this.kindViews=await loadKinds(this.api,s);
      // Automatic approvals of policies (404: a broker before their time limits).
      this.autoView=requested==='approvals'&&s.catalogue_enabled&&this.api.autoApprovals?await this.api.autoApprovals().catch((e)=>{if(e instanceof ApiError&&e.status===404)return undefined;throw e;}):this.autoView;
      if(this.tab.id()&&!this.seal?.active_windows?.some(w=>w.id===this.tab.id()))this.tab.forget();
      this.migration=s.migration;
      if(requested==='vault') this.vaultCF=await this.loadVaultCF();
      if(requested==='hosts') this.hosts=await this.api.hosts();
      if(requested==='settings') this.configView=s.catalogue_enabled&&this.api.configReview?await this.api.configReview().catch(()=>null):null;
      if(requested==='settings') this.setupView=this.api.setupGet?await this.api.setupGet<SetupView>('').catch(()=>null):null;
      if(requested==='vault'||requested==='hosts'||requested==='settings'||requested==='approvals'&&(this.orgRequests.length>0||this.newOrgs.length>0))this.catalogue=s.catalogue_enabled?await this.api.catalogue?.():null;
      if(requested==='settings')this.execTemplates=s.catalogue_enabled&&this.api.execTemplates?await this.api.execTemplates().catch(()=>null):null;
      if(requested==='help') this.help=await this.api.help();
      if(requested!==route().page) return;
      this.state = normalise(s);
      this.lastOk = Date.now();
      this.offline = false;
      if (this.view !== "main" || this.page!==requested) this.showMain();
      else this.renderSections();
    } catch (e) {
      if (e instanceof ApiError && e.code === "unauthenticated") {
        this.sheet.close(true);
        if (this.view !== "signin") this.showSignin();
      } else if (this.view === "main") {
        this.offline = true;
        this.updateStatus(e);
      } else {
        this.showFatal(e);
      }
    } finally {
      this.refreshing = false;
      // A page torn down mid-refresh (tests restore the globals) has no location left.
      if (typeof location !== "undefined" && requested !== route().page) void this.refresh();
    }
  }

  /** What the Vault shows of Cloudflare: the items' view while there are items, the personal
   * item's while its bucket exists. Either is left out on an error (an older broker). */
  private async loadVaultCF(): Promise<VaultCF> {
    const items = this.vaultState?.sets.some((s) => s.kind === "cloudflare-proxy") && this.api.cloudflareItems ? await this.api.cloudflareItems().catch(() => undefined) : undefined;
    const personal = this.seal?.buckets?.some((b) => b.kind === "cf-proxy") && this.api.cloudflare ? await this.api.cloudflare().catch(() => undefined) : undefined;
    return { items, personal };
  }

  /** Whether this broker seals its store (organisations then have encryption keys). */
  sealed(): boolean {
    return !!this.seal;
  }

  /** True once organisations are in use: a host then needs an admission to ask for anything. */
  organised(): boolean {
    return this.state?.catalogue_enabled === true;
  }

  /** The catalogue as it is now (null before the switch to organisations). */
  async freshCatalogue(): Promise<Catalogue | null> {
    const cat = this.organised() ? ((await this.api.catalogue?.()) ?? null) : null;
    this.catalogue = cat;
    return cat;
  }

  /** Hosts and the catalogue for the global search, whatever page is open (at most every 30 s). */
  private async loadDirectory(): Promise<void> {
    if (!this.state || Date.now() - this.directoryAt < 30_000) return;
    this.directoryAt = Date.now();
    try {
      const [hosts, cat] = await Promise.all([this.api.hosts(), this.state.catalogue_enabled ? this.api.catalogue?.() : null]);
      this.hosts = hosts;
      this.catalogue = cat;
      this.search.refresh();
    } catch {
      this.directoryAt = 0; // the search still has the vault items, passkeys and pages
    }
  }

  private schedulePoll(): void {
    if (this.pollTimer !== undefined) return;
    this.pollTimer = window.setInterval(() => {
      if (document.visibilityState === "visible" && this.view === "main") void this.refresh();
    }, POLL_MS);
  }

  /** Called by the sheet after an action was attempted. */
  changed(): void {
    void this.refresh();
  }

  /** Says what a confirmed action did, without asking for a click. An ordinary result replaces
   * the previous ordinary result and goes by itself after a few seconds (the lists show it
   * too). A warning is added next to the others and stays until its Dismiss; nothing waits on
   * it. */
  notify(content: Child[], tone: "ok" | "warn" = "ok"): void {
    const body = h("div", { class: `notice-body notice-${tone === "warn" ? "warning" : "ok"}`, "data-tone": tone }, content);
    // The region announces it once: nothing inside is a live region of its own.
    for (const el of body.querySelectorAll("[role=alert], [role=status], [aria-live]")) {
      el.removeAttribute("role");
      el.removeAttribute("aria-live");
    }
    if (tone === "warn") {
      body.append(h("button", { class: "btn small", type: "button", on: { click: () => this.dismiss(body) } }, "Dismiss"));
      this.warnNotice.append(body);
      return;
    }
    replace(this.okNotice, body);
    this.armOk(++this.okSeq);
  }

  private armOk(seq: number): void {
    window.clearTimeout(this.okTimer);
    if (this.okHeld.hover || this.okHeld.focus) return;
    this.okTimer = window.setTimeout(() => {
      if (seq === this.okSeq) replace(this.okNotice);
    }, noticeTiming.ms);
  }

  /** A warning goes only when the owner dismisses it; focus then goes to the page's main
   * region (not <body>). */
  private dismiss(body: HTMLElement): void {
    const had = body.contains(document.activeElement);
    body.remove();
    const main = this.root.querySelector<HTMLElement>("main");
    if (had && main) focusOn(main);
  }

  /** Focus for the sheet once it has closed, when what opened it is gone. */
  refocus(m: FocusMark): void {
    if (this.view === "main") refocus(this.root, m);
  }

  /** The owner's own decision went through: the next redraw of the list it was on keeps focus
   * near the decided card even if that focus was not keyboard focus. `id`: what was decided;
   * its card is marked, so the list tells its leaving from a change that came by itself. */
  decided(id?: string): void {
    this.decidedAt = Date.now();
    if (id) for (const el of this.root.querySelectorAll(`[data-id="${CSS.escape(id)}"]`)) el.setAttribute("data-decided", "");
  }

  /** Is this object still live on the server, as of the last poll? undefined = can't tell. */
  stillLive(t: ActionTarget): boolean | undefined {
    const s = this.state;
    if (!s) return undefined;
    switch (t.object) {
      case 'host':return this.hosts.some(h=>h.id===t.id && !h.revoked_at);
      case "request":
      case "enrollment":
        return (s.pending ?? []).some((p) => p.id === t.id);
      case "standing":
        return (s.standing ?? []).some((a) => a.id === t.id);
      case "grant":
        return s.grants === undefined ? undefined : (s.grants ?? []).some((g) => g.id === t.id && g.status === "approved");
      case "passkey":
        return t.id === "new" || s.passkeys === undefined ? undefined : (s.passkeys ?? []).some((p) => p.id === t.id);
      default:
        return undefined;
    }
  }

  // ---- views ----

  private showFatal(e: unknown): void {
    this.view = "loading";
    replace(
      this.root,
      h(
        "main",
        { class: "signin" },
        h("h1", { class: "brand" }, "aqmas"),
        h("p", { class: "error", role: "alert" }, vt(explainError(e))),
        h("button", { class: "btn primary big", type: "button", on: { click: () => void this.refresh() } }, "Try again"),
        route().page === "setup" ? h("p", { class: "muted", role: "status" }, "The broker may be restarting. This page keeps trying by itself.") : null,
      ),
    );
    // Setup tasks restart the broker: a reload in that window must not end on a dead page.
    if (route().page === "setup") window.setTimeout(() => { if (this.view === "loading") void this.refresh(); }, 2000);
  }

  private loginStatus: HTMLElement | null = null;
  private loginDetails: HTMLDetailsElement | null = null;
  private signBtn: HTMLButtonElement | null = null;

  /** Fetch login options ahead of the tap (and keep them fresh). */
  private prefetchLogin(): void {
    if (this.view !== "signin") return;
    prepareLogin(this.api).then(
      (p) => {
        this.login = p;
        if (this.signBtn) this.signBtn.disabled = false;
      },
      (e) => {
        this.login = null;
        if (!this.loginStatus) return;
        if (e instanceof ApiError && e.code === "conflict") {
          if (this.loginDetails) this.loginDetails.open = true;
          this.loginStatus.textContent = "No passkey is registered yet. Register this device with the enroll code.";
        } else {
          this.loginStatus.textContent = vt(explainError(e));
        }
      },
    );
  }

  isCurrentPasskey(id: string): boolean {
    return (this.state?.passkeys ?? []).some((p) => p.id === id && p.current);
  }

  /** The session ended because its passkey was removed: back to sign-in with a message. */
  signedOut(message: string): void {
    this.sheet.close(true);
    this.showSignin(message);
  }

  /** Settings → Sessions ended every session, this one too: back to sign-in, saying so. */
  private signedOutEverywhere(ended?: number): void {
    this.sheet.close(true);
    this.vaultView?.clearSecrets();
    this.vaultView = undefined;
    this.tab.forget();
    this.showSignin(undefined, ended === undefined ? "Signed out everywhere." : `Signed out everywhere: ${ended} session${ended === 1 ? "" : "s"} ended.`);
  }

  /** Header button: ends this session on the server (its windows close, held values drop) and
   * shows the sign-in page. A failure says so and leaves the session as it is. */
  private signOutButton(): HTMLButtonElement {
    const b = h("button", { class: "signout", type: "button", title: "Sign out of aqmas in this browser", "aria-label": "Sign out" }, navIcon("signout"), h("span", { class: "signout-label" }, "Sign out")) as HTMLButtonElement;
    b.addEventListener("click", async () => {
      b.disabled = true;
      try {
        await this.api.logout();
      } catch (e) {
        if (!(e instanceof ApiError && e.code === "unauthenticated")) {
          b.disabled = false;
          const el = this.root.querySelector("#status");
          if (el) {
            el.textContent = `Could not sign out (${vt(explainError(e))}). You are still signed in.`;
            el.classList.add("bad");
            el.setAttribute("role", "alert");
          }
          return;
        }
      }
      this.sheet.close(true);
      this.vaultView?.clearSecrets();
      this.vaultView = undefined;
      this.tab.forget();
      this.showSignin(undefined, "Signed out. Your approval windows are closed.");
    });
    return b;
  }

  private showSignin(message?: string, note?: string): void {
    // An ordinary result is not carried over a sign-in; warnings are (shown again after it).
    window.clearTimeout(this.okTimer);
    replace(this.okNotice);
    this.tab.end();
    this.setupPage?.stop();
    this.setupPage = undefined;
    this.vettingPage?.stop();
    this.vettingPage = undefined;
    this.bastionPanel?.stop();
    this.bastionPanel = undefined;
    this.fleetPanel?.stop();
    this.fleetPanel = undefined;
    this.workloadsPanel?.stop();
    this.workloadsPanel = undefined;
    this.treePanel?.stop();
    this.treePanel = undefined;
    this.view = "signin";
    this.state = null;
    this.login = null;
    this.rendered.clear();
    document.title = "aqmas";
    const status = h("p", { class: "error", role: "alert", "aria-live": "assertive" }, message ? vt(message) : "");
    const signBtn = h("button", { class: "btn primary big", type: "button" }, "Sign in with passkey");
    const regDetails = h("details", { class: "first-run" });
    const regBody = h("div", { class: "first-run-body" });
    this.loginStatus = status;
    this.loginDetails = regDetails;
    this.signBtn = signBtn;
    replace(
      this.root,
      h(
        "main",
        { class: "signin" },
        h("h1", { class: "brand" }, "aqmas"),
        h("p", { class: "lede" }, "Approve and refuse access requests from your fleet."),
        signBtn,
        note ? h("p", { class: "muted signin-note", role: "status" }, note) : null,
        status,
        regDetails,
      ),
    );
    regDetails.append(h("summary", null, "First time on this device?"), regBody);
    this.renderRegisterStart(regBody, status);

    this.prefetchLogin();
    if (this.loginTimer === undefined) {
      this.loginTimer = window.setInterval(() => {
        if (this.view === "signin" && document.visibilityState === "visible") this.prefetchLogin();
      }, LOGIN_REFRESH_MS);
    }

    signBtn.addEventListener("click", () => {
      status.textContent = "";
      const p = this.login;
      this.login = null;
      if (!p || Date.now() - p.fetchedAt > LOGIN_OPTIONS_MAX_AGE_MS) {
        // Never await a fetch inside the tap: get fresh options and ask for another tap.
        signBtn.disabled = true;
        status.textContent = "Getting ready… tap again in a moment.";
        this.prefetchLogin();
        return;
      }
      signBtn.disabled = true;
      // completeLogin calls navigator.credentials.get synchronously from here.
      completeLogin(this.api, this.auth, p)
        .then(() => this.refresh())
        .catch((e) => {
          status.textContent = vt(explainError(e));
          this.prefetchLogin();
        });
    });
  }

  private renderRegisterStart(body: HTMLElement, status: HTMLElement): void {
    const input = h("input", {
      id: "enroll-code",
      type: "text",
      autocomplete: "one-time-code",
      inputmode: "text",
      spellcheck: "false",
      enterkeyhint: "go",
    });
    const go = h("button", { class: "btn", type: "button" }, "Continue");
    replace(
      body,
      h("p", null, "Register this device's passkey with a one-time code. On the aqmasd host, as root or the aqmas user, run:"),
      h("pre", { class: "cmd" }, "aqmasd passkey-enroll-code"),
      h("label", { for: "enroll-code" }, "Enroll code"),
      input,
      go,
    );
    const submit = async () => {
      if (go.disabled) return;
      status.textContent = "";
      go.disabled = true;
      try {
        const reg = await prepareRegistrationWithCode(this.api, input.value);
        this.renderRegisterCreate(body, status, reg);
      } catch (e) {
        status.textContent = vt(explainError(e));
      } finally {
        go.disabled = false;
      }
    };
    go.addEventListener("click", () => void submit());
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") void submit();
    });
  }

  private renderRegisterCreate(body: HTMLElement, status: HTMLElement, reg: PreparedRegistration): void {
    const create = h("button", { class: "btn primary big", type: "button" }, "Create passkey");
    replace(body, h("p", null, "Code accepted. Create the passkey on this device (Face ID, fingerprint or security key)."), create);
    create.addEventListener("click", () => {
      status.textContent = "";
      create.disabled = true;
      completeRegistration(this.api, this.auth, reg).then(
        () => this.showSignin("Passkey registered. Sign in with it now."),
        (e) => {
          status.textContent = vt(explainError(e));
          this.renderRegisterStart(body, status);
        },
      );
    });
  }

  private showMain(): void {
    this.page=route().page;
    this.view = "main";
    this.rendered.clear();
    this.keyed.clear();
    this.staleCards.clear();
    this.loginStatus = this.signBtn = this.loginDetails = null;
    this.setupPage?.stop();
    this.setupPage = undefined;
    this.vettingPage?.stop();
    this.vettingPage = undefined;
    this.bastionPanel?.stop();
    this.bastionPanel = undefined;
    this.notifyPanel = undefined;
    this.fleetPanel?.stop();
    this.fleetPanel = undefined;
    this.workloadsPanel?.stop();
    this.workloadsPanel = undefined;
    this.treePanel?.stop();
    this.treePanel = undefined;
    const filters = h(
      "div",
      { class: "filters", role: "group", "aria-label": "Show activity" },
      FILTERS.map((f) =>
        h(
          "button",
          {
            class: "filter",
            type: "button",
            "data-filter": f.id,
            "aria-pressed": String(f.id === this.filter),
            on: { click: () => this.setFilter(f.id) },
          },
          f.label,
        ),
      ),
    );
    const def = PAGES[this.page];
    // The header is rebuilt with the page: a keyboard user who followed a tab stays on the tabs.
    const fromTab = !!(document.activeElement as HTMLElement | null)?.closest?.(".tabs");
    this.tray ??= new Tray(this.api, this.auth, () => this.changed());
    let main: HTMLElement;
    switch (this.page) {
      case "approvals":
        main = h(
          "main",
          { class: "sections" },
          h("div", { class: "col col-queue" }, section("pending", "Waiting for you"), this.notifyOffer().el, section("decided", "Approved")),
          h("div", { class: "col col-access" }, section("grants", "Active access", "tiles"), section("standing", "Auto-approvals", "tiles"), section("auto", "Automatic approvals", "tiles")),
        );
        break;
      case "activity":
        main = h("main", { class: "subpage wide" }, section("recent", "Activity", "", filters));
        break;
      case "setup":
        main = h("main",{class:'subpage'},h('p',{class:'crumb'},nav('‹ Settings','#/settings','Back to Settings')),h('h2',null,'Setup'),h('p',{class:'muted'},'Each step is one passkey approval. A small root program on this machine checks your signature itself and does the work.'),h('div',{id:'setup-root',class:'setup'}),this.api.vettingGet?h('p',{class:'muted','data-setup':'vetting-link'},'LLM vetting (shadow votes) is set up, changed and removed under ',nav('Settings → Shadow votes','#/vetting','Shadow votes'),', with the same runner and passkey approvals.'):null);
        break;
      case "vetting":
        main = h("main",{class:'subpage vet-page'},h('p',{class:'crumb'},nav('‹ Settings','#/settings','Back to Settings')),h('h2',null,'Shadow votes'),h('div',{id:'vetting-root',class:'vet'}));
        break;
      default:
        main = h("main", { class: `subpage${this.page === "vault" ? " wide vault-page" : ""}` }, this.page === "vault" || this.page === "help" ? null : h("h2", { class: "page-title" }, def.title), def.sections.map(([id, title]) => section(id, title)));
    }
    replace(
      this.root,
      h("header", { class: "topbar" }, h("h1", { class: "brand" }, nav('aqmas','#/','Approvals')), navBar(), h("div", { class: "top-tools" }, this.search.button, this.tray.el, this.signOutButton(), h("p", { class: "status", id: "status" }))),
      main,
      this.notices,
    );
    if(this.sealOnTop())this.root.insertBefore(section('seal','Broker keys'),this.root.querySelector('main'));
    if(this.page!=='vault')this.vaultView?.clearSecrets();
    if(this.page==='setup'){
      this.setupPage=new SetupPage($('#setup-root',this.root),this.api,this.auth,{
        openMigration:t=>this.sheet.openMigration(t),
        openUpdate:t=>this.sheet.openUpdate(t),
        signedOut:()=>this.signedOut('Your session ended. Sign in again to continue the setup.'),
        changed:()=>this.changed(),
      });
      this.setupPage.start();
    }
    if(this.page==='vetting'){
      this.vettingPage=new VettingPage($('#vetting-root',this.root),this.api,this.auth,{signedOut:()=>this.signedOut('Your session ended. Sign in again.')});
      this.vettingPage.start();
    }
    if((this.page==='settings'||this.page==='setup')&&this.api.bastion&&this.api.setupGet){
      this.bastionPanel=new BastionPanel(this.api,this.auth,{
        openRevoke:t=>this.sheet.openRevoke(t),
        signedOut:()=>this.signedOut('Your session ended. Sign in again.'),
        changed:()=>this.changed(),
      },this.page==='setup'?'tasks':'overview');
      // Settings → Setup: the bastion's own tasks follow the Setup queue.
      if(this.page==='setup')this.root.querySelector('main')?.append(this.bastionPanel.el);
      this.bastionPanel.start();
    }
    if (this.page === "hosts" && this.api.fleet && this.api.fleetPost) {
      this.fleetPanel = new FleetPanel(this.api, this.auth, { signedOut: () => this.signedOut("Your session ended. Sign in again.") });
      this.fleetPanel.render();
      this.fleetPanel.start();
    }
    if (this.page === "hosts" && this.api.workloads && this.api.workloadsPost) {
      this.workloadsPanel = new WorkloadsPanel(this.api, this.auth, { signedOut: () => this.signedOut("Your session ended. Sign in again.") });
      this.workloadsPanel.render();
      this.workloadsPanel.start();
    }
    if (this.page === "hosts" && this.api.tree && this.api.treePost) {
      this.treePanel = new TreePanel(this.api, this.auth, { signedOut: () => this.signedOut("Your session ended. Sign in again.") });
      this.treePanel.render();
      this.treePanel.start();
    }
    if (this.page === "settings" && this.api.notifications) {
      this.notifyPanel = new NotificationsPanel(this.api, undefined, {
        signedOut: () => this.signedOut("Your session ended. Sign in again."),
        // Showing the ntfy topic signs against the sealed broker's installation and epoch.
        reveal: { auth: this.auth, seal: () => (this.seal ? { installation: this.seal.installation, epoch: this.seal.epoch } : null) },
      });
      this.notifyPanel.render();
      void this.notifyPanel.load();
    }
    this.renderSections();
    if (fromTab) this.root.querySelector<HTMLElement>('.tab[aria-current="page"]')?.focus();
    this.schedulePoll();
  }

  /** The one-time offer of notifications on this browser (Approvals, above the queue): it draws
   * itself once it has decided, and only when the offer is wanted. */
  private notifyOffer(): NotificationOffer {
    const o = new NotificationOffer(this.api, undefined, {
      done: (text, bad) => this.notify([text], bad ? "warn" : "ok"),
      signedOut: () => this.signedOut("Your session ended. Sign in again."),
    });
    void o.load();
    return o;
  }

  /** Until when a root certificate for the bastion is valid (0 = none). */
  rootUntil(): number {
    const at = Date.parse(this.state?.bastion_root_until ?? "");
    return Number.isFinite(at) && at > Date.now() ? at : 0;
  }

  private renderRootBanner(): void { syncRootBanner(this.root, this.rootUntil() ? this.state!.bastion_root_until : undefined); }

  /** The seal panel sits above every page, except that Setup shows the supervised import as
   * its own checklist. */
  private sealOnTop(): boolean {
    return !!this.seal && !(this.page === "setup" && this.seal.mode === "setup");
  }

  /** Requests of every kind that wait for a decision (the Approvals tab's badge, the title). */
  private waiting(): number {
    const s = this.state;
    return (s?.pending ?? []).length + (this.vaultState?.requests ?? []).filter((r) => r.status === "pending").length + (this.vaultState?.github ?? []).filter((r) => r.status === "pending").length + (this.vaultState?.forgejo ?? []).filter((r) => r.status === "pending").length + (this.vaultState?.forgejo_issues ?? []).filter((r) => r.status === "pending").length + (this.vaultState?.linear ?? []).filter((r) => r.status === "pending").length + (this.vaultState?.item_deletions ?? []).filter((r) => r.status === "pending").length + (this.envState?.releases ?? []).filter((r) => r.status === "pending").length + (this.envState?.drafts ?? []).length + (this.envState?.proposals ?? []).length + (this.envState?.groups ?? []).length + (this.vaultState?.describe_proposals ?? []).length + this.orgRequests.length + (this.targetsView?.proposals.length ?? 0) + kindWaiting(this.kindViews, this.kindDeps());
  }

  /** What the cards of the external kinds use. */
  private kindDeps(): KindDeps {
    return { api: this.api, auth: this.auth, changed: () => this.changed(), signedOut: () => this.signedOut("Your session ended. Sign in again.") };
  }

  /** "Create and admit" went through: offer the new organisation's key step on this page (a
   * sealed store only: elsewhere there are no keys). */
  orgCreated(o: { id: string; title: string; host: string }): void {
    // The card goes straight on to the key's next step (the Test, or creating it).
    if (this.seal && !this.newOrgs.some((x) => x.id === o.id)) this.newOrgs.push({ ...o, auto: true });
    this.changed();
  }

  /** An admission to an organisation whose key is missing or untested: offer its key step. */
  orgAdmitted(o: { id: string; title: string; host: string }): void {
    const st = scopeStateOf({ scopes: this.seal?.scopes }, o.id);
    if (this.seal && (st === "none" || st === "untested") && !this.newOrgs.some((x) => x.id === o.id)) this.newOrgs.push({ ...o, auto: false });
    this.changed();
  }

  /** What an SSH target card or the Settings list needs to tap. */
  private targetDeps(tv: OwnerTargets) {
    const seal = this.seal;
    return { api: this.api, auth: this.auth, seal: seal ? { installation: seal.installation, epoch: seal.epoch } : null, pinned: tv.pinned_sha256, refresh: () => this.changed() };
  }

  /** The card's view of the scope keys, and how "Create and admit" stages a new one. */
  private scopeDeps(): ScopeDeps | undefined {
    const seal = this.seal;
    if (!seal) return undefined;
    return {
      scopes: seal.scopes,
      seal: { installation: seal.installation, epoch: seal.epoch },
      stage: async (r, orgId) => {
        const me = (this.state?.passkeys ?? []).find((p) => p.current);
        const status = (seal.passkeys ?? []).find((p) => p.id === me?.id);
        // A passkey that opens buckets only from a remembered browser (or has no PRF at all)
        // cannot make the KEK in this tap: the organisation is created without a key and its
        // key step follows (as Security → Buckets → Create does it).
        if (!me?.raw_id || !status || status.mode === "browser" || !(status.prf || status.mode === "prf") || !this.api.orgScopeKey) return null;
        return this.api.orgScopeKey(r.id, { credential_id: me.raw_id, organisation_id: orgId });
      },
    };
  }

  /** One line for the tray and the Vault's empty pane when some passkey opens too little. */
  private readinessNote(): Child {
    const r = readiness(this.seal);
    if (!r || !r.fixable.length) return null;
    const a = h("a", null, r.fixable.length === 1 ? "Enable the other one" : `Enable the other ${r.fixable.length}`);
    a.href = "#/security";
    return h("span", { class: "readiness-note" }, readinessHeadline(r), " ", a, ".");
  }

  private renderSections(): void {
    const s = this.state;
    if (!s || this.view !== "main") return;
    const page = this.page, seal = this.seal, live = serving(seal);
    this.renderRootBanner();
    if(!this.sealOnTop()){this.root.querySelector('#sec-seal')?.remove();this.rendered.delete('seal');}
    else{if(!this.root.querySelector('#sec-seal'))this.root.insertBefore(section('seal','Broker keys'),this.root.querySelector('main'));const envBatch=(this.envState?.releases??[]).filter(envOrdinary);const descBatch=this.vaultState?.describe_proposals??[];const batch=serving(seal)&&page==='approvals'&&((s.pending??[]).length>0||envBatch.length>0||descBatch.length>0);this.section('seal',[seal!.mode,page,batch?s.pending:null,batch?envBatch:null,batch?descBatch:null,batch?seal!.epoch:null,this.tab.id()],()=>[sealBanner(seal!),batch&&multiPanel(this.api,this.auth,seal!,this.tab,(s.pending??[]).filter(p=>p.kind!=='bastion'&&p.kind!=='setup'),()=>this.changed(),envBatch,{items:this.vaultState?.descriptions,proposals:descBatch})],!sealBanner(seal!)&&!batch);}
    const waiting = this.waiting();
    const ready = readiness(seal);
    this.tray?.update(seal, waiting, this.readinessNote());
    const alerts: Partial<Record<PageId, string>> = ready?.fixable.length ? { security: `${ready.fixable.length} passkey${ready.fixable.length === 1 ? "" : "s"} cannot open your credentials yet` } : {};
    if (s.config_changed) alerts.settings = "The configuration changed: review it";
    updateNav(this.root, page, { approvals: waiting }, alerts);
    document.title = pageTitle(page, waiting);
    switch (page) {
      case "approvals":
        this.renderApprovals(s);
        // What a waiting-request notification announced is on screen now.
        closePendingNotifications();
        return;
      case "activity": {
        const shown = this.shownIds();
        this.section("recent", [s.recent, this.filter, [...shown].sort()], () => this.activity(s.recent!, shown), false, false, 0);
        break;
      }
      case "vault": {
        const v = this.vaultState;
        this.section('vault',!!v,()=>v?[(this.vaultView??=new VaultView(this.vaultHost())).el]:[h('p',{class:'empty'},seal?.mode==='migration-required'?'Available after the move to per-credential buckets (Settings → Setup).':'The vault opens once organisations are active and the store is sealed (Settings → Setup).')]);
        if(v&&seal)this.vaultView!.update(v,seal,this.catalogue,route().item,this.vaultCF);
        break;
      }
      case "hosts":
        this.section('fleet',!!this.fleetPanel,()=>this.fleetPanel?[this.fleetPanel.el]:[],!this.fleetPanel,false,0);
        this.section('workloads',!!this.workloadsPanel,()=>this.workloadsPanel?[this.workloadsPanel.el]:[],!this.workloadsPanel,false,0);
        this.section('tree',!!this.treePanel,()=>this.treePanel?[this.treePanel.el]:[],!this.treePanel,false,0);
        this.section('hosts',[this.hosts,this.catalogue,(s.pending??[]).filter(p=>p.kind==='enrollment').length],()=>this.hostsPage(s),false,false,this.hosts.length);
        break;
      case "security": {
        // A step waiting for its tap (the guided Enable, Create's or Rekey's follow-up test) keeps its panel until it is done.
        this.section('readiness',[seal?.passkeys,seal?.scopes,s.passkeys,this.browser.local?.id],()=>ready?[readinessPanel({api:this.api,auth:this.auth,passkeys:()=>this.state?.passkeys??[],refresh:()=>this.changed(),browser:this.browser},seal!,ready)]:[],!ready,!!this.root.querySelector('#sec-readiness .wizard'),0);
        this.section('passkeys',[s.owner,s.passkeys,seal?.passkeys,seal?.scopes,seal?.mode,this.browser.local?.id],()=>this.passkeys(s),false,!!this.root.querySelector('#sec-passkeys .capabilities button.confirm, #sec-passkeys .capabilities .remember-offer'),s.passkeys?.length??0);
        const stepping=!!this.root.querySelector('#sec-buckets .buckets-review button.confirm');
        this.section('buckets',[seal,s.passkeys,this.tab.id()],()=>live?[bucketsPanel(this.api,this.auth,seal!,s.passkeys??[],()=>this.changed(),this.tab,{createScope:(scope,review)=>createScope(this.api,this.auth,seal!,s.passkeys??[],scope,review,()=>this.changed(),this.browser),testAfterRekey:(scope,review)=>testAfterRekey(this.api,this.auth,seal!,s.passkeys??[],scope,review,()=>this.changed(),this.browser)}),windowAdmin(this.api,this.auth,seal!,this.tab,s.passkeys??[],()=>this.changed())]:[h('p',{class:'empty'},seal?.mode==='migration-required'?'Available after the move to per-credential buckets (Settings → Setup).':'Available once the store is sealed (Settings → Setup).')],!seal,stepping,0);
        this.section('recovery',[seal?.mode,seal?.installation,seal?.epoch,seal?.scopes,s.passkeys],()=>live?[recoveryPanel(this.api,this.auth,seal!,s.passkeys??[],()=>this.changed(),this.browser)]:[],!live,false,0);
        break;
      }
      case "settings":
        // The reveal policy lines sign against the broker's current epoch.
        if (this.vaultState && seal) (this.vaultView ??= new VaultView(this.vaultHost())).forms.bind(this.vaultState, seal);
        this.section('notifications',!!this.notifyPanel,()=>this.notifyPanel?[this.notifyPanel.el]:[h('p',{class:'empty'},'This server has no notification settings.')],false,false,0);
        this.section('sessions',!!this.api.logoutAll,()=>this.api.logoutAll?[sessionsCard(this.api,(n)=>this.signedOutEverywhere(n))]:[],!this.api.logoutAll,false,0);
        this.section('config',[this.configView,seal?.epoch,this.targetsView?.web,this.targetsView?.reason],()=>{const v=this.configView,tv=this.targetsView;return v?[configPinSummary(v),v.review&&configReviewCard(v.review,{api:this.api,auth:this.auth,seal:seal?{installation:seal.installation,epoch:seal.epoch}:null,refresh:()=>this.changed()}),tv&&webTargetsPanel(tv,this.targetDeps(tv))]:[];},!this.configView,!!this.root.querySelector('#sec-config button:disabled, #sec-config .target-review > *'),0);
        this.section('setup',[this.setupView],()=>[h('article',{class:'card'},h('p',null,setupSummary(this.setupView)),h('p',{class:'muted'},'Upgrades, maintenance passkeys and any setup steps still open: each is one passkey approval.'),h('div',{class:'actions'},(()=>{const a=nav('Open Setup','#/setup','Setup');a.className='btn approve';return a;})()))],false,false,0);
        this.section('bastion',!!this.bastionPanel,()=>this.bastionPanel?[this.bastionPanel.el]:[h('p',{class:'empty'},'This server has no bastion access.')],false,false,0);
        this.section('orgs',[this.catalogue,this.vaultState?.organisations,seal?.epoch,this.execTemplates,this.orgReqSettings],()=>this.orgsPage(),false,!!this.root.querySelector('#sec-orgs .vault-confirm, #sec-orgs .exec-editor'),this.catalogue?.organisations.length??0);
        this.section('vetting',!!this.api.vettingGet,()=>[h('article',{class:'card'},h('p',null,'What three LLM vetters say about each request, recorded for study only: the votes never decide anything and are never shown on approval cards.'),h('p',{class:'muted'},'Status, agreement with your decisions, cases, replays, and which organisations take part. Stopping all vetting needs no passkey.'),h('div',{class:'actions'},(()=>{const a=nav('Open Shadow votes','#/vetting','Shadow votes');a.className='btn';return a;})()))],false,false,0);
        break;
      case "help":
        if(this.help) this.section('help',this.help,()=>[helpPage(this.help!)]);
        break;
      case "setup":
      case "vetting":
        break;
    }
    this.updateStatus();
  }

  /** Hosts: each enrolled host with the organisations it may ask for. */
  private hostsPage(s: UIState): Child[] {
    const cat = this.catalogue;
    const joining = (s.pending ?? []).filter((p) => p.kind === "enrollment").length;
    const out: Child[] = [];
    if (joining) {
      const a = nav(joining === 1 ? "1 host is asking to join" : `${joining} hosts are asking to join`, "#/", "Approvals");
      a.className = "btn approve";
      out.push(h("p", { class: "hosts-joining" }, a));
    }
    if (!this.hosts.length) out.push(h("p", { class: "empty" }, "No enrolled hosts. Help has the command that enrolls one."));
    for (const host of this.hosts) {
      const card = hostCard(host, (t) => this.sheet.openRevoke(t));
      if (cat && !host.revoked_at) {
        const rows = cat.organisations.map((o) => ({ o, x: o.hosts.find((x) => x.enrollment === host.id) })).filter((r) => r.x);
        const expired = Date.parse(host.not_after) <= Date.now();
        if (expired) {
          // The catalogue no longer lists a host whose certificate ran out, so "not admitted"
          // would be the wrong thing to say and admitting is not what helps.
          card.classList.add("cert-expired");
          card.querySelector("h3")!.append(" ", h("span", { class: "badge cert-expired" }, "Certificate expired"));
          card.insertBefore(h("p", { class: "warn not-admitted-note" }, "This host's client certificate has expired, so it can ask for nothing. It has to enrol again (aqmas enroll --force on the host) and be let in again."), card.querySelector("dl.facts"));
        } else if (!rows.some((r) => r.x!.active)) {
          // Enrolled, admitted nowhere: say so where the host is listed, next to the way out.
          card.classList.add("unadmitted");
          card.querySelector("h3")!.append(" ", h("span", { class: "badge not-admitted" }, "Not admitted"));
          card.insertBefore(h("p", { class: "warn not-admitted-note" }, "This host is enrolled but not admitted to any organisation, so it can ask for nothing. ", rows.length ? "Admit it to one below." : "Create an organisation first (Vault → Add item)."), card.querySelector("dl.facts"));
        }
        card.insertBefore(
          h(
            "div",
            { class: "admissions" },
            h("h4", null, "May ask for credentials of"),
            rows.length
              ? h("ul", { class: "admission-list" }, rows.map(({ o, x }) => h("li", { class: x!.active ? "in" : "out" }, h("bdi", null, vt(o.title)), h("span", { class: "badge" }, x!.active ? "admitted" : "not admitted"), admissionButton(cat, o, x!, (t, c) => this.sheet.openCatalogue(t, c)))))
              : h("p", { class: "muted" }, expired ? "Not listed by any organisation while its certificate is expired." : "No organisation lists this host."),
          ),
          card.querySelector("dl.facts"),
        );
      }
      out.push(card);
    }
    return out;
  }

  /** Settings: each organisation's policies (items and admissions live on Vault and Hosts). */
  private orgsPage(): Child[] {
    const cat = this.catalogue;
    if (!cat) return ["Available after personal activation (Setup)."];
    const forms = this.vaultState && this.seal ? (this.vaultView ??= new VaultView(this.vaultHost())).forms : undefined;
    return [
      h("p", { class: "muted" }, "Create organisations, services and items from Vault → Add item; admit hosts under Hosts."),
      this.orgReqSettings ? h("article", { class: "card org-card" }, orgRequestSettingsPanel(cat, this.orgReqSettings, (t, c) => this.sheet.openCatalogue(t, c), (this.orgSettingsDraft = settingsDraft(this.orgReqSettings, this.orgSettingsDraft)))) : null,
      ...cat.organisations.map((o) => {
        const vo = this.vaultState?.organisations.find((x) => x.id === o.id);
        const sets = o.services.reduce((n, v) => n + v.sets.filter((x) => !x.archived).length, 0);
        return h(
          "article",
          { class: "card org-card" },
          h("h3", null, h("bdi", null, vt(o.title))),
          h("p", { class: "muted" }, h("span", { class: "mono" }, vt(o.slug)), ` · ${o.services.length} service${o.services.length === 1 ? "" : "s"} · ${sets} item${sets === 1 ? "" : "s"} · ${o.hosts.filter((x) => x.active).length} admitted host${o.hosts.filter((x) => x.active).length === 1 ? "" : "s"}`),
          forms && vo ? forms.policyLine(vo) : null,
          policyForm(cat, o, (t, c) => this.sheet.openCatalogue(t, c)),
          this.execTemplates !== undefined ? execTemplatesForm(cat, o, this.execTemplates, (t, c) => this.sheet.openCatalogue(t, c)) : null,
        );
      }),
    ];
  }

  private renderApprovals(s: UIState): void {
    const { requests, enrolls } = queueLists(s);
    // While a finger is on the screen, leave the lists alone (the next poll catches up).
    // "Later" on a key step draws at once, though its own tap just touched the screen.
    const touching = !this.drawNow && (this.pointerDown || Date.now() - this.lastTouch < TOUCH_SETTLE_MS);
    this.touchDeferred = touching;
    const v = this.vaultState, e = this.envState, seal = this.seal, tv = this.targetsView;
    const describe = v?.describe_proposals ?? [];

    // Organisation requests: drawn from the catalogue as it is now; never in `pending`, so no
    // approval window or batch can select one.
    const orgReqs = this.orgRequests, cat = this.catalogue;
    // A card's draft lives as long as its request is listed.
    for (const id of this.orgReqDrafts.keys()) if (!orgReqs.some((r) => r.id === id)) this.orgReqDrafts.delete(id);
    // The key step of an organisation just created goes once the key exists (as the Vault
    // wizard's own step does).
    const deps = this.scopeDeps();
    this.newOrgs = this.newOrgs.filter((o) => scopeStateOf(deps, o.id) !== "ready");
    const keys = this.newOrgs.filter((o) => seal?.scopes?.some((x) => x.scope === o.id)).map((o) => ({ ...o, state: scopeStateOf(deps, o.id) as "none" | "untested" }));
    const later = (id: string) => {
      this.newOrgs = this.newOrgs.filter((x) => x.id !== id);
      // Only the step goes: every other card stays as it is (one may be mid-tap).
      this.drawNow = true;
      try {
        this.renderSections();
      } finally {
        this.drawNow = false;
      }
    };

    // Every card of every kind (docs/decisions/261210-121203-01-approvals-order.md), each with
    // its kind (`q`, on the card as data-queue) and what it is drawn from (its key: a card is
    // drawn again only when that changes).
    const ctx: Record<string, unknown> = {
      signing: [seal?.epoch],
      github: [v?.sets.filter((x) => x.kind === "github"), v?.capabilities, seal?.epoch],
      forgejo: [v?.sets.filter((x) => x.kind === "forgejo"), v?.forgejo_capabilities, seal?.epoch],
      linear: [v?.sets.filter((x) => x.kind === "linear"), v?.linear_capabilities, seal?.epoch],
      itemdelete: [v?.sets.filter((x) => (v?.item_deletions ?? []).some((d) => d.set_id === x.set_id)), seal?.epoch],
      env: [e?.standing_caps, e?.file_delivery, seal?.epoch, seal?.mode],
      describe: [v?.descriptions, seal?.epoch],
      orgreq: [cat, this.orgReqSettings?.default_policy, deps?.scopes],
      target: [tv?.pinned_sha256, seal?.epoch],
      ...kindContext(this.kindViews),
    };
    type Entry = QueueItem & { q: string; data: unknown };
    const kind = (q: string, items: QueueItem[], data: (x: QueueItem) => unknown = (x) => x.data): Entry[] => items.map((x) => ({ ...x, q, data: data(x) }));
    const items: Entry[] = [
      ...kind("request", requests.map((p) => ({ id: p.id, at: askedAt(p.id, Date.parse(p.created_at)), waiting: true, data: p, card: () => this.requestCard(p) }))),
      ...kind("enroll", enrolls.map((p) => ({ id: p.id, at: askedAt(p.id, Date.parse(p.created_at)), waiting: true, data: p, card: () => this.enrollCard(p) }))),
      ...kind("signing", v && seal ? signItems(this.vaultHost(), seal, v) : []),
      ...kind("github", v && seal ? githubItems(this.vaultHost(), seal, v) : []),
      ...kind("forgejo", v && seal ? forgejoItems(this.vaultHost(), seal, v) : []),
      ...kind("linear", v && seal ? linearItems(this.vaultHost(), seal, v) : []),
      ...kind("itemdelete", v && seal ? itemDeleteItems(this.vaultHost(), seal, v) : []),
      ...kind("env", e && seal ? envItems(this.api, this.auth, seal, e, () => this.changed()) : []),
      ...kind("describe", v && seal ? describe.map((p) => ({ id: p.id, at: askedAt(p.id), waiting: true, data: p, card: () => describeProposalCard(this.vaultHost(), seal, v.descriptions, p) })) : []),
      ...kind("orgreq", orgReqs.map((r) => ({ id: r.id, at: askedAt(r.id), waiting: true, data: r, card: () => (cat ? orgRequestCard(r, cat, (t, c, f, n) => this.sheet.openCatalogue(t, c, f, n), this.orgReqSettings?.default_policy, this.orgReqDrafts, deps) : orgRequestPlaceholder(r)) }))),
      ...kind("target", tv ? tv.proposals.map((p) => ({ id: p.id, at: askedAt(p.id), waiting: true, data: p, card: () => targetProposalCard(p, this.targetDeps(tv)) })) : []),
      ...kindItems(this.kindViews, this.kindDeps()),
    ];
    const { waiting, decided } = arrange(items) as { waiting: Entry[]; decided: Entry[] };
    const entry = (x: Entry): KeyedCard => ({ id: `${x.q}:${x.id}`, key: JSON.stringify([x.data, ctx[x.q] ?? null]), build: () => withQueue(x.card(), x.q), busy: BUSY[x.q] ?? kindBusy(x.q) });
    // The next step of what the owner just did (an organisation's key) comes before the rest.
    // Built only when drawn: an automatic step starts with its card.
    const steps: KeyedCard[] = keys.map((o) => ({
      id: `orgkey:${o.id}`,
      key: JSON.stringify([o.state, deps?.scopes]),
      busy: BUSY["orgreq"],
      build: () => {
        const step = orgKeyStep(o, o.state, { create: this.vaultHost().createScope, test: (scope, review) => testScope(this.api, this.auth, this.seal!, this.state?.passkeys ?? [], scope, review, () => this.changed(), this.browser) }, () => later(o.id), o.auto);
        // Started once; a redraw shows the button again.
        for (const x of this.newOrgs) if (x.id === o.id) x.auto = false;
        return withQueue(step, "orgreq");
      },
    }));
    this.keyedSection("pending", [...steps, ...waiting.map(entry)], "Nothing is waiting. New requests show up here within a few seconds.", touching, waiting.length);
    this.keyedSection("decided", decided.map(entry), "", touching, decided.length);
    this.section(
      "grants",
      s.grants,
      () => {
        if (s.grants === undefined) return [h("p", { class: "empty" }, "This server doesn't list active grants yet.")];
        const active = s.grants!.filter((g) => g.status === "approved").sort(newestFirst);
        return active.length ? active.map((g) => this.grantRow(g)) : [h("p", { class: "empty" }, "No host holds access right now.")];
      },
      false,
      touching,
    );
    this.section(
      "standing",
      s.standing,
      () => (s.standing!.length ? [...s.standing!].sort(newestFirst).map((a) => this.standingRow(a)) : [h("p", { class: "empty" }, "No auto-approvals are active.")]),
      false,
      touching,
    );
    // Automatic approvals of policies (issue #23): held as they are while a Renew or Turn off
    // is open in a row.
    const auto = this.autoView;
    this.section("auto", auto ?? null, () => (auto ? autoApprovalList(auto, this.kindDeps()) : []), !auto, touching || !!this.root.querySelector("#sec-auto .auto-slot > .actions, #sec-auto .auto-slot > p.muted"), auto?.items.filter((x) => x.live).length ?? 0);
    this.updateStatus();
    this.tick();
    if (this.focusId) {
      const el = this.root.querySelector(`[data-id="${CSS.escape(this.focusId)}"]`);
      if (el) {
        el.classList.add("focus");
        el.scrollIntoView({ block: "center" });
      }
      this.focusId = null;
    }
  }

  /** Ids of every card on the page (activity rows link to these). */
  private shownIds(): Set<string> {
    const s = this.state;
    const out = new Set<string>();
    if (!s) return out;
    for (const p of s.pending ?? []) out.add(p.id);
    for (const a of s.standing ?? []) out.add(a.id);
    for (const g of s.grants ?? []) if (g.status === "approved") out.add(g.id);
    for (const x of kindItems(this.kindViews, this.kindDeps())) out.add(x.id);
    return out;
  }

  private setFilter(f: Filter): void {
    this.filter = f;
    for (const b of this.root.querySelectorAll<HTMLElement>(".filters .filter")) b.setAttribute("aria-pressed", String(b.dataset["filter"] === f));
    this.renderSections();
  }

  /** Scroll to a card and highlight it for a moment. */
  private jumpTo(id: string): void {
    const el = this.root.querySelector<HTMLElement>(`[data-id="${CSS.escape(id)}"]`);
    if (!el) {
      // The cards live on Approvals: go there and focus it (the #r= address the CLI prints).
      if (this.page !== "approvals" && /^[A-Za-z0-9_-]{1,64}$/.test(id)) location.hash = `#r=${id}`;
      return;
    }
    for (const f of this.root.querySelectorAll(".focus")) f.classList.remove("focus");
    el.classList.add("focus");
    el.scrollIntoView({ block: "center", behavior: "smooth" });
    const btn = el.querySelector<HTMLElement>("button");
    btn?.focus({ preventScroll: true });
    window.setTimeout(() => el.classList.remove("focus"), 2500);
  }

  // ---- activity ----

  private activity(entries: AuditEntry[], shown: Set<string>): Child[] {
    if (!entries.length) return [h("p", { class: "empty" }, "No activity yet.")];
    const list = entries.filter((e) => matches(e, this.filter));
    if (!list.length) return [h("p", { class: "empty" }, "Nothing of this kind in the recent activity.")];
    const now = Date.now();
    return groupByDay(list).map((g) => {
      const label = dayLabel(g.at, now);
      return h(
        "section",
        { class: "ev-day", "aria-label": label },
        h("h3", { class: "ev-day-h" }, h("time", { datetime: g.key }, label)),
        h("ol", { class: "ev-list" }, g.entries.map((e) => this.eventRow(e, shown, now))),
      );
    });
  }

  private eventRow(e: AuditEntry, shown: Set<string>, now: number): HTMLElement {
    const info = classify(e);
    const who = actor(e.actor);
    const obj = objectRef(e.object);
    const key = rowKey(e);
    const open = this.expanded.has(key);
    const at = new Date(e.at).getTime();
    const moreId = `ev-${++this.evSeq}`;
    const linkable = obj.id !== "" && shown.has(obj.id);

    const untrusted = detailUntrusted(e);
    const more = h(
      "div",
      { class: "ev-more", id: moreId, hidden: !open },
      h(
        "dl",
        { class: "facts" },
        fact("When", absoluteTime(at)),
        fact("By", h("bdi", { class: "mono" }, vt(e.actor))),
        e.object ? fact("About", h("span", { class: "mono" }, vt(e.object))) : null,
      ),
      e.detail
        ? untrusted
          ? h(
              "div",
              { class: "agent ev-detail", role: "group", "aria-label": "Details, may include text a host sent (unverified)" },
              h("p", { class: "agent-label" }, "Details", h("span", { class: "muted" }, ", may include text a host sent (unverified)")),
              h("p", { class: "mono", dir: "ltr" }, vt(e.detail)),
            )
          : h("p", { class: "ev-detail-plain mono" }, vt(e.detail))
        : null,
      linkable ? h("button", { class: "btn small", type: "button", on: { click: () => this.jumpTo(obj.id) } }, `Show the ${vt(obj.short)} card`) : null,
    );
    const toggle = h(
      "button",
      { class: "ev-toggle", type: "button", "aria-expanded": String(open), "aria-controls": moreId },
      h("span", { class: "ev-glyph" }, eventIcon(info.kind), info.cloudflare ? cloudIcon() : null),
      h("span", { class: "ev-label" }, vt(info.label)),
      e.detail?.includes(' INDEFINITE ') && (e.action==='approve'||e.action==='standing_create') ? h('strong',null,'INDEFINITE') : null,
      h("span", { class: `actor actor-${who.kind}` }, who.kind === "host" ? [h("span", { class: "sr" }, "host "), h("bdi", null, vt(who.name))] : vt(who.name)),
      obj.short ? h("span", { class: "ev-obj" }, vt(obj.short)) : null,
      h("time", { class: "ev-time", datetime: e.at, title: absoluteTime(at), "data-ev-at": String(at) }, eventTime(at, now)),
      chevronIcon(),
    );
    toggle.addEventListener("click", () => {
      const nowOpen = toggle.getAttribute("aria-expanded") !== "true";
      toggle.setAttribute("aria-expanded", String(nowOpen));
      more.hidden = !nowOpen;
      if (nowOpen) this.expanded.add(key);
      else this.expanded.delete(key);
    });
    return h(
      "li",
      { class: `ev ev-${info.kind}${info.cloudflare ? " ev-cf" : ""}` },
      h(
        "div",
        { class: "ev-line" },
        toggle,
        linkable
          ? h(
              "button",
              { class: "ev-jump", type: "button", "aria-label": `Show the ${vt(obj.short)} card`, on: { click: () => this.jumpTo(obj.id) } },
              "Show",
            )
          : null,
      ),
      more,
    );
  }

  // ---- passkeys ----

  private passkeys(s: UIState): Child[] {
    const list = s.passkeys;
    const add = h("button", { class: "btn", type: "button", on: { click: () => this.sheet.openAddPasskey() } }, "Add a passkey");
    const signedIn = h("p", { class: "muted" }, "Signed in as ", h("bdi", null, vt(s.owner.name)), ".");
    if (list === undefined || list === null) {
      // Older server: only the count.
      return [
        h("p", null, `Signed in as ${vt(s.owner.name)}. `, s.owner.passkeys === 1 ? "1 passkey is registered." : `${s.owner.passkeys} passkeys are registered.`),
        add,
      ];
    }
    const only = list.length <= 1;
    return [
      h("div", { class: "tiles" }, list.map((p) => this.passkeyTile(p, only))),
      only ? h("p", { class: "muted" }, "Add a second passkey (another password manager or a hardware key) so you can still get in if you lose this one.") : null,
      h("div", { class: "pk-foot" }, this.seal ? serving(this.seal) ? capabilityForm(this.api, this.auth, this.seal, list, () => this.changed(), this.browser) : "Passkeys are managed here again after the move to per-credential buckets (Setup)." : add, signedIn),
    ];
  }

  /** "Opens N of M buckets" / "Opens nothing yet" from the seal status (format 2). */
  private bucketBadge(p: PasskeyInfo): HTMLElement | null {
    const k = serving(this.seal) ? this.seal!.passkeys?.find((x) => x.id === p.id) : undefined;
    if (!k) return null;
    if ((!k.prf && k.mode !== "browser") || k.opens === 0) return h("span", { class: "badge", title: "Not enabled for any scope yet: Passkeys → Enable" }, "Opens nothing yet");
    if (k.mode === "browser") {
      const how = howItOpens(k)!;
      const here = (k.browsers ?? []).some((b) => b.id === this.browser.local?.id);
      return h("span", { class: how.cls, title: `${how.text}: ${(k.browsers ?? []).map((b) => b.label).join(", ")}` }, `${how.mark}: opens ${k.opens} of ${k.of} buckets${here ? " from this browser" : ", not from this browser"}`);
    }
    return h("span", { class: "badge", title: k.missing.length ? "Not enabled for " + k.missing.map((m) => this.seal!.scopes?.find((x) => x.scope === m)?.title ?? m).join(", ") : "Enabled for every scope" }, `Opens ${k.opens} of ${k.of} buckets`);
  }

  /** Raw credential IDs → nicknames (to say which passkey can open a bucket). */
  passkeyNames(raw: string[]): string[] {
    const list = this.state?.passkeys ?? [];
    return raw.map((r) => list.find((p) => p.raw_id === r)?.nickname).filter((n): n is string => !!n);
  }

  private passkeyTile(p: PasskeyInfo, only: boolean): HTMLElement {
    const synced = p.backup_eligible === true;
    const transports = (p.transports ?? []).map(transportLabel).filter((t) => t !== "");
    return h(
      "article",
      { class: `row pk${p.current ? " current" : ""}`, "data-id": p.id, "aria-label": `Passkey ${vt(p.nickname)}` },
      h(
        "div",
        { class: "pk-head" },
        h("span", { class: "pk-icon" }, passkeyIcon(p.icon)),
        h(
          "div",
          { class: "pk-names" },
          h("h3", { class: "pk-name" }, h("bdi", null, vt(p.nickname))),
          h("p", { class: "pk-auth" }, vt(p.authenticator || "Unknown authenticator")),
        ),
      ),
      h(
        "div",
        { class: "badges" },
        h(
          "span",
          {
            class: `badge ${synced ? "synced" : "bound"}`,
            title: synced ? "Synced: the password manager copies it to your other devices" : "Device-bound: it never leaves this authenticator",
          },
          syncIcon(synced),
          synced ? "Synced" : "Device-bound",
        ),
        p.current ? h("span", { class: "badge this", title: "You signed in with this passkey" }, "This device") : null,
        this.bucketBadge(p),
      ),
      h(
        "dl",
        { class: "facts" },
        fact("Added", h("time", { datetime: p.created_at, title: absoluteTime(p.created_at) }, shortDate(p.created_at))),
        fact("Last used", p.last_used_at ? since(p.last_used_at) : h("span", { class: "muted" }, "never")),
        transports.length ? fact("Connects by", transports.join(", ")) : null,
        // The same short id the rename/remove confirmation shows (from the signed text).
        fact("Id", h("span", { class: "mono" }, vt(shortId(p.id)))),
      ),
      h(
        "div",
        { class: "actions" },
        h("button", { class: "btn", type: "button", on: { click: () => this.sheet.openRename(p) } }, "Rename…"),
        h(
          "button",
          {
            class: "btn deny",
            type: "button",
            disabled: only,
            title: only ? "Your only passkey can't be removed" : undefined,
            on: { click: () => this.sheet.openRemove(p) },
          },
          "Remove…",
        ),
      ),
      only ? h("p", { class: "muted small" }, "Your only passkey can't be removed. Add another first.") : null,
    );
  }

  /** Re-render a section only when its data changed (keeps scroll/focus stable while polling). */
  /** A list drawn card by card (the Approvals page's two lists): a card is built again only
   * when its key changed, and not while it is in the middle of something (its `busy` check);
   * new cards are put in their place and gone ones removed, without touching the others. So one
   * card mid-tap never holds back the rest, and a poll that changes one card redraws only that
   * card. While a finger is on the screen nothing moves (the tick catches up after). */
  private keyedSection(name: string, cards: KeyedCard[], empty: string, touching: boolean, count: number): void {
    const sec = $(`#sec-${name}`, this.root);
    const list = $(".list", sec);
    const countEl = sec.querySelector(".count");
    if (countEl) countEl.textContent = count > 0 ? String(count) : "";
    let drawn = this.keyed.get(name);
    if (touching && drawn) return;
    if (!drawn) this.keyed.set(name, (drawn = new Map()));
    // Descriptions changed (they are drawn on the cards): every card not busy is built again
    // now; a busy one once it is free (only that card: re-asking for the whole list would build
    // every card again at every poll while one stays busy).
    const all = this.redrawWanted.delete(name);
    const stale = this.staleCards.get(name) ?? new Set<string>();

    // Focus on a card that leaves (decided) goes near where it was; see section().
    const at = document.activeElement;
    const mine = Date.now() - this.decidedAt < DECISION_FOCUS_MS;
    const had = at && list.contains(at) && (mine || keyboardFocus(at)) ? focusMark(at) : null;
    const next = new Map<string, { el: HTMLElement; key: string }>();
    for (const c of cards) {
      const old = drawn.get(c.id);
      const busy = !!old && !!c.busy && (old.el.matches(c.busy) || !!old.el.querySelector(c.busy));
      const again = all || stale.has(c.id);
      if (busy && again) stale.add(c.id);
      else stale.delete(c.id);
      next.set(c.id, old && (busy || (old.key === c.key && !again)) ? old : { el: c.build(), key: c.key });
    }
    const want = [...next.values()].map((x) => x.el);
    if (!want.length) want.push(empty ? h("p", { class: "empty" }, empty) : h("span", { hidden: true }));
    const keep = new Set<Node>(want);
    const placed = () => [...list.children].filter((x) => x.hasAttribute("data-queue"));
    const before = placed();
    for (const child of [...list.childNodes]) if (!keep.has(child)) child.remove();
    // In order, moving only what is out of place (a moved element would lose focus).
    let ref: ChildNode | null = list.firstChild;
    for (const el of want) {
      if (el === ref) ref = ref.nextSibling;
      else list.insertBefore(el, ref);
    }
    // From the first card that left, came or was drawn again, every card after it has changed
    // place, and so has every card further down the page: a click by pointer does not count on
    // them for a moment, and a pointer at rest stays aimed at the card it was on (ready.ts).
    // Cards that left by the owner's own decision here are expected to.
    const after = placed();
    let first = 0;
    while (first < after.length && after[first] === before[first]) first++;
    if (first < Math.max(before.length, after.length)) {
      const gone = before.filter((x) => !keep.has(x));
      const below = [...this.root.querySelectorAll("[data-queue]")].filter((x) => !list.contains(x) && list.compareDocumentPosition(x) & Node.DOCUMENT_POSITION_FOLLOWING);
      ready.moved([...after.slice(first), ...below], this.drawNow || (gone.length > 0 && gone.every((x) => x.hasAttribute("data-decided"))));
    }
    this.keyed.set(name, next);
    for (const id of stale) if (!next.has(id)) stale.delete(id);
    this.staleCards.set(name, stale);
    sec.hidden = !cards.length && !empty;
    if (had && !list.contains(document.activeElement)) {
      if (mine) this.decidedAt = 0;
      refocus(this.root, had);
    }
  }

  private section(name: string, data: unknown, build: () => Child[], hidden = false, defer = false, count?: number): void {
    const key = JSON.stringify(data) ?? "undefined";
    const sec = $(`#sec-${name}`, this.root);
    // A description changed: draw again, but never a section that is busy (mid-tap).
    if (this.redrawWanted.has(name) && !(defer && this.rendered.has(name))) {
      this.redrawWanted.delete(name);
      this.rendered.delete(name);
    }
    if (this.rendered.get(name) === key) return;
    if (defer && this.rendered.has(name)) return;
    sec.hidden = hidden;
    this.rendered.set(name, key);
    const list = $(".list", sec);
    // Focus in a list that is redrawn would fall to <body>. Kept near where it was (without
    // scrolling) when it was keyboard focus, or when the redraw follows the owner's own
    // decision (the decided card leaves: focus goes to the card that took its place).
    const at = document.activeElement;
    const mine = Date.now() - this.decidedAt < DECISION_FOCUS_MS;
    const had = at && list.contains(at) && (mine || keyboardFocus(at)) ? focusMark(at) : null;
    replace(list, build());
    if (had && !list.contains(document.activeElement)) {
      if (mine) this.decidedAt = 0;
      refocus(this.root, had);
    }
    const countEl = sec.querySelector(".count");
    const n = count ?? (Array.isArray(data) ? data.length : 0);
    if (countEl) countEl.textContent = n > 0 ? String(n) : "";
  }

  private updateStatus(err?: unknown): void {
    const el = this.root.querySelector("#status");
    if (!el) return;
    if (this.offline) {
      el.textContent = `Can't reach aqmas${err ? ` (${vt(explainError(err))})` : ""}. Retrying.`;
      el.classList.add("bad");
      el.setAttribute("role", "alert");
    } else {
      el.textContent = this.lastOk ? `Updated ${ago(this.lastOk)}` : "";
      el.classList.remove("bad");
      el.removeAttribute("role");
    }
  }

  private tick(): void {
    const now = Date.now();
    for (const t of this.root.querySelectorAll<HTMLElement>("[data-until]")) updateCountdown(t, now);
    for (const t of document.querySelectorAll<HTMLElement>("dialog [data-until]")) updateCountdown(t, now);
    for (const t of this.root.querySelectorAll<HTMLElement>("[data-since]")) t.textContent = ago(Number(t.dataset["since"]), now);
    for (const t of this.root.querySelectorAll<HTMLElement>("[data-ev-at]")) t.textContent = eventTime(Number(t.dataset["evAt"]), now);
    if (this.view === "main" && !this.offline) this.updateStatus();
    if (this.view === "main" && this.rendered.size > 0 && !this.pointerDown && now - this.lastTouch >= TOUCH_SETTLE_MS) {
      // Catch up on a render that was deferred during a touch.
      this.renderSectionsIfDeferred();
    }
    this.sheet.tick(now);
    // Keep the first waiting cards (and those on screen) ready to sign.
    ready.run(now);
  }

  private renderSectionsIfDeferred(): void {
    // Only after a draw of the Approvals page that came while a finger was on the screen (that
    // draw left its lists alone); a draw without one clears the flag, so this never repeats.
    if (this.page === "approvals" && this.state && this.touchDeferred) this.renderSections();
  }

  // ---- cards ----

  /** An ordinary request approved from its card: its choices, the ready "Approve with
   * passkey" and the text it signs (decision 261210-140000-01). */
  private readyApproval(p: PendingItem): { controls: Child[]; approve: HTMLElement; after: Child[] } {
    const c = approveChoices(p);
    const target = targetForPending(p);
    const r: ReadyTap<PreparedAction> = new ReadyTap<PreparedAction>({
      label: "Approve with passkey",
      prepare: () => prepareAction(this.api, target, c.read()),
      details: (pa) => signedDetails(pa, pa.open ? this.sheet.whoCanOpen(pa.open.canOpen, pa.open.browsers) : null),
      // What the sheet's confirmation said loudly stays in sight here, not folded away.
      alerts: (pa) => [
        pa.description.standingParts ? h("p", { class: "warn" }, renderParts(pa.description.standingParts)) : null,
        pa.description.warnings.map((w) => h("p", { class: "warn" }, vt(w))),
        pa.open && this.rootUntil() > 0 ? h("p", { class: "breakglass", role: "note" }, "A root certificate for the bastion is valid right now: what this approval opens is readable by that session.") : null,
      ],
      tap: (pa) => this.sheet.tapPrepared(pa, (ok) => r.settled(ok), () => this.sheet.openApprove(p)),
    });
    c.el?.addEventListener("change", () => {
      // The owner chose: this card is no longer drawn again under them (see BUSY).
      r.button.closest("[data-queue]")?.setAttribute("data-chosen", "");
      r.invalidate();
    });
    return { controls: c.el ? [c.el] : [], approve: r.button, after: [r.alerts, r.status, r.details] };
  }

  private requestCard(p: PendingItem): HTMLElement {
    if (p.kind === "cloudflare") return this.cfRequestCard(p);
    if (p.kind === "bastion") return bastionCard(p, { approve: (x) => this.sheet.openApprove(x), deny: (x) => this.sheet.openDeny(x), agentSays, until, since, ref: refCode });
    if (p.kind === "setup") return queuedTaskCard(this.api, this.auth, p, { agentSays, until, ref: refCode, changed: () => this.changed() });
    if (p.kind === "exec") return execCard(p, { approve: (x) => this.sheet.openApprove(x), deny: (x) => this.sheet.openDeny(x), agentSays, until, since, ref: refCode, heading: (x) => scopeHeading(x.scoped_facts), ready: oneClick(p) ? this.readyApproval(p) : undefined });
    const ssh = p.ssh;
    const high = p.risk === "high";
    const odd = !isPlainName(p.requesting_host) || (ssh && (!isPlainName(ssh.login_user) || !isPlainName(ssh.target_host)));
    const ready = oneClick(p) ? this.readyApproval(p) : null;
    return approvalCard({
      kind: kindLabel(p.kind),
      high: high ? "High risk" : undefined,
      host: p.requesting_host,
      address: p.requesting_address,
      ref: refCode(p.id),
      expires: until(p.expires_at),
      attrs: { "data-id": p.id, "aria-label": `${kindLabel(p.kind)} request from ${vt(p.requesting_host)}` },
      setId: setOf(p),
      above: [scopeHeading(p.scoped_facts)],
      what: ssh ? targetLine(ssh.login_user, ssh.target_host) : vt(p.kind),
      warnings: [
        ssh ? h('p',null,'Certificate principal: ',h('bdi',null,vt(ssh.principal))) : null,
        ssh ? h('p',null,'Address: ',h('bdi',null,vt(ssh.target_address)),` · port ${ssh.target_port}`,ssh.requested_target && ssh.requested_target!==ssh.target_host ? [' · requested as ',h('bdi',null,vt(ssh.requested_target))] : null) : null,
        odd ? h("p", { class: "warn" }, "A name here contains unusual characters. Check it letter by letter.") : null,
        sshUnbound({ kind: p.kind, cert_profile: p.scoped_facts?.cert_profile }) ? h("p", { class: "warn unbound" }, SSH_UNBOUND_WARNING) : null,
      ],
      facts: [
        fact("Asks for", duration(p.ttl_requested), p.ttl_max > 0 ? h("span", { class: "muted" }, ` (up to ${duration(p.ttl_max)} allowed)`) : null),
        ssh ? fact("Key", h("span", { class: "mono" }, vt(ssh.key_fingerprint))) : null,
        p.similar_recent > 0 ? fact("Similar", p.similar_recent === 1 ? "1 similar request recently" : `${p.similar_recent} similar requests recently`) : null,
        fact("Asked", since(p.created_at)),
      ],
      reason: agentSays(p),
      controls: ready?.controls,
      actions: [
        h("button", { class: "btn deny", type: "button", on: { click: () => this.sheet.openDeny(p) } }, "Deny…"),
        ready?.approve ?? h("button", { class: "btn approve", type: "button", on: { click: () => this.sheet.openApprove(p) } }, "Approve…"),
      ],
      after: ready?.after,
    });
  }

  /** A Cloudflare request: scope in this page's own words, each parameter, mode, TTL, risk. */
  private cfRequestCard(p: PendingItem): HTMLElement {
    const cf = p.cloudflare;
    const v = cfView(cf?.scope, cf?.scope_params, cf?.mode);
    const risk = v.scope?.risk ?? cfRisk(cf?.risk);
    const admin = cf?.scope === "cf.admin";
    const token = cf?.mode === "token";
    const odd = !isPlainName(p.requesting_host) || v.unusual.length > 0;
    const ready = oneClick(p) ? this.readyApproval(p) : null;
    const el = approvalCard({
      kind: "Cloudflare",
      badges: [riskBadge(risk)],
      host: p.requesting_host,
      address: p.requesting_address,
      ref: refCode(p.id),
      expires: until(p.expires_at),
      className: `cloudflare${admin ? " cf-admin" : ""}`,
      setId: setOf(p),
      attrs: { "data-id": p.id, "aria-label": `${admin ? "Break-glass " : ""}Cloudflare request from ${vt(p.requesting_host)}` },
      above: [scopeHeading(p.scoped_facts)],
      what: v.heading,
      warnings: [
        admin ? h("p", { class: "breakglass", role: "note" }, "BREAK-GLASS: full Cloudflare access for 1 hour, everything except the deny-list. Approve only if you asked for it yourself.") : null,
        // One exact call (Forgejo #25): the server's notes below say what it creates or returns.
        cf?.scope === "cf.call" ? h("p", { class: "breakglass", role: "note" }, `ONE CALL: exactly this method and path, for up to ${overridesOf(cf.scope_params) ? "15 minutes" : "1 hour"}. A credential it creates or returns (an API token, a tunnel token, keys, a secret) keeps working after the grant ends: aqmas cannot revoke it.`) : null,
        // Each guard rail it passes, in the page's own words.
        cf?.scope === "cf.call" ? overridesOf(cf.scope_params).split("+").filter(Boolean).map((g) => h("p", { class: "breakglass cf-guard-pass", role: "note" }, "PASSES GUARD RAIL ", h("span", { class: "mono" }, vt(g)), `: it protects ${CF_GUARDS[g] ?? "(this page does not know this guard rail)"}.`)) : null,
        cf?.scope === "cf.call" && !token ? (cf.notes ?? []).map((n) => h("p", { class: "warn cf-call-note" }, h("span", { class: "muted" }, "The broker says: "), vt(n))) : null,
        v.problem ? h("p", { class: "warn" }, vt(v.problem)) : null,
        odd ? h("p", { class: "warn" }, "A name here contains unusual characters. Check it letter by letter.") : null,
      ],
      facts: [
        cfItemFacts(p.scoped_facts, cf?.item, cf),
        fact("Scope", h("span", { class: "mono" }, vt(cf?.scope ?? "?"))),
        v.pairs.map(([label, val]) => fact(label, h("bdi", { class: "param" }, vt(val)))),
        fact("Mode", token ? ["Real API token, usable only from ", h("span", { class: "mono" }, vt(cf?.ip_condition || "?"))] : "Through the aqmas proxy (no secret leaves aqmas)"),
        fact("Asks for", duration(p.ttl_requested), p.ttl_max > 0 ? h("span", { class: "muted" }, ` (up to ${duration(p.ttl_max)} allowed)`) : null),
        p.similar_recent > 0 ? fact("Similar", p.similar_recent === 1 ? "1 similar request recently" : `${p.similar_recent} similar requests recently`) : null,
        fact("Asked", since(p.created_at)),
      ],
      more: [token ? tokenBox(cf!, v.scope) : null, scopeDetails(v.scope, cf)],
      reason: agentSays(p),
      controls: ready?.controls,
      after: ready?.after,
      actions: [
        h("button", { class: "btn deny", type: "button", on: { click: () => this.sheet.openDeny(p) } }, "Deny…"),
        ready?.approve ?? h(
          "button",
          { class: "btn approve", type: "button", disabled: !!v.problem, title: v.problem ? "This page can't describe this scope, so it won't sign an approval" : undefined, on: { click: () => this.sheet.openApprove(p) } },
          admin ? "Approve break-glass…" : "Approve…",
        ),
      ],
    });
    // Red for high and admin risk, as the risk badge says.
    if (risk === "high" || risk === "admin") el.classList.add("high");
    return el;
  }

  private enrollCard(p: PendingItem): HTMLElement {
    const e = p.enrollment;
    const el = approvalCard({
      kind: "New host",
      high: e?.replaces_existing ? "Replaces an existing host" : undefined,
      host: p.requesting_host,
      address: p.requesting_address,
      ref: refCode(p.id),
      expires: until(p.expires_at),
      className: "enroll",
      attrs: { "data-id": p.id, "aria-label": `${vt(p.requesting_host)} asks to join` },
      what: h("bdi", { class: "host" }, vt(p.requesting_host)),
      warnings: [
        !isPlainName(p.requesting_host) ? h("p", { class: "warn" }, "This host name contains unusual characters. Check it letter by letter.") : null,
        e?.replaces_existing ? h("p", { class: "warn" }, "A host with this name is already enrolled. Approving revokes its certificate.") : null,
      ],
      more: [enrollFacts(p, false)],
      reason: agentSays(p),
      controls: [this.organised() ? h("p", { class: "muted admit-hint" }, "Joining alone lets it ask for nothing: “Let it join…” also offers to admit it to an organisation, in the same confirmation.") : null],
      actions: [
        h("button", { class: "btn deny", type: "button", on: { click: () => this.sheet.openDeny(p) } }, "Refuse…"),
        h("button", { class: "btn approve", type: "button", on: { click: () => this.sheet.openApprove(p) } }, "Let it join…"),
      ],
    });
    return el;
  }

  private standingRow(a: StandingApproval): HTMLElement {
    if (a.kind === "cloudflare") {
      const v = cfView(a.scope, a.scope_params, a.mode, true);
      return h(
        "article",
        { class: "row cloudflare", "data-id": a.id },
        scopeHeading(a.scoped_facts),a.indefinite?h('strong',null,'INDEFINITE standing approval — until revoked'):null,
        v.heading,
        v.problem ? h("p", { class: "warn" }, vt(v.problem)) : null,
        h(
          "dl",
          { class: "facts" },
          cfItemFacts(a.scoped_facts, a.item),
          fact("Scope", h("span", { class: "mono" }, vt(a.scope ?? "?"))),
          v.pairs.map(([label, val]) => fact(label, h("bdi", { class: "param" }, vt(val)))),
          fact("Mode", vt(modeWords(a.mode))),
          fact("For host", h("bdi", { class: "host-name" }, vt(a.requesting_host))),
          fact("Each grant", `up to ${duration(a.max_ttl_seconds)}`),
          a.indefinite?fact('Ends','On revocation'):fact("Ends in", until(a.expires_at)),
          fact("Used", a.uses === 1 ? "once" : `${a.uses} times`),
        ),
        h("div", { class: "actions" }, h("button", { class: "btn deny", type: "button", on: { click: () => this.sheet.openRevoke(targetForStanding(a)) } }, "Revoke…")),
      );
    }
    return h(
      "article",
      { class: "row", "data-id": a.id },
      targetLine(a.login_user, a.target_host, true),
      h(
        "dl",
        { class: "facts" },
        fact("For host", h("bdi", { class: "host-name" }, vt(a.requesting_host))),
        fact("Each grant", `up to ${duration(a.max_ttl_seconds)}`),
        fact("Ends in", until(a.expires_at)),
        fact("Used", a.uses === 1 ? "once" : `${a.uses} times`),
      ),
      h("div", { class: "actions" }, h("button", { class: "btn deny", type: "button", on: { click: () => this.sheet.openRevoke(targetForStanding(a)) } }, "Revoke…")),
    );
  }

  private grantRow(g: GrantSummary): HTMLElement {
    if (g.kind === "cloudflare") {
      const v = cfView(g.scope, g.scope_params, g.mode, true);
      const admin = g.scope === "cf.admin";
      return h(
        "article",
        { class: `row cloudflare${admin ? " cf-admin" : ""}`, "data-id": g.id },
        scopeHeading(g.scoped_facts),g.indefinite?h('strong',null,'INDEFINITE access — until revoked'):null,
        admin ? h("p", { class: "breakglass", role: "note" }, "BREAK-GLASS access is active.") : null,
        v.heading,
        v.problem ? h("p", { class: "warn" }, vt(v.problem)) : null,
        h(
          "dl",
          { class: "facts" },
          g.requesting_host ? fact("Held by", h("bdi", { class: "host-name" }, vt(g.requesting_host))) : null,
          cfItemFacts(g.scoped_facts, g.item),
          fact("Kind", "Cloudflare ", h("span", { class: "mono" }, vt(g.scope ?? "?"))),
          v.pairs.map(([label, val]) => fact(label, h("bdi", { class: "param" }, vt(val)))),
          fact("Mode", vt(modeWords(g.mode))),
          g.indefinite?fact('Ends','On revocation'):fact("Ends in", until(g.not_after)),
        ),
        h("div", { class: "actions" }, h("button", { class: "btn deny", type: "button", on: { click: () => this.sheet.openRevoke(targetForGrant(g)) } }, "Revoke…")),
      );
    }
    return h(
      "article",
      { class: "row", "data-id": g.id },
      targetLine(g.login_user ?? "?", g.target_host ?? "?", true),
      // source_address = false: the certificate works from any address until it expires.
      g.not_address_bound ? h("p", { class: "warn grant-unbound" }, "NOT bound to the requesting host's address: a copy of this certificate works from anywhere until it expires.") : null,
      h(
        "dl",
        { class: "facts" },
        g.requesting_host ? fact("Held by", h("bdi", { class: "host-name" }, vt(g.requesting_host))) : null,
        fact("Kind", vt(kindLabel(g.kind))),
        fact("Ends in", until(g.not_after)),
      ),
      h("div", { class: "actions" }, h("button", { class: "btn deny", type: "button", on: { click: () => this.sheet.openRevoke(targetForGrant(g)) } }, "Revoke…")),
    );
  }
}

// ---- helpers ----

function normalise(s: UIState): UIState {
  const pending = [...(s.pending ?? [])].sort((a, b) => b.created_at.localeCompare(a.created_at));
  return { ...s, pending, standing: s.standing ?? [], recent: s.recent ?? [], grants: s.grants === undefined ? undefined : (s.grants ?? []) };
}

function section(name: string, title: string, listClass = "", extra?: Child): HTMLElement {
  return h(
    "section",
    { id: `sec-${name}`, class: "section", "aria-labelledby": `sec-${name}-h` },
    h("div", { class: "section-head" }, h("h2", { id: `sec-${name}-h` }, title, " ", h("span", { class: "count" })), extra),
    h("div", { class: listClass ? `list ${listClass}` : "list" }),
  );
}

const TRANSPORTS: Record<string, string> = {
  usb: "USB",
  nfc: "NFC",
  ble: "Bluetooth",
  internal: "built in",
  hybrid: "phone (QR code)",
  "smart-card": "smart card",
};

function transportLabel(t: string): string {
  return own(TRANSPORTS, t) ?? vt(t);
}

function fact(label: string, ...value: Child[]): Child[] {
  return [h("dt", null, label), h("dd", null, ...value)];
}

function targetLine(user: string, host: string, small = false): HTMLElement {
  return h(
    "h3",
    { class: small ? "target small" : "target" },
    h("bdi", { class: "user" }, vt(user)),
    h("span", { class: "at" }, "@"),
    h("bdi", { class: "host" }, vt(host)),
  );
}

interface CFView {
  scope: CFScopeDesc | undefined;
  pairs: Array<[string, string]>;
  unusual: string[];
  heading: HTMLElement;
  /** Why this page won't sign an approval for it (unknown scope, bad parameters). */
  problem?: string;
}

/** A Cloudflare scope + canonical parameters as a heading in this page's own words. */
function cfView(scopeName: string | undefined, scopeParams: string | undefined, mode: string | undefined, small = false): CFView {
  const scope = cfScope(scopeName);
  let params: Record<string, string> = {};
  let problem: string | undefined;
  try {
    params = parseScopeParams(scopeParams ?? "");
  } catch (e) {
    problem = `${(e as Error).message}: this page won't sign it.`;
  }
  if (!scope) problem = `This page has no description of the Cloudflare scope "${scopeName ?? ""}", so it won't sign it.`;
  const cls = small ? "target cf small" : "target cf";
  const heading = scope
    ? h("h3", { class: cls }, renderParts(sentenceCase(scope.phrase(params))), mode === "token" ? h("span", { class: "muted mode-tag" }, " (API token)") : null)
    : h("h3", { class: cls }, "Unknown Cloudflare scope ", h("bdi", { class: "val" }, vt(scopeName ?? "?")));
  return { scope, pairs: paramPairs(scope, params), unusual: scope ? unusualParams(scope, params) : [], heading, problem };
}

/** The guard rails a cf.call request passes ("+"-joined; "" for none or unreadable params). */
function overridesOf(scopeParams: string | undefined): string {
  try {
    return parseScopeParams(scopeParams ?? "")["override"] ?? "";
  } catch {
    return "";
  }
}

function cfRisk(r: string | undefined): string {
  return r && (CF_RISKS as readonly string[]).includes(r) ? r : "high";
}

function riskBadge(risk: string): HTMLElement {
  return h("span", { class: `badge risk-${cfRisk(risk)}` }, riskLabel(cfRisk(risk)));
}

function modeWords(mode: string | undefined): string {
  if (mode === "token") return "Real API token";
  if (mode === "proxy") return "Through the aqmas proxy";
  return mode ?? "?";
}

/** Token mode: what the minted token can do (server's words) and this page's own warning. */
function tokenBox(cf: PendingCloudflare, scope: CFScopeDesc | undefined): HTMLElement {
  const own = scope?.tokenNote?.(cf.params ?? {});
  return h(
    "div",
    { class: "token-box", role: "group", "aria-label": "API token details" },
    h("p", { class: "token-label" }, "A real API token leaves aqmas"),
    h("p", null, "Guard rails and snapshots don't apply to it. It expires with the grant and is deleted at Cloudflare on revoke."),
    own ? h("p", { class: "warn" }, own) : null,
    cf.permissions?.length ? [h("p", { class: "muted" }, "Token permissions (from aqmas):"), h("ul", { class: "perms" }, cf.permissions.map((x) => h("li", null, vt(x))))] : null,
    cf.notes?.length ? h("ul", { class: "notes" }, cf.notes.map((x) => h("li", null, vt(x)))) : null,
  );
}

/** What the scope allows and doesn't (this page's words), plus the server's own description. */
function scopeDetails(scope: CFScopeDesc | undefined, cf: PendingCloudflare | undefined): HTMLElement | null {
  if (!scope && !cf?.description) return null;
  return h(
    "details",
    { class: "scope-details" },
    h("summary", null, "What this allows"),
    scope ? [h("p", { class: "muted" }, "Can:"), h("ul", null, scope.can.map((x) => h("li", null, x))), h("p", { class: "muted" }, "Cannot:"), h("ul", null, scope.cannot.map((x) => h("li", null, x)))] : null,
    cf?.title || cf?.description ? h("p", { class: "server-says" }, h("span", { class: "muted" }, "aqmas catalogue: "), vt(cf.title), cf.title && cf.description ? ". " : "", vt(cf.description)) : null,
  );
}

function enrollFacts(p: PendingItem, withRef = true): HTMLElement {
  const e = p.enrollment;
  return h(
    "dl",
    { class: "facts" },
    fact('Enrollment class',h('strong',{class:e?.class==='owner-device'?'warn':''},vt(e?.class))),
    e?.class==='owner-device' ? fact('Owner policy',`SSH certificates up to ${duration(e.max_ssh_seconds)}; standing approvals up to ${hours(e.max_standing_hours)}.`) : null,
    e?.replaces_existing ? fact('Replaces enrollment',h('bdi',null,vt(e.replaces_id))) : null,
    fact("Connecting from", h("span", { class: "addr" }, vt(p.requesting_address))),
    e?.csr_fingerprint ? fact("Client key", h("span", { class: "mono" }, vt(e.csr_fingerprint))) : null,
    e?.ssh_host_key_fingerprints?.length ? fact("SSH host keys (self-reported)", e.ssh_host_key_fingerprints.map((f) => h("span", { class: "mono block" }, vt(f)))) : null,
    fact("Asked", since(p.created_at)),
    withRef ? fact("Ref", h("span", { class: "mono" }, vt(refCode(p.id)))) : null,
  );
}

function until(iso: string | number): HTMLElement {
  const ms = typeof iso === "number" ? iso : new Date(iso).getTime();
  const t = h("time", { class: "countdown", "data-until": String(ms), datetime: Number.isFinite(ms) ? new Date(ms).toISOString() : "" });
  updateCountdown(t, Date.now());
  return t;
}

function since(iso: string): HTMLElement {
  const ms = new Date(iso).getTime();
  const t = h("time", { "data-since": String(ms), datetime: iso });
  t.textContent = ago(ms);
  return t;
}

function updateCountdown(t: HTMLElement, now: number): void {
  const ms = Number(t.dataset["until"]);
  const left = ms - now;
  t.textContent = countdown(ms, now);
  t.classList.toggle("soon", left > 0 && left < 60_000);
  t.classList.toggle("over", left <= 0);
}

/** Render description parts: canonical values isolated in <bdi>, our words as plain text. */
/** What a ready card's passkey signs, from the prepared and checked text (decision
 * 261210-140000-01): the same parts as the sheet's confirmation. */
function signedDetails(p: PreparedAction, who: Child = null): Child[] {
  const d = p.description;
  return [
    h("p", { class: "headline pos" }, renderParts(d.headlineParts)),
    p.canonical.kind === "exec" ? execConfirmBlock(execFacts(p.canonical), p.target.stdin) : null,
    d.details?.length ? h("ul", { class: "cf-details" }, d.details.map((line) => h("li", null, renderParts(line)))) : null,
    d.standingParts ? h("p", { class: "warn" }, renderParts(d.standingParts)) : null,
    d.warnings.map((w) => h("p", { class: "warn" }, vt(w))),
    p.open ? opensList(p.open.lines) : null,
    who,
    h("dl", { class: "facts" }, d.fields.map(([k, v]) => fact(k, h("span", { class: "mono" }, vt(v))))),
    h("p", { class: "validity muted" }, "Valid for ", until(p.validUntil), "; prepared again before it runs out."),
  ];
}

function renderParts(parts: Part[]): Child[] {
  return parts.map((p) => (typeof p === "string" ? p : h("bdi", { class: "val" }, vt(p.value))));
}

/** The item a scoped request is about (its description is shown as context). */
function setOf(p: PendingItem): string | undefined {
  const id = p.scoped_facts?.set_id;
  return typeof id === "string" ? id : undefined;
}

/** The untrusted, agent-written part of a request, visibly fenced off. */
function agentSays(p: PendingItem): HTMLElement {
  const r = p.requester ?? { tool: "", user: "" };
  const meta: Child[] = [];
  const add = (label: string, v: unknown) => {
    if (v === undefined || v === null || v === "" || v === 0) return;
    meta.push(h("dt", null, label), h("dd", { dir: "ltr" }, vt(v)));
  };
  add("Tool", r.tool);
  add("User", r.user);
  add("Directory", r.cwd);
  add("Session", r.session_id);
  add("PID", r.pid);
  return reasonBox(p.reason, meta);
}

function isNegative(action: string): boolean {
  return action === "deny" || action === "revoke" || action === "remove";
}

function passkeySummary(p: PasskeyInfo): HTMLElement {
  return h(
    "div",
    { class: "summary pk-head" },
    h("span", { class: "pk-icon" }, passkeyIcon(p.icon)),
    h("div", { class: "pk-names" }, h("p", { class: "pk-name" }, h("bdi", null, vt(p.nickname))), h("p", { class: "pk-auth" }, vt(p.authenticator))),
  );
}

/** A labelled nickname input with a hint and an error line. */
function nicknameField(id: string, value: string, placeholder: string) {
  const input = h("input", {
    id,
    type: "text",
    class: "text",
    value,
    autocomplete: "off",
    spellcheck: "false",
    maxlength: "64",
    enterkeyhint: "go",
    placeholder: placeholder || undefined,
    "data-autofocus": "",
    "aria-describedby": `${id}-hint ${id}-err`,
  });
  const error = h("p", { class: "error", id: `${id}-err`, role: "alert" });
  input.addEventListener("input", () => (error.textContent = ""));
  const field = (label: string, hint: string) =>
    h("div", { class: "field" }, h("label", { for: id }, label), input, h("p", { class: "hint muted", id: `${id}-hint` }, hint));
  return { input, error, field };
}

/** What an admission admits to what, read from the text the passkey signs (never from the
 * page's own state): the host, the organisation and the services it may then ask for. */
function admissionSummary(plan: string | undefined): HTMLElement | null {
  let p: { organisation?: { title?: unknown; slug?: unknown }; host?: { name?: unknown; class?: unknown; fingerprint?: unknown; enrollment?: unknown }; admitted_services?: { title?: unknown; sets?: unknown[] }[]; auto_access?: unknown[] };
  try {
    p = JSON.parse(plan ?? "");
  } catch {
    return null;
  }
  const text = (v: unknown) => vt(typeof v === "string" ? v : "?");
  const services = Array.isArray(p.admitted_services) ? p.admitted_services : [];
  const auto = Array.isArray(p.auto_access) ? p.auto_access.length : 0;
  return h(
    "dl",
    { class: "facts admission-summary" },
    // An admission that rides on an enrolment approval names no host: the headline names it.
    p.host
      ? [
          fact("Host", h("bdi", { class: "host-name" }, text(p.host?.name))),
          fact("Class", h("bdi", null, text(p.host?.class))),
          fact("Client certificate", h("bdi", { class: "mono" }, text(p.host?.fingerprint))),
          fact("Enrollment", h("bdi", { class: "mono" }, text(p.host?.enrollment))),
        ]
      : null,
    fact("Admitted to", h("span", null, h("bdi", null, text(p.organisation?.title)), " ", h("span", { class: "mono muted" }, text(p.organisation?.slug)))),
    fact("May then ask for", services.length ? h("span", null, services.map((v, i) => [i ? ", " : "", h("bdi", null, text(v.title)), ` (${Array.isArray(v.sets) ? v.sets.length : 0})`])) : "nothing yet: the organisation has no services"),
    fact("Granted without asking", auto ? `${auto} automatic scope${auto === 1 ? "" : "s"} (listed in the signed text below)` : "nothing"),
  );
}

// ---- the decision sheet ----

type Step = "choose" | "working" | "confirm" | "signing" | "create" | "done" | "error";

/** The server accepted the signature but reports a request or enrolment in another state than
 * the one signed. */
function statusMismatch(p: PreparedAction, res: unknown): { status: string; want: string } | null {
  const c = p.canonical;
  const expected: Record<string, string> = { approve: "approved", deny: "denied" };
  const want = c.object === "request" || c.object === "enrollment" ? own(expected, String(c.action)) : undefined;
  const r = (res && typeof res === "object" ? res : {}) as { status?: unknown };
  const status = typeof r.status === "string" ? r.status : undefined;
  return want && status && status !== want ? { status, want } : null;
}


class Sheet {
  private dlg: HTMLDialogElement;
  private body: HTMLElement;
  private step: Step | null = null;
  private target: ActionTarget | null = null;
  private prepared: PreparedAction | null = null;
  /** Nickname chosen for a passkey being added ("" = let the server name it). */
  private goneNote: HTMLElement | null = null;
  private retry: (() => void) | null = null;
  /** What to sign instead when this passkey cannot sign the prepared action (see Sign). */
  private fallback: Fallback | null = null;
  /** Said above the confirmation: why this is not what was first prepared. */
  private note: string | null = null;
  /** The approval's choices, on the confirmation (a change prepares again). */
  private controls: HTMLElement | null = null;
  /** Called once a tap started from a ready card is over: true when it went through. */
  private settled: ((ok: boolean) => void) | null = null;
  /** A changed choice on the confirmation is being prepared: its confirm stays off. */
  private rechoosing = false;
  /** Bumped whenever a flow starts or the sheet closes; async results for an older flow are
   * dropped so they can never draw over (or act in) a different flow. */
  private seq = 0;
  /** What had focus when the sheet opened: focus goes back there (or near it) on close. */
  private from: FocusMark | null = null;

  constructor(private app: App) {
    this.body = h("div", { class: "sheet-body" });
    this.dlg = h("dialog", { class: "sheet", "aria-labelledby": "sheet-title" }, this.body) as HTMLDialogElement;
    this.dlg.addEventListener("cancel", (e) => {
      // Escape / Android back: not while a signed action is in flight.
      if (this.busy()) e.preventDefault();
    });
    this.dlg.addEventListener("close", () => {
      this.seq++;
      this.step = null;
      this.prepared = null;
      this.target = null;
      this.retry = null;
      // The browser returns focus to the opener; when that button was redrawn or its card
      // decided meanwhile, focus would fall to <body>.
      const from = this.from;
      this.from = null;
      const at = document.activeElement;
      if (from && (!at || at === document.body || this.dlg.contains(at))) this.app.refocus(from);
    });
    document.body.appendChild(this.dlg);
  }

  private busy(): boolean {
    return this.step === "signing";
  }

  close(force = false): void {
    if (!this.dlg.open) return;
    if (this.busy() && !force) return;
    this.dlg.close();
  }

  /** Start a new flow: returns its sequence number. */
  private begin(target: ActionTarget): number {
    this.seq++;
    this.target = target;
    this.prepared = null;
    this.retry = null;
    this.fallback = null;
    this.note = null;
    this.controls = null;
    this.rechoosing = false;
    if (!this.dlg.open) {
      this.from = focusMark(document.activeElement);
      this.render();
      this.dlg.showModal();
    }
    return this.seq;
  }

  private current(seq: number): boolean {
    return seq === this.seq && this.dlg.open;
  }

  private render(...content: Child[]): void {
    this.goneNote = h("p", { class: "warn", role: "status", hidden: true }, "This is no longer waiting: it was decided elsewhere, withdrawn, revoked or expired.");
    replace(this.body, this.goneNote, ...content);
    const first = this.body.querySelector<HTMLElement>("[data-autofocus]") ?? this.body.querySelector<HTMLElement>("button");
    first?.focus();
    this.tick(Date.now());
  }

  tick(now: number): void {
    if (!this.dlg.open || !this.target) return;
    const gone = this.step !== "done" && this.step !== "signing" && this.app.stillLive(this.target) === false;
    if (this.goneNote) this.goneNote.hidden = !gone;
    if (this.step === "confirm" && this.prepared) {
      const btn = this.body.querySelector<HTMLButtonElement>("button.confirm");
      const expired = now > this.prepared.validUntil;
      if (btn) btn.disabled = expired || gone || this.rechoosing;
      if (expired) {
        const note = this.body.querySelector(".validity");
        if (note) note.textContent = "This confirmation has expired. Start again to get a fresh one.";
      }
    }
  }

  /** Which passkeys can open what this tap needs (§4.4: a passkey without PRF cannot). */
  whoCanOpen(raw: string[], browsers: BrowserOpener[] = []): HTMLElement {
    const names = this.app.passkeyNames(raw);
    // Passkeys without PRF open only from a remembered browser (§13): name the browser, and
    // say when that is not this one.
    const elsewhere = browsers.filter((b) => !b.here && !raw.includes(b.credential_id));
    const away = [...new Set(elsewhere.map((b) => b.credential_id))].map((c) => `${vt(this.app.passkeyNames([c])[0] ?? "a passkey")} only from ${elsewhere.filter((b) => b.credential_id === c).map((b) => `“${vt(b.label)}”`).join(" or ")}`);
    const note = away.length ? h("span", { class: "not-here" }, ` Not from this browser: ${away.join("; ")}. If this browser was remembered, its key is gone: enable it again in Security → Passkeys.`) : null;
    if (!raw.length) return h("p", { class: "warn" }, away.length ? "No passkey can open these buckets from this browser: this works only while they are already open." : "No passkey can open these buckets: this works only while they are already open.", note);
    const here = browsers.filter((b) => b.here && raw.includes(b.credential_id)).map((b) => b.credential_id);
    const words = names.length ? `A passkey that can open them: ${raw.map((r) => { const n = this.app.passkeyNames([r])[0]; return n ? vt(n) + (here.includes(r) ? " (with this remembered browser)" : "") : ""; }).filter(Boolean).join(", ")}. Another passkey only approves if they are already open.` : "Only some of your passkeys can open them.";
    return h("p", { class: "muted" }, words, note);
  }

  private cancelButton(): HTMLButtonElement {
    return h("button", { class: "btn", type: "button", on: { click: () => this.close() } }, "Cancel");
  }

  private summary(p: PendingItem): HTMLElement {
    if (p.kind === "enrollment") {
      return h(
        "div",
        { class: "summary" },
        h("p", { class: "target" }, h("bdi", { class: "host" }, vt(p.requesting_host))),
        p.enrollment?.replaces_existing ? h("p", { class: "warn" }, "A host with this name is already enrolled. Approving revokes its certificate.") : null,
        enrollFacts(p),
      );
    }
    if (p.kind === "bastion") return bastionSummary(p);
    if (p.kind === "exec") return execSummary(p);
    if (p.kind === "cloudflare") {
      const cf = p.cloudflare;
      const v = cfView(cf?.scope, cf?.scope_params, cf?.mode);
      return h(
        "div",
        { class: "summary" },
        cf?.scope === "cf.admin" ? h("p", { class: "breakglass", role: "note" }, "BREAK-GLASS: full Cloudflare access, everything except the deny-list.") : null,
        v.heading,
        h("dl", { class: "facts" }, v.pairs.map(([label, val]) => fact(label, h("bdi", { class: "param" }, vt(val)))), fact("Mode", vt(modeWords(cf?.mode)))),
        h("p", null, "Cloudflare requested by ", h("bdi", { class: "host-name" }, vt(p.requesting_host)), " ", h("span", { class: "addr" }, vt(p.requesting_address))),
      );
    }
    return h(
      "div",
      { class: "summary" },
      targetLine(p.ssh?.login_user ?? "?", p.ssh?.target_host ?? "?"),
      h("p", null, `${kindLabel(p.kind)} requested by `, h("bdi", { class: "host-name" }, vt(p.requesting_host)), " ", h("span", { class: "addr" }, vt(p.requesting_address))),
    );
  }

  openApprove(p: PendingItem): void {
    const target = targetForPending(p);
    const seq = this.begin(target);
    const again = () => this.openApprove(p);
    this.step = "choose";
    if (p.kind === "enrollment") {
      this.chooseEnrollment(seq, p, target, again);
      return;
    }
    if (p.kind === "bastion") {
      this.chooseBastion(seq, p, again);
      return;
    }
    // The choices sit on the confirmation itself (decision 261210-140000-01): it opens with
    // the requested duration and no auto-approval already prepared; a change prepares again.
    const c = approveChoices(p, "sheet");
    this.controls = c.el;
    c.el?.addEventListener("change", () => this.rechoose(c.read));
    void this.prepare(seq, target, c.read(), again);
  }

  /** Letting a host join, and (once organisations are in use) admitting it in the same go.
   * The admission is the ordinary signed catalogue change, proposed straight after the
   * enrolment approval: two confirmations, each over its own unchanged text. */
  private chooseEnrollment(seq: number, p: PendingItem, target: ActionTarget, again: () => void): void {
    const draw = (cat: Catalogue | null, failed: boolean) => {
      if (!this.current(seq)) return;
      this.step = "choose";
      const offer = admitOffer(cat);
      const name = () => h("bdi", null, vt(p.requesting_host));
      const error = h("p", { class: "error", role: "alert" });
      let read: () => string | null | undefined = () => null; // an org id, null = not now, undefined = not chosen yet
      let fieldset: HTMLElement | null = null;
      if (offer.orgs.length === 1) {
        const o = offer.orgs[0]!;
        const box = h("input", { type: "checkbox", name: "admit", value: o.id, checked: true });
        read = () => (box.checked ? o.id : null);
        fieldset = h("fieldset", { class: "admit-choice" }, h("legend", null, "Admission"), h("label", { class: "check" }, box, " Also admit ", name(), " to ", h("bdi", null, vt(o.title))));
      } else if (offer.orgs.length > 1) {
        const radio = (value: string, ...label: Child[]) => h("label", { class: "check" }, h("input", { type: "radio", name: "admit", value }), " ", ...label);
        fieldset = h(
          "fieldset",
          { class: "admit-choice" },
          h("legend", null, "Also admit ", name(), " to an organisation?"),
          offer.orgs.map((o) => radio(o.id, h("bdi", null, vt(o.title)), " ", h("span", { class: "mono muted" }, vt(o.slug)))),
          radio("", "Not now"),
        );
        const set = fieldset;
        read = () => {
          const v = set.querySelector<HTMLInputElement>("input:checked")?.value;
          return v === undefined ? undefined : v || null;
        };
        set.addEventListener("change", () => (error.textContent = ""));
      }
      const go = h("button", { class: "btn approve", type: "button", "data-autofocus": "" }, "Continue");
      go.addEventListener("click", () => {
        const chosen = read();
        if (chosen === undefined) {
          error.textContent = "Choose an organisation to admit it to, or “Not now”.";
          return;
        }
        const org = offer.orgs.find((o) => o.id === chosen);
        // Joining and admitting are one signature (decision 261210-160000-01): the approval
        // carries the admission.
        void this.prepare(seq, org && cat ? { ...target, facts: { ...target.facts, plan: joinAdmitPlan(cat, org) } } : target, { action: "approve" }, again);
      });
      this.render(
        h("h2", { id: "sheet-title" }, "Let this host join?"),
        this.summary(p),
        this.app.organised()
          ? h("p", null, "Joining gives it a client certificate. It can ask for an organisation's credentials only once it is admitted to that organisation; configured automatic scopes and matching standing approvals may then grant access without another prompt.")
          : h("p", null, "It gets a client certificate and can ask for access. Configured automatic scopes and matching standing approvals may grant access without another prompt."),
        fieldset,
        fieldset ? h("p", { class: "hint muted" }, "Joining and admitting are one passkey confirmation, which shows exactly what is admitted to what. You can also admit it later under Hosts.") : null,
        failed ? h("p", { class: "warn" }, "The organisations could not be loaded, so admitting is not offered here. After it has joined, admit it under Hosts.") : null,
        this.app.organised() && !failed && !offer.orgs.length ? h("p", { class: "warn" }, "There is no organisation to admit it to yet. After it has joined, it can ask for nothing until you create one and admit it under Hosts.") : null,
        error,
        h("div", { class: "actions" }, this.cancelButton(), go),
      );
    };
    if (!this.app.organised()) {
      draw(null, false);
      return;
    }
    this.working("Let this host join?");
    this.app.freshCatalogue().then(
      (cat) => draw(cat, false),
      () => draw(null, true),
    );
  }

  /** A bastion session (bastion.ts): the card is read again before the challenge, so the
   * open-bucket list checked against the signed text is the current one. */
  private chooseBastion(seq: number, p: PendingItem, again: () => void): void {
    // A root session approved once (decision 261210-190000-01): straight to its confirmation,
    // with the first approval's choice.
    const first = p.bastion?.level === "root" ? p.bastion.first : undefined;
    if (first && Date.parse(first.until) > Date.now()) {
      this.confirmBastion(seq, p.id, { action: "confirm", ttl_seconds: first.ttl_seconds, ...(p.bastion?.sealed ? { closeBuckets: first.close_buckets } : {}) }, again);
      return;
    }
    const form = bastionChoice(p, () => {
      const { ttl, close } = form.read();
      this.working("Preparing confirmation");
      this.app.api.request(p.id).then(
        (fresh) => {
          if (!this.current(seq)) return;
          const target = targetForPending({ ...fresh, kind: "bastion" });
          const choice: ActionChoice = { action: "approve", ttl_seconds: ttl };
          if (target.facts.level === "root" && target.facts.sealed) choice.closeBuckets = close;
          void this.prepare(seq, target, choice, again);
        },
        (e) => {
          if (!this.current(seq)) return;
          this.retry = again;
          this.showError(e);
        },
      );
    });
    this.render(form.title, form.body, h("div", { class: "actions" }, this.cancelButton(), form.go));
  }

  /** A root session's second signature (decision 261210-190000-01): the request read again
   * (the open buckets are the ones now), then the confirmation of the same choice. */
  private confirmBastion(seq: number, id: string, choice: ActionChoice, again: () => void): void {
    this.working("Preparing step 2 of 2: confirm the root session");
    this.app.api.request(id).then(
      (fresh) => {
        if (!this.current(seq)) return;
        void this.prepare(seq, targetForPending({ ...fresh, kind: "bastion" }), choice, again);
      },
      (e) => {
        if (!this.current(seq)) return;
        this.retry = again;
        this.showError(e);
      },
    );
  }

  /** A choice on the confirmation changed: prepare that choice (the latest change wins). */
  private rechoose(read: () => ActionChoice): void {
    if (!this.target || !this.dlg.open || (this.step !== "confirm" && this.step !== "working")) return;
    const seq = ++this.seq;
    this.rechoosing = true;
    void this.prepare(seq, this.target, read(), this.retry ?? undefined, true);
  }

  /** "Approve with passkey" on a ready card: the text was prepared and checked before the
   * click, so the passkey prompt starts inside it. The sheet shows the wait and the result
   * (or the error, with Start again) as for any confirmation. */
  tapPrepared(p: PreparedAction, settled: (ok: boolean) => void, again: () => void): void {
    const seq = this.begin(p.target);
    this.prepared = p;
    this.retry = again;
    this.settled = settled;
    this.step = "confirm";
    this.confirm(seq, p, h("button", { type: "button" }));
  }

  openDeny(p: PendingItem): void {
    const target = targetForPending(p);
    void this.prepare(this.begin(target), target, { action: "deny" });
  }

  openRevoke(target: ActionTarget): void {
    void this.prepare(this.begin(target), target, { action: "revoke" });
  }

  openUpdate(target: ActionTarget): void {
    void this.prepare(this.begin(target),target,{action:'approve'});
  }
  openMigration(target:ActionTarget):void{void this.prepare(this.begin(target),target,{action:'activate'});}
  /** `fallback` goes with every retry of this flow ("Start again" after a dismissed prompt,
   * an expired confirmation or a 409), so the keyless way out is never lost; `note` is said
   * above the confirmation. */
  openCatalogue(target: ActionTarget, choice: ActionChoice, fallback?: Fallback, note?: string): void {
    const seq = this.begin(target);
    this.fallback = fallback ?? null;
    this.note = note ?? null;
    void this.prepare(seq, target, choice, () => this.openCatalogue(target, choice, fallback, note));
  }

  openAddPasskey(): void {
    const target: ActionTarget = { ...PASSKEY_TARGET };
    const seq = this.begin(target);
    this.step = "choose";
    const { input, error, field } = nicknameField("pk-new-name", "", "e.g. YubiKey on keyring");
    const go = h("button", { class: "btn approve", type: "button" }, "Continue");
    const submit = () => {
      const name = input.value.trim();
      const problem = name ? nicknameProblem(name) : null;
      if (problem) {
        error.textContent = problem;
        input.focus();
        return;
      }
      void this.prepare(seq, target, { action: "add", nickname: name }, () => this.openAddPasskey());
    };
    go.addEventListener("click", submit);
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") submit();
    });
    this.render(
      h("h2", { id: "sheet-title" }, "Add a passkey"),
      h("p", null, "First confirm with a passkey you already have. Then create the new one, on this device or another (the browser offers a QR code or a security key)."),
      field("Name (optional)", "Leave it empty to name it after its password manager or key, like “Bitwarden”."),
      error,
      h("div", { class: "actions" }, this.cancelButton(), go),
    );
  }

  openRename(p: PasskeyInfo): void {
    const target = targetForPasskey(p);
    const seq = this.begin(target);
    this.step = "choose";
    const { input, error, field } = nicknameField("pk-rename", p.nickname, "");
    const go = h("button", { class: "btn approve", type: "button" }, "Continue");
    const submit = () => {
      const name = input.value.trim();
      const problem = nicknameProblem(name) ?? (name === p.nickname ? "That is already its name." : null);
      if (problem) {
        error.textContent = problem;
        input.focus();
        return;
      }
      void this.prepare(seq, target, { action: "rename", nickname: name }, () => this.openRename(p));
    };
    go.addEventListener("click", submit);
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") submit();
    });
    this.render(
      h("h2", { id: "sheet-title" }, "Rename passkey"),
      passkeySummary(p),
      field("New name", "Names are unique. Pick one that tells you where the passkey lives."),
      error,
      h("div", { class: "actions" }, this.cancelButton(), go),
    );
    input.select();
  }

  openRemove(p: PasskeyInfo): void {
    const target = targetForPasskey(p);
    const seq = this.begin(target);
    if (!p.current) {
      void this.prepare(seq, target, { action: "remove" }, () => this.openRemove(p));
      return;
    }
    this.step = "choose";
    const go = h("button", { class: "btn deny", type: "button" }, "Continue");
    go.addEventListener("click", () => void this.prepare(seq, target, { action: "remove" }, () => this.openRemove(p)));
    this.render(
      h("h2", { id: "sheet-title" }, "Remove the passkey you signed in with?"),
      passkeySummary(p),
      h("p", { class: "warn" }, "You signed in with this passkey. Removing it signs you out here; sign in again with another passkey."),
      h("div", { class: "actions" }, this.cancelButton(), go),
    );
  }

  private working(text: string): void {
    this.step = "working";
    this.render(h("h2", { id: "sheet-title" }, text), h("p", { class: "spinner", role: "status" }, "Working…"), h("div", { class: "actions" }, this.cancelButton()));
  }

  private async prepare(seq: number, target: ActionTarget, choice: ActionChoice, retry?: () => void, quiet = false): Promise<void> {
    if (!this.current(seq)) return;
    this.retry = retry ?? (() => void this.prepare(this.begin(target), target, choice));
    // A changed choice on the confirmation: the screen stays (with its controls) until the new
    // text is here; only its confirm button waits.
    if (quiet) for (const b of this.body.querySelectorAll<HTMLButtonElement>("button.confirm")) b.disabled = true;
    else this.working("Preparing confirmation");
    try {
      const p = await prepareAction(this.app.api, target, choice);
      if (!this.current(seq)) return;
      this.prepared = p;
      this.showConfirm(seq, p);
    } catch (e) {
      if (!this.current(seq)) return;
      this.showError(e);
    }
  }

  private showConfirm(seq: number, p: PreparedAction): void {
    this.step = "confirm";
    this.rechoosing = false;
    // A choice being changed with the keyboard keeps its focus through the redraw.
    const keep = this.controls?.contains(document.activeElement) ? (document.activeElement as HTMLElement) : null;
    const d = p.description;
    const negative = isNegative(p.choice.action);
    const removingCurrent = p.canonical.object === "passkey" && p.canonical.action === "remove" && this.app.isCurrentPasskey(p.target.id);
    // Root on the bastion: the red block, drawn from the signed text only.
    // Both signatures of a root session get the red block; the second issues the certificate.
    const rootFacts = d.bastion && d.bastion.level === "root" && (d.bastion.action === "approve" || d.bastion.action === "confirm") ? d.bastion : undefined;
    const confirm = h("button", { class: `btn confirm big ${negative ? "deny" : "approve"}${rootFacts ? " root" : ""}`, type: "button", "data-autofocus": "" }, rootFacts ? (rootFacts.action === "confirm" ? "Confirm root session with passkey (2 of 2)" : "Approve root session with passkey (1 of 2)") : "Confirm with passkey");
    // Refusing what an agent asked for: an optional reason it is shown (not signed).
    const reason = p.canonical.action === "deny" && ["request", "enrollment", "org_request"].includes(p.target.object) ? reasonField() : null;
    confirm.addEventListener("click", () => {
      p.note = reason?.value() || undefined;
      this.confirm(seq, p, confirm);
    });
    const loud = d.breakGlass && !negative;
    // The close choice is part of what is signed: changing it asks for a fresh challenge.
    const rootBlock = rootFacts ? rootConfirmBlock(rootFacts, (close) => { const retry = this.retry ?? undefined; void this.prepare(this.begin(p.target), p.target, { ...p.choice, closeBuckets: close }, retry); }) : null;
    const warnings = rootFacts ? d.warnings.filter((w) => w.includes("unusual characters")) : d.warnings;
    const rootActive = !!p.open && this.app.rootUntil() > 0;
    this.render(
      h("h2", { id: "sheet-title" }, rootFacts ? "Root on the bastion: check, then confirm" : loud ? "Break-glass: check, then confirm" : "Check, then confirm"),
      this.note ? h("p", { class: "warn sheet-note", role: "note" }, vt(this.note)) : null,
      // Joining with its admission (one signature): what it is admitted to, from the signed plan.
      p.canonical.object === "enrollment" && typeof p.canonical.plan === "string" ? admissionSummary(p.canonical.plan) : null,
      rootBlock,
      this.controls,
      d.risk ? h("p", { class: "card-top" }, h("span", { class: "kind" }, "Cloudflare"), riskBadge(d.risk)) : null,
      h("p", { class: `headline ${negative ? "neg" : "pos"}${loud || rootFacts ? " loud" : ""}` }, renderParts(d.headlineParts)),
      p.canonical.kind === "exec" ? execConfirmBlock(execFacts(p.canonical), p.target.stdin) : null,
      d.details?.length ? h("ul", { class: "cf-details" }, d.details.map((line) => h("li", null, renderParts(line)))) : null,
      d.standingParts ? h("p", { class: "warn" }, renderParts(d.standingParts)) : null,
      warnings.map((w, i) => h("p", { class: loud && i === 0 ? "breakglass" : "warn" }, vt(w))),
      rootActive ? h("p", { class: "breakglass", role: "note" }, "A root certificate for the bastion is valid right now: what this approval opens is readable by that session.") : null,
      p.canonical.plan ? h('dl',{class:'facts'},d.fields.map(([k,v])=>fact(vt(k),h('bdi',null,vt(v))))) : null,
      removingCurrent ? h("p", { class: "warn" }, "This is the passkey you signed in with: you will be signed out here.") : null,
      p.open ? opensList(p.open.lines) : null,
      p.open ? this.whoCanOpen(p.open.canOpen, p.open.browsers) : null,
      h(
        "details",
        { class: "signed" },
        h("summary", null, "Exactly what your passkey signs"),
        h("dl", { class: "facts" }, d.fields.map(([k, v]) => fact(k, h("span", { class: "mono" }, vt(v))))),
      ),
      reason?.el ?? null,
      h("p", { class: "validity muted" }, "Valid for ", until(p.validUntil)),
      h("div", { class: "actions" }, this.cancelButton(), confirm),
    );
    keep?.focus({ preventScroll: true });
  }

  /** Runs inside the tap: the passkey prompt starts before any other await. */
  private confirm(seq: number, p: PreparedAction, btn: HTMLButtonElement): void {
    const settled = this.settled;
    this.settled = null;
    if (!this.current(seq) || this.step !== "confirm" || Date.now() > p.validUntil) {
      settled?.(false);
      return;
    }
    btn.disabled = true;
    const isAdd = p.target.object === "passkey" && p.canonical.action === "add";
    // Both start with auth.get(...) synchronously, i.e. still inside the user gesture.
    const run = isAdd ? authorizeAddPasskey(this.app.api, this.app.auth, p) : completeAction(this.app.api, this.app.auth, p);
    // From here the signed action may reach the server: no Cancel, no Escape, until it settles.
    this.step = "signing";
    this.render(
      h("h2", { id: "sheet-title" }, "Waiting for your passkey"),
      h("p", { class: `headline ${isNegative(p.choice.action) ? "neg" : "pos"}` }, renderParts(p.description.headlineParts)),
      h("p", { class: "spinner", role: "status" }, "Confirm on your device. This closes by itself."),
    );
    // What this flow knew when it was signed: a page change can close the sheet (and reset it)
    // while the passkey is still out, and the result is still reported.
    const fallback = this.fallback;
    run.then(
      (res) => {
        settled?.(true);
        if (this.step === "signing") this.step = "done";
        const change = res as Partial<PasskeyChange> | null;
        if (p.target.object === "passkey" && change && change.signed_out === true) {
          // The removed passkey was this session's: the server ended the session.
          this.app.signedOut(`Removed the passkey “${vt(p.canonical.nickname ?? "")}”. You signed in with it, so sign in again with another passkey.`);
          return;
        }
        this.app.changed();
        this.app.decided(p.target.id);
        if (!this.current(seq)) {
          // The sheet was closed under the signing (another page was opened): say what happened.
          if (isAdd) this.app.notify([h("p", null, h("strong", { class: "notice-word neg" }, "Not added:"), " the page changed before the new passkey was created. Start “Add a passkey” again.")]);
          else this.report(p, res);
          return;
        }
        if (isAdd) this.showCreatePasskey(seq, res as PreparedRegistration);
        else this.showDone(p, res);
      },
      (e) => {
        settled?.(false);
        this.app.changed();
        if (this.step === "signing") this.step = "error";
        if (!this.current(seq)) {
          this.reportError(p, e);
          return;
        }
        const then = afterFailure(fallback, e);
        if (then) {
          // Nothing was created: sign the fallback instead (its own text, its own tap).
          this.openCatalogue(then.next.target, then.next.choice, undefined, then.note);
          return;
        }
        this.showError(e);
      },
    );
  }

  private showCreatePasskey(seq: number, reg: PreparedRegistration): void {
    this.step = "create";
    const create = h("button", { class: "btn approve big", type: "button", "data-autofocus": "" }, "Create the new passkey");
    create.addEventListener("click", () => {
      if (!this.current(seq)) return;
      create.disabled = true;
      // The nickname was signed with the add action; the server uses exactly that.
      completeRegistration(this.app.api, this.app.auth, reg).then(
        (res) => {
          this.app.changed();
          this.app.decided();
          const pk = (res && typeof res === "object" ? (res as RegisterResult).passkey : undefined) ?? undefined;
          // No "Done" to tap: the sheet closes, the Passkeys list shows the new one, and the
          // notice says so (also when the sheet was closed meanwhile).
          if (this.current(seq)) {
            this.step = "done";
            this.close();
          }
          this.app.notify([
            h("p", null, h("strong", { class: "notice-word ok" }, "Passkey added."), " ", pk && typeof pk.nickname === "string" ? ["It's called ", h("bdi", { class: "val" }, vt(pk.nickname)), " (", vt(pk.authenticator || "Unknown authenticator"), "). "] : null, "You can now sign in and approve with it."),
          ]);
        },
        (e) => {
          if (this.current(seq)) this.showError(e);
          else this.reportError(null, e);
        },
      );
    });
    this.render(
      h("h2", { id: "sheet-title" }, "Create the new passkey"),
      h("p", null, "Approved. Now create the passkey, on this device or another one through the browser's options (QR code, security key)."),
      h("div", { class: "actions" }, this.cancelButton(), create),
    );
  }

  /** The action went through: the sheet closes by itself and the page-level notice says what
   * happened (the lists update too). No acknowledgement to tap (decision
   * 261130-233338-01-no-confirm-modal). Only the admission that follows an enrolment approval
   * stays in the sheet, because it is a second confirmation, not a result. */
  private showDone(p: PreparedAction, res: unknown): void {
    this.step = "done";
    const c = p.canonical;
    if (c.kind === "bastion" && c.level === "root" && c.action === "approve" && (res as Partial<BastionDecision> | null)?.step === 1) {
      // The first of two signatures went through: on to the second, same choice.
      const id = p.target.id;
      const seq = ++this.seq;
      this.retry = () => this.confirmBastion(++this.seq, id, { ...p.choice, action: "confirm" }, () => this.app.changed());
      this.confirmBastion(seq, id, { ...p.choice, action: "confirm" }, this.retry);
      return;
    }
    this.close();
    this.report(p, res);
  }

  /** The notice for a signed action that went through (the sheet may be closed already). */
  private report(p: PreparedAction, res: unknown): void {
    const c = p.canonical;
    const r = (res && typeof res === "object" ? res : {}) as { status?: unknown; grant?: { not_after?: unknown } };
    const headline = h("span", { class: "notice-headline" }, renderParts(p.description.headlineParts));
    const odd = statusMismatch(p, res);
    if (odd) {
      // Unexpected: kept on screen until dismissed.
      this.app.notify([h("p", null, h("strong", { class: "notice-word neg" }, "Check this:"), " ", `aqmas accepted your passkey but reports the ${c.object} as "${vt(odd.status)}", not "${odd.want}".`), h("p", null, headline)], "warn");
      return;
    }
    const words: Record<string, string> = { approve: "Approved", confirm: "Approved", deny: "Denied", revoke: "Revoked", rename: "Renamed", remove: "Removed", admit: "Admitted", replace: "Replaced", create: "Created" };
    const lines: Child[] = [];
    if (c.object === "grant" && c.kind === "cloudflare")
      lines.push(
        c.mode === "token"
          ? "Revoked, with any auto-approval that issued it or came with it. aqmas deletes the API token at Cloudflare now."
          : "Revoked, with any auto-approval that issued it or came with it. The aqmas proxy refuses it from the next call.",
      );
    else if (c.object === "grant" && c.kind === "bastion")
      lines.push("Marked revoked. A certificate that was not collected yet is no longer handed out; one that was already collected stays valid until it expires, and an open session stays open.");
    else if (c.object === "grant")
      lines.push("Marked revoked, with any auto-approval that issued it or came with it. aqmas on the host stops reusing it; the certificate itself stays valid until it expires (no revocation list yet).");
    else if (c.object === "request" && c.action === "approve" && c.kind === "cloudflare") {
      const notAfter = typeof r.grant?.not_after === "string" ? new Date(r.grant.not_after) : null;
      lines.push(
        h(
          "span",
          null,
          h("bdi", null, vt(c.requesting_host ?? "The host")),
          " has the Cloudflare grant ",
          h("span", { class: "mono" }, vt(c.scope ?? "?")),
          notAfter && Number.isFinite(notAfter.getTime()) ? ` until ${notAfter.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.` : ` for ${duration(c.ttl_seconds ?? 0)}.`,
        ),
      );
      if (c.mode === "token") lines.push("The API token is handed to the host once, on its next poll.");
    }
    else if (c.object === "request" && (c.action === "approve" || c.action === "confirm") && c.kind === "bastion") lines.push(...decisionLines(c, r as Record<string, unknown>));
    else if (c.object === "request" && c.action === "approve" && c.kind === "exec")
      lines.push(h("span", null, "The certificate goes to ", h("bdi", null, vt(c.requesting_host ?? "the host")), " once, on its next poll. It is valid for one minute, and the target's aqmas runs the command once."));
    else if (c.object === "exec_templates") lines.push("The new templates apply to the next matching command.");
    else if (c.object === "org_request" && c.action === "create") {
      const plan = JSON.parse(String(c.plan)) as { organisation: { id: string; title: string }; host: { name: string } };
      lines.push(h("span", null, h("bdi", null, vt(plan.host.name)), " is admitted to ", h("bdi", null, vt(plan.organisation.title)), ": it can now ask for that organisation's credentials once there are any."));
      const keyed = !!(plan as { scope_key?: unknown }).scope_key;
      if (this.app.sealed())
        lines.push(
          keyed
            ? "Its encryption key was created in the same tap. One more tap: Test its key, on the Approvals page (or later: Security → Passkeys → Test). Nothing can be stored in it until then."
            : "It has no encryption key yet, so nothing can be stored in it: its key step is on the Approvals page, or later under Security → Buckets → Create.",
        );
      this.app.orgCreated({ id: plan.organisation.id, title: plan.organisation.title, host: plan.host.name });
    }
    else if (c.object === "org_request") lines.push("The host is told it was denied; nothing was created.");
    else if (c.object === "org_host" && c.action === "admit") {
      const plan = JSON.parse(String(c.plan)) as { organisation: { id: string; title: string }; host: { name: string } };
      this.app.orgAdmitted({ id: plan.organisation.id, title: plan.organisation.title, host: plan.host.name });
    }
    else if (c.object === "org_request_settings") lines.push("The new settings apply from now on.");
    else if (c.object === "standing") lines.push("Matching requests need your approval again.");
    else if (c.object === "passkey" && c.action === "remove") lines.push("It can no longer sign in or approve anything here. Delete it from its password manager or key too if you no longer need it.");
    else if (c.object === "enrollment" && c.action === "approve" && typeof c.plan === "string") {
      // Joined and admitted in one signature (decision 261210-160000-01).
      const plan = JSON.parse(c.plan) as { organisation: { id: string; title: string } };
      lines.push(h("span", null, h("bdi", null, vt(c.requesting_host ?? "The host")), " has joined and is admitted to ", h("bdi", null, vt(plan.organisation.title)), ": it can now ask for that organisation's credentials."));
      this.app.orgAdmitted({ id: plan.organisation.id, title: plan.organisation.title, host: c.requesting_host ?? "" });
    }
    else if (c.object === "enrollment" && c.action === "approve" && this.app.organised()) {
      // Something is still missing: this one stays until dismissed, with the way to Hosts.
      const hosts = nav("Open Hosts", "#/hosts", "Hosts");
      hosts.className = "btn small";
      lines.push(h("p", { class: "warn not-admitted-note" }, h("bdi", null, vt(c.requesting_host ?? "The host")), " has joined but is not admitted to an organisation, so it can ask for nothing yet. Admit it under Hosts, where it is marked “Not admitted”. ", hosts));
    }
    else if (c.object === "enrollment" && c.action === "approve") lines.push(h("span", null, h("bdi", null, vt(c.requesting_host ?? "The host")), " can now ask for access."));
    else if (c.object === "request" && c.action === "approve") {
      const notAfter = typeof r.grant?.not_after === "string" ? new Date(r.grant.not_after) : null;
      lines.push(
        h(
          "span",
          null,
          h("bdi", null, vt(c.requesting_host ?? "The host")),
          " can now use ",
          h("bdi", null, vt(c.login_user ?? "?")),
          "@",
          h("bdi", null, vt(c.target ?? "?")),
          notAfter && Number.isFinite(notAfter.getTime()) ? ` until ${notAfter.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.` : ` for ${duration(c.ttl_seconds ?? 0)}.`,
        ),
      );
    }
    const positive = c.action === "approve" || c.action === "confirm" || c.action === "rename" || c.action === "admit" || c.action === "replace" || c.action === "create";
    // A result that carries a warning (buckets left open, an alert not delivered, a host that
    // joined but is not admitted) stays until dismissed instead of going by itself.
    const tone = lines.some((l) => l instanceof HTMLElement && (l.matches(".warn, .breakglass") || !!l.querySelector(".warn, .breakglass"))) ? "warn" : "ok";
    this.app.notify(
      [
        h("p", null, h("strong", { class: `notice-word ${positive ? "ok" : "neg"}` }, `${words[c.action] ?? "Done"}:`), " ", headline),
        lines.map((l) => (l instanceof HTMLElement && l.tagName === "P" ? l : h("p", null, l))),
      ],
      tone,
    );
  }

  /** A failure after the sheet was closed under it: the sheet can no longer show it, so the
   * notice does. "Nothing was changed" is ordinary; anything else stays until dismissed. */
  private reportError(p: PreparedAction | null, e: unknown): void {
    const none = nothingChanged(e);
    this.app.notify(
      [
        h("p", null, h("strong", { class: "notice-word neg" }, e instanceof FlowError ? "Not signed:" : "That didn't work:"), " ", vt(explainError(e))),
        p ? h("p", null, h("span", { class: "notice-headline" }, renderParts(p.description.headlineParts))) : null,
        h("p", null, none ? "Nothing was changed." : "It may or may not have gone through. Check the list, which updates by itself."),
      ],
      none ? "ok" : "warn",
    );
  }

  private showError(e: unknown): void {
    this.step = "error";
    const msg = explainError(e);
    const again = this.retry;
    this.render(
      h("h2", { id: "sheet-title", class: "neg" }, e instanceof FlowError ? "Not signed" : "That didn't work"),
      h("p", { class: "error", role: "alert" }, vt(msg)),
      h(
        "p",
        { class: "muted" },
        nothingChanged(e) ? "Nothing was changed." : "It may or may not have gone through. Check the list, which updates by itself.",
      ),
      h(
        "div",
        { class: "actions" },
        h("button", { class: "btn", type: "button", on: { click: () => this.close() } }, "Close"),
        again ? h("button", { class: "btn approve", type: "button", on: { click: () => again() } }, "Start again") : null,
      ),
    );
  }
}
