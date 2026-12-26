// Fetch wrapper for the web UI API (docs/API.md section 2).
// Every POST carries X-Aqmas: 1 and Content-Type: application/json (the server's CSRF check);
// every call uses credentials: "same-origin" so only the HttpOnly session cookie travels.

import type {
  BeginResponse,
  ChallengeRequest,
  ChallengeResponse,
  PendingItem,
  UIState,
} from "./types";
import type { HostInfo } from './admin';
import type { HelpConfig } from './help';

export class ApiError extends Error {
  override name = "ApiError";
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

/** Objects with a challenge endpoint, and the verb that applies the signed action. */
export const OBJECT_PATHS = {
  organisation:{path:'catalogue/organisation',apply:'decide'},service:{path:'catalogue/service',apply:'decide'},credential_set:{path:'catalogue/credential_set',apply:'decide'},org_host:{path:'catalogue/org_host',apply:'decide'},org_policy:{path:'catalogue/org_policy',apply:'decide'},
  exec_templates:{path:'catalogue/exec_templates',apply:'decide'},
  org_request:{path:'catalogue/org_request',apply:'decide'},
  org_request_settings:{path:'catalogue/org_request_settings',apply:'decide'},
  migration:{path:'migrations',apply:'activate'},
  host: {path:'hosts', apply:'revoke'},
  update: {path:'updates', apply:'decide'},
  request: { path: "requests", apply: "decide" },
  enrollment: { path: "enrollments", apply: "decide" },
  standing: { path: "standing", apply: "revoke" },
  grant: { path: "grants", apply: "revoke" },
} as const;
export type ObjectKind = keyof typeof OBJECT_PATHS | "passkey";

export type SealPath =
  | `control/${"challenge" | "finish"}`
  | `passkeys/${"challenge" | "authorize" | "create" | "evaluate" | "finish"}`
  | `recovery/${"key" | "challenge" | "finish"}`
  | "browser/release"
  | `stage/${"challenge" | "finish"}`
  | `batch/${"challenge" | "finish"}`
  | "drill"
  | `windows/${"policy/challenge" | "policy/finish" | "open/challenge" | "open/finish" | "prepare" | "confirm" | "presence" | "close"}`;

export interface ApiOptions {
  /** Base URL; "" (same origin) in the browser. */
  base?: string;
  fetch?: typeof fetch;
}

export interface Api {
  envState?():Promise<import('./envsets').EnvState>;
  /** Credential sets page (docs/API.md "Vault"). */
  vaultState?(): Promise<import('./vault').VaultState>;
  /** One set's recent audit rows and when it last changed and was last used (display only). */
  vaultHistory?(set: string): Promise<import('./vault').SetHistory>;
  vaultPost?<T>(path: 'attempt' | 'challenge' | 'finish', body: unknown): Promise<T>;
  /** Adds or removes one project tag on a Vault item (session only: a tag grants nothing). */
  vaultTags?(body: { set_id: string; add?: string; remove?: string }): Promise<{ set_id: string; tags: string[] }>;
  /** POST /api/ui/github/{path} (docs/API.md "GitHub proxy"): `check` asks GitHub who pasted tokens are;
   * `recheck` asks again about an item's sealed tokens (no tap, read-only). */
  githubPost?<T>(path: 'check' | 'recheck', body: unknown): Promise<T>;
  /** POST /api/ui/forgejo/{path} (docs/FORGEJO.md §1): `check` asks Forgejo who a pasted token is;
   * `recheck` asks again about an item's sealed token (no tap, read-only). */
  forgejoPost?<T>(path: 'check' | 'recheck', body: unknown): Promise<T>;
  /** POST /api/ui/linear/{path} (docs/LINEAR.md §1): `check` asks Linear who a pasted key is;
   * `recheck` asks again about an item's sealed key (no tap, read-only). */
  linearPost?<T>(path: 'check' | 'recheck', body: unknown): Promise<T>;
  /** Cloudflare from the web (docs/API.md "Cloudflare from the web"): the view, and POST
   * /api/ui/cloudflare/{token/check,discover,preview,challenge,finish}. */
  cloudflare?(): Promise<import('./cfweb').CFWebView>;
  cloudflarePost?<T>(path: 'token/check' | 'discover' | 'preview' | 'challenge' | 'finish', body: unknown): Promise<T>;
  /** Cloudflare items outside the personal organisation (docs/API.md 5.9): the view, and POST
   * /api/ui/cloudflare/items/{token/check,discover,preview,challenge,finish}. */
  cloudflareItems?(): Promise<import('./cfitems').CFItemsView>;
  cloudflareItemsPost?<T>(path: 'token/check' | 'discover' | 'preview' | 'challenge' | 'finish', body: unknown): Promise<T>;
  envPost?<T>(path:'ticket'|'challenge'|'finish'|'group/challenge'|'group/finish',body:unknown):Promise<T>;
  sealStatus?(): Promise<import("./sealPanel").SealView>;
  /** POST /api/ui/seal/{path}: control, passkeys, recovery, stage, batch, windows, drill (docs/BUCKETS.md). */
  sealPost?<T>(path: SealPath, body: unknown): Promise<T>;
  /** Settings → Setup (docs/SETUP.md); `path` is relative to /api/ui/setup. */
  setupGet?<T>(path: string): Promise<T>;
  setupPost?<T>(path: string, body: unknown): Promise<T>;
  /** Settings → Shadow votes (docs/API.md "LLM vetting"); `path` is relative to /api/ui/vetting
   * and carries its own query string. */
  vettingGet?<T>(path: string): Promise<T>;
  vettingPost?<T>(path: string, body: unknown): Promise<T>;
  /** Settings → Bastion access (docs/BASTION-ACCESS.md §10). */
  bastion?(): Promise<import("./types").BastionView>;
  /** Drop a maintenance request an agent queued (unsigned: it only returns to "nothing queued"). */
  dismissSetupRequest?(id: string, note?: string): Promise<unknown>;
  /** Settings → Notifications (docs/NOTIFICATIONS.md): Web Push subscriptions and ntfy. */
  notifications?(): Promise<import("./notifications").NotificationsView>;
  pushSubscribe?(body: import("./notifications").PushSubscribeBody): Promise<{ id: string; created: boolean }>;
  pushRemove?(id: string): Promise<unknown>;
  pushTest?(id: string): Promise<{ ok: boolean; status?: number }>;
  /** POST /api/ui/notifications/apple/{id}/remove: an Apple device's registration (MOBILE.md). */
  appleRemove?(id: string): Promise<unknown>;
  ntfyTest?(): Promise<unknown>;
  /** POST /api/ui/notifications/ntfy/reveal/{challenge,finish}: the topic URL after a passkey tap. */
  ntfyReveal?<T>(path: 'challenge' | 'finish', body: unknown): Promise<T>;
  /** POST /api/ui/notifications/ntfy/subscribe-at/{challenge,finish}: the address phones subscribe at, changed with a passkey tap. */
  ntfySubscribeAt?<T>(path: 'challenge' | 'finish', body: unknown): Promise<T>;
  catalogue?():Promise<import('./catalogue').Catalogue|null>;
  /** Organisation requests waiting for the owner (docs/API.md "Organisation requests"). */
  /** Stages a new organisation's scope key for "Create and admit" (docs/API.md "Organisation requests"). */
  orgScopeKey?(id: string, body: { credential_id: string; organisation_id: string }): Promise<import('./orgplan').OrgScopeKey>;
  orgRequests?(): Promise<{ requests: import('./orgRequests').OrgRequest[]; settings?: import('./orgRequests').SettingsView }>;
  /** Settings → Configuration changed: the waiting review (null when none). */
  configReview?(): Promise<import('./configReview').ConfigView | null>;
  configPost?<T>(path: 'challenge' | 'finish', body: unknown): Promise<T>;
  targets?(): Promise<import('./targetProposals').OwnerTargets>;
  configFile?(): Promise<import('./configProposal').ConfigFile>;
  targetPost?<T>(path: 'preview' | 'challenge' | 'finish', body: unknown): Promise<T>;
  /** Every organisation's command templates (docs/EXEC.md §7). */
  execTemplates?(): Promise<import('./types').ExecTemplates[]>;
  migration?():Promise<{id:string;plan:string;recovery_sha256:string}|null>;
  hosts(): Promise<HostInfo[]>;
  /** Hosts → aqmas on each host (docs/API.md "Fleet CLI upgrades"). */
  fleet?(): Promise<import('./fleet').FleetView>;
  fleetPost?<T>(path: 'off' | 'challenge' | 'decide', body: unknown): Promise<T>;
  /** Hosts → Workloads (docs/WORKLOADS.md): launchers, resources and workload grants. */
  workloads?(): Promise<import('./workloadplan').WorkloadView>;
  workloadsPost?<T>(path: 'challenge' | 'decide' | 'revoke', body: unknown): Promise<T>;
  /** Approvals → automatic approvals of policies, with their time limits (issue #23). */
  autoApprovals?(): Promise<import('./autoapprovalplan').AutoApprovalView>;
  autoApprovalsPost?<T>(path: 'challenge' | 'renew' | 'off', body: unknown): Promise<T>;
  /** Hosts → agents reading and changing aqmas (docs/TREE.md). */
  tree?(): Promise<import('./treeplan').TreeView>;
  treePost?<T>(path: 'challenge' | 'decide' | 'revoke', body: unknown): Promise<T>;
  updates(): Promise<import('./admin').UpdateView>;
  help(): Promise<HelpConfig>;
  state(): Promise<UIState>;
  request(id: string): Promise<PendingItem>;
  challenge(object: ObjectKind, id: string, body: ChallengeRequest): Promise<ChallengeResponse>;
  /** Apply a signed action. Passkey rename/remove need `action` (it picks the endpoint; the
   * server also checks it against what was signed). */
  apply(object: ObjectKind, id: string, challengeId: string, assertion: unknown, action?: string, open?: unknown, note?: string): Promise<unknown>;
  loginBegin(): Promise<BeginResponse>;
  loginFinish(challengeId: string | undefined, assertion: unknown): Promise<unknown>;
  /** Ends this browser session (and its approval windows and held vault values). */
  logout(): Promise<unknown>;
  /** POST /api/ui/logout/all: ends every session, this one included ("Sign out everywhere"). */
  logoutAll?(): Promise<{ ok: boolean; sessions?: number }>;
  registerBegin(body: { enroll_code?: string; challenge_id?: string; assertion?: unknown }): Promise<BeginResponse>;
  /** `name`: the nickname (omitted = the server names it after the authenticator). */
  registerFinish(challengeId: string | undefined, credential: unknown, name?: string): Promise<unknown>;
}

const seg = encodeURIComponent;

export function createApi(opts: ApiOptions = {}): Api {
  const base = opts.base ?? "";
  const doFetch = opts.fetch ?? globalThis.fetch.bind(globalThis);

  async function call<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    const init: RequestInit = { method, headers, credentials: "same-origin", cache: "no-store", redirect: "manual" };
    if (method === "POST") {
      headers["X-Aqmas"] = "1";
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body ?? {});
    }
    let res: Response;
    try {
      res = await doFetch(base + path, init);
    } catch (e) {
      throw new ApiError(0, "network", `Could not reach aqmas (${(e as Error).message}).`);
    }
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      // Cloudflare Access redirects to its login page when its own session ends.
      throw new ApiError(res.status, "access", "Your Cloudflare Access session has ended. Reload the page to sign in again.");
    }
    const text = await res.text();
    let json: unknown = undefined;
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        json = undefined;
      }
    }
    if (!res.ok) {
      const b = (json ?? {}) as { error?: unknown; message?: unknown };
      const code = typeof b.error === "string" ? b.error : res.status === 401 ? "unauthenticated" : "http_" + res.status;
      const msg = typeof b.message === "string" && b.message ? b.message : `${res.status} ${res.statusText}`.trim();
      throw new ApiError(res.status, code, msg);
    }
    if (json === undefined && text) throw new ApiError(res.status, "bad_response", "The server sent a response that isn't JSON.");
    return json as T;
  }

  function objectPath(object: ObjectKind): { path: string; apply: string } {
    if (object === "passkey") return { path: "passkeys", apply: "" };
    return OBJECT_PATHS[object];
  }

  return {
    vaultState: () => call('GET', '/api/ui/seal/vault/state'),
    vaultHistory: (set) => call('GET', `/api/ui/seal/vault/history?set=${encodeURIComponent(set)}`),
    vaultPost: (path, body) => call('POST', `/api/ui/seal/vault/${path}`, body),
    vaultTags: (body) => call('POST', '/api/ui/seal/vault/tags', body),
    githubPost: (path, body) => call('POST', `/api/ui/github/${path}`, body),
    forgejoPost: (path, body) => call('POST', `/api/ui/forgejo/${path}`, body),
    linearPost: (path, body) => call('POST', `/api/ui/linear/${path}`, body),
    cloudflare: () => call('GET', '/api/ui/cloudflare'),
    cloudflarePost: (path, body) => call('POST', `/api/ui/cloudflare/${path}`, body),
    cloudflareItems: () => call('GET', '/api/ui/cloudflare/items'),
    cloudflareItemsPost: (path, body) => call('POST', `/api/ui/cloudflare/items/${path}`, body),
    envState:()=>call('GET','/api/ui/seal/env/state'),envPost:(path,body)=>call('POST',`/api/ui/seal/env/${path}`,body),
    sealStatus: () => call('GET','/api/ui/seal/status'),
    sealPost: (path,body) => call('POST',`/api/ui/seal/${path}`,body),
    setupGet: (path) => call('GET',`/api/ui/setup${path}`),
    setupPost: (path,body) => call('POST',`/api/ui/setup${path}`,body),
    vettingGet: (path) => call('GET',`/api/ui/vetting${path}`),
    vettingPost: (path,body) => call('POST',`/api/ui/vetting${path}`,body),
    bastion: () => call('GET','/api/ui/bastion'),
    dismissSetupRequest: (id, note) => call('POST',`/api/ui/setup-requests/${seg(id)}/dismiss`,note ? { note } : {}),
    notifications: () => call('GET','/api/ui/notifications'),
    pushSubscribe: (body) => call('POST','/api/ui/notifications/push/subscribe',body),
    pushRemove: (id) => call('POST',`/api/ui/notifications/push/${seg(id)}/remove`,{}),
    pushTest: (id) => call('POST',`/api/ui/notifications/push/${seg(id)}/test`,{}),
    appleRemove: (id) => call('POST',`/api/ui/notifications/apple/${seg(id)}/remove`,{}),
    ntfyTest: () => call('POST','/api/ui/notifications/ntfy/test',{}),
    ntfyReveal: (path, body) => call('POST',`/api/ui/notifications/ntfy/reveal/${path}`,body),
    ntfySubscribeAt: (path, body) => call('POST',`/api/ui/notifications/ntfy/subscribe-at/${path}`,body),
    hosts: () => call('GET','/api/ui/hosts'),
    fleet: () => call('GET','/api/ui/fleet'),
    fleetPost: (path, body) => call('POST', `/api/ui/fleet/${path}`, body),
    workloads: () => call('GET','/api/ui/workloads'),
    workloadsPost: (path, body) => call('POST', `/api/ui/workloads/${path}`, body),
    autoApprovals: () => call('GET','/api/ui/auto-approvals'),
    autoApprovalsPost: (path, body) => call('POST', `/api/ui/auto-approvals/${path}`, body),
    tree: () => call('GET','/api/ui/tree'),
    treePost: (path, body) => call('POST', `/api/ui/tree/${path}`, body),
    updates: () => call('GET','/api/ui/updates'),
    migration: () => call('GET','/api/ui/migration'),
    catalogue: () => call('GET','/api/ui/catalogue'),
    orgRequests: () => call('GET','/api/ui/org-requests'),
    orgScopeKey: (id, body) => call('POST', `/api/ui/org-requests/${seg(id)}/scope-key`, body),
    configReview: () => call('GET','/api/ui/config/review'),
    configPost: (path, body) => call('POST', `/api/ui/config/review/${path}`, body),
    targets: () => call('GET','/api/ui/targets'),
    configFile: () => call('GET','/api/ui/config/file'),
    targetPost: (path, body) => call('POST', `/api/ui/targets/${path}`, body),
    execTemplates: () => call('GET','/api/ui/exec-templates'),
    help: () => call('GET','/api/ui/help'),
    state: () => call<UIState>("GET", "/api/ui/state"),
    request: (id) => call<PendingItem>("GET", `/api/ui/requests/${seg(id)}`),
    challenge: (object, id, body) => {
      if (object === "passkey") {
        if (id === "new") return call<ChallengeResponse>("POST", "/api/ui/passkeys/challenge", body);
        return call<ChallengeResponse>("POST", `/api/ui/passkeys/${seg(id)}/challenge`, body);
      }
      return call<ChallengeResponse>("POST", `/api/ui/${objectPath(object).path}/${seg(id)}/challenge`, body);
    },
    apply: (object, id, challengeId, assertion, action, open, note) => {
      if (object === "passkey") {
        if (action !== "rename" && action !== "remove") throw new Error("adding a passkey is applied by registerBegin");
        return call<unknown>("POST", `/api/ui/passkeys/${seg(id)}/${action}`, { challenge_id: challengeId, assertion });
      }
      const p = objectPath(object);
      // Format 2: the KEK packet of a bucket-opening tap travels next to the assertion.
      // The owner's reason for a refusal travels beside the assertion, unsigned.
      const body: Record<string, unknown> = { challenge_id: challengeId, assertion };
      if (open) body.open = open;
      if (note) body.note = note;
      return call<unknown>("POST", `/api/ui/${p.path}/${seg(id)}/${p.apply}`, body);
    },
    loginBegin: () => call<BeginResponse>("POST", "/api/ui/login/begin", {}),
    logout: () => call<unknown>("POST", "/api/ui/logout", {}),
    logoutAll: () => call("POST", "/api/ui/logout/all", {}),
    loginFinish: (challengeId, assertion) =>
      call<unknown>("POST", "/api/ui/login/finish", challengeId ? { challenge_id: challengeId, assertion } : { assertion }),
    registerBegin: (body) => call<BeginResponse>("POST", "/api/ui/passkeys/register/begin", body),
    registerFinish: (challengeId, credential, name) => {
      const body: Record<string, unknown> = challengeId ? { challenge_id: challengeId, credential } : { credential };
      if (name) body["name"] = name;
      return call<unknown>("POST", "/api/ui/passkeys/register/finish", body);
    },
  };
}
