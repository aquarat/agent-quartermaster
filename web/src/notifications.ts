// Settings → Notifications (docs/NOTIFICATIONS.md): Web Push on this browser, the list of
// browsers that get notifications, and the ntfy channel. Also the page's side of the service
// worker: registering it, following a notification click, closing notifications once the
// Approvals page shows what they announced.
//
// The permission prompt comes only from a click: the "Enable" button here, or the one-time
// offer on the Approvals page (NotificationOffer, once per browser). Nothing asks on load:
// Safari and Firefox ignore a request made without a click, and Chrome demotes a site that
// prompts on load to its quiet prompt.
import { ApiError, type Api } from "./api";
import { h, replace, type Child } from "./dom";
import { checkTap, type Review } from "./review";
import { type Authenticator } from "./webauthn";
import { absoluteTime, ago, shortDate, visibleText as vt } from "./format";
import { PENDING_TAG, fromB64url, safeHash, uaLabel } from "./pushPayload";

export interface PushSubscriptionView {
  id: string;
  label: string;
  service: string;
  endpoint_sha256: string;
  created_at: string;
  last_success_at?: string;
  last_failure_at?: string;
  last_error: string;
}

export interface NotificationsView {
  /** `subscribe_at`: the owner's address phones subscribe at ("" = the publish server), and
   * `subscribe_revision`, the count of its changes (a change signs the next one). */
  ntfy: { configured: boolean; host: string; source: "config" | "database" | ""; subscribe_at: string; subscribe_revision: number };
  push: { available: boolean; vapid_public_key: string; max_subscriptions: number; subscriptions: PushSubscriptionView[] };
  /** Apple alerts (MOBILE.md): absent from a broker without them. */
  apple?: AppleView;
}

/** The iPhones and iPads registered for Apple alerts, of every channel the broker stored.
 * `channel` is the provider's environment:topic: only devices on it get alerts. */
export interface AppleView {
  available: boolean;
  channel: string;
  max_devices: number;
  devices: AppleDeviceView[];
}

/** One registration. Neither its token nor its installation id reaches the page: `ref` is the
 * installation's last six hex digits, as notices and the audit name it. `installation_sha256`
 * lets the app recognise its own row; a browser has nothing to compare it with. */
export interface AppleDeviceView {
  id: string;
  ref: string;
  installation_sha256: string;
  environment: string;
  topic: string;
  active: boolean;
  created_at?: string;
  updated_at?: string;
  from?: string;
}

export interface PushSubscribeBody {
  endpoint: string;
  keys: { p256dh: string; auth: string };
  label: string;
  /** This browser's previous endpoint, when its subscription rotated: the broker keeps the
   * entry and announces nothing. Only this browser knows it (the page never sees endpoints). */
  replaces?: string;
}

/** What the panel needs of a browser subscription. */
export interface PushSubLike {
  endpoint: string;
  toJSON(): { endpoint?: string; keys?: Record<string, string> };
  unsubscribe(): Promise<boolean>;
}

/** The browser, behind an interface so tests can be any browser. */
export interface PushEnv {
  /** Service workers, the Push API and notifications all exist. */
  supported(): boolean;
  /** iPhone or iPad (iPadOS reports itself as a Mac with touch). */
  ios(): boolean;
  /** Opened as an installed web app (from the Home Screen). */
  standalone(): boolean;
  permission(): NotificationPermission;
  requestPermission(): Promise<NotificationPermission>;
  subscription(): Promise<PushSubLike | null>;
  subscribe(key: Uint8Array<ArrayBuffer>): Promise<PushSubLike>;
  label(): string;
  /** The endpoint URL this browser enabled (per-browser memory; null = none). */
  remembered(): string | null;
  remember(endpoint: string | null): void;
  /** Whether this browser was offered notifications already (the one-time offer). */
  offered(): boolean;
  markOffered(): void;
}

const STORE_KEY = "aqmas.push.endpoint-url";
const OFFER_KEY = "aqmas.push.offered";
const SW_READY_MS = 10_000;
/** The offer's buttons wait this long after it appears, so a tap aimed at what it pushed down
 * does not answer it. */
export const OFFER_ARM_MS = 800;

/** The ntfy apps and docs (from docs.ntfy.sh, "Subscribe from your phone"). */
export const NTFY_LINKS = {
  play: "https://play.google.com/store/apps/details?id=io.heckel.ntfy",
  fdroid: "https://f-droid.org/en/packages/io.heckel.ntfy/",
  appStore: "https://apps.apple.com/us/app/ntfy/id1625396347",
  docs: "https://docs.ntfy.sh/subscribe/phone/",
  /** aqmas's own page on it (the public repository's copy). */
  guide: "https://github.com/aquarat/agent-quartermaster/blob/main/docs/NOTIFICATIONS.md#ntfy",
} as const;

/** What subscribing to a topic URL takes, from the URL the broker revealed (and the address
 * phones subscribe at, when the owner set one). */
export interface NtfySubscription {
  /** The URL exactly as the broker publishes to it. */
  url: string;
  /** host[:port] phones subscribe at */
  host: string;
  /** The topic name: what the app's "Subscribe to topic" asks for. */
  topic: string;
  /** The server for the app's "Use another server" ("" for ntfy.sh, the app's default). */
  server: string;
  /** The topic in a browser (ntfy's web app), without credentials. */
  web: string;
  /** ntfy://host/topic for the Android app, without credentials; "" when the server is not
   * at the root of its host (the link has no room for a path). */
  deepLink: string;
  /** The URL carries credentials (ntfy's `auth` query parameter, or user:password@): they are
   * the broker's, for publishing; no link here carries them. */
  credentials: boolean;
}

/** Why a topic URL cannot be split for subscribing, in the owner's words ("" when it can). */
export function ntfyProblem(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "The broker's topic URL is not a URL this page can read.";
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return "The broker's topic URL is not an http or https URL.";
  const last = u.pathname.split("/").filter((p) => p !== "").pop() ?? "";
  let topic: string;
  try {
    topic = decodeURIComponent(last);
  } catch {
    return "The topic name in the broker's URL has a malformed %-escape: fix the topic URL on the bastion (docs/NOTIFICATIONS.md).";
  }
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(topic)) return "The broker's topic URL does not end in an ntfy topic name (letters, digits, _ and -, at most 64).";
  return "";
}

/** Splits a topic URL for subscribing (null when ntfyProblem says why not). With
 * `subscribeAt` (the owner's address phones subscribe at, in the broker's normal form), the
 * server and both links use it instead of the publish URL's server; the topic name, the URL
 * and whether it carries credentials stay the publish URL's. */
export function ntfySubscription(raw: string, subscribeAt = ""): NtfySubscription | null {
  if (ntfyProblem(raw)) return null;
  const u = new URL(raw);
  const parts = u.pathname.split("/").filter((p) => p !== "");
  const topic = decodeURIComponent(parts.pop()!);
  let base = parts.length ? "/" + parts.join("/") : "";
  const credentials = u.username !== "" || u.password !== "" || u.searchParams.has("auth");
  let at: URL = u;
  if (subscribeAt) {
    at = new URL(subscribeAt);
    base = at.pathname.replace(/\/+$/, "");
  }
  const origin = `${at.protocol}//${at.host}`;
  const server = at.host === "ntfy.sh" && at.protocol === "https:" && !base ? "" : origin + base;
  return {
    url: raw,
    host: at.host,
    topic,
    server,
    web: `${origin}${base}/${topic}`,
    deepLink: base ? "" : `ntfy://${at.host}/${topic}${at.protocol === "http:" ? "?secure=false" : ""}`,
    credentials,
  };
}

/** An address phones subscribe at, as typed: `value` in the broker's normal form (scheme and
 * host in lower case, no default port, no trailing slash; "" for empty input), `problem` why
 * the broker would refuse it ("" when it would not), `plain` for http. The broker's
 * normalSubscribeAddress (internal/server/ntfysubscribe.go) is the rule; this mirrors it so
 * the page can say so at once. */
export function subscribeAddress(raw: string): { value: string; problem: string; plain: boolean } {
  const s = raw.trim();
  const no = (problem: string) => ({ value: "", problem, plain: false });
  if (!s) return { value: "", problem: "", plain: false };
  if (s.length > 256) return no("At most 256 characters.");
  if (/[?#]/.test(s)) return no("A server address has no query (such as auth=) and no fragment.");
  if (!/^https?:\/\//i.test(s)) return no("Start with https:// (or http://), then the server's name, such as https://ntfy.example.com.");
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return no("Not a URL such as https://ntfy.example.com.");
  }
  if (u.username || u.password || s.includes("@")) return no("No user name or password here: add the user in the ntfy app (Settings → Users).");
  // The browser writes [::ffff:1.2.3.4] as [::ffff:102:304]; the broker refuses both forms.
  if (/^\[::ffff:/.test(u.hostname)) return no("Write the IPv4 address itself, not as an IPv4-mapped IPv6 address.");
  if (u.port === "0") return no("Port 0 is not a port.");
  if (!u.hostname.startsWith("[") && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(u.hostname)) return no("The host name is not valid.");
  const path = u.pathname.replace(/\/+$/, "");
  if (path && path.slice(1).split("/").some((p) => !/^[A-Za-z0-9._~-]+$/.test(p) || p === "." || p === "..")) return no("A path prefix has letters, digits and . _ ~ - only.");
  return { value: `${u.protocol}//${u.host}${path}`, problem: "", plain: u.protocol === "http:" };
}

/** The canonical the page expects for a change of the address phones subscribe at, before
 * issued_at and nonce: the address it shows (old), the one asked for (new; "" clears) and the
 * revision the change makes. */
export function expectedNtfySubscribeAt(old: string, next: string, revision: number, seal: { installation: string; epoch: string } | null): Record<string, unknown> {
  const m: Record<string, unknown> = { v: 3, object: "notifications", action: "ntfy-subscribe-at", id: "ntfy", old, new: next, revision };
  if (seal) Object.assign(m, { installation: seal.installation, epoch: seal.epoch });
  return m;
}

/** The host name of an address, for comparing with the publish host (lower case, punycode,
 * without brackets). */
function hostOf(hostOrURL: string): string {
  try {
    return new URL(hostOrURL.includes("://") ? hostOrURL : `http://${hostOrURL}`).hostname.replace(/^\[|\]$/g, "");
  } catch {
    return hostOrURL.toLowerCase().replace(/^\[|\]$/g, "");
  }
}

/** The real browser. Every call tolerates a missing API (it is "unsupported" then). */
export function browserPushEnv(): PushEnv {
  const nav = () => (typeof navigator === "undefined" ? undefined : navigator);
  const touchMac = () => /Macintosh/.test(nav()?.userAgent ?? "") && (nav()?.maxTouchPoints ?? 0) > 1;
  // serviceWorker.ready never settles when /sw.js failed to register: give up after a while
  // rather than leave a button busy for good.
  const reg = () =>
    new Promise<ServiceWorkerRegistration>((resolve, reject) => {
      const t = setTimeout(() => reject(Error("This page's service worker did not start. Reload the page and try again.")), SW_READY_MS);
      nav()!.serviceWorker.ready.then((r) => {
        clearTimeout(t);
        resolve(r);
      }, reject);
    });
  return {
    supported: () => !!nav() && "serviceWorker" in nav()! && typeof window !== "undefined" && "PushManager" in window && "Notification" in window,
    ios: () => /iPhone|iPad|iPod/.test(nav()?.userAgent ?? "") || touchMac(),
    standalone: () => (nav() as { standalone?: boolean } | undefined)?.standalone === true || (typeof matchMedia === "function" && matchMedia("(display-mode: standalone)").matches),
    permission: () => (typeof Notification === "undefined" ? "denied" : Notification.permission),
    requestPermission: () => Notification.requestPermission(),
    subscription: async () => (await reg()).pushManager.getSubscription(),
    subscribe: async (key) => (await reg()).pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key }),
    label: () => uaLabel(nav()?.userAgent ?? "", touchMac()),
    remembered: () => {
      try {
        return localStorage.getItem(STORE_KEY);
      } catch {
        return null;
      }
    },
    remember: (v) => {
      try {
        if (v) localStorage.setItem(STORE_KEY, v);
        else localStorage.removeItem(STORE_KEY);
      } catch {
        /* private window or blocked storage: the list still shows this browser */
      }
    },
    offered: () => {
      try {
        return localStorage.getItem(OFFER_KEY) !== null;
      } catch {
        return true; // no storage: the offer would come back on every visit, so never make it
      }
    },
    markOffered: () => {
      try {
        localStorage.setItem(OFFER_KEY, new Date().toISOString());
      } catch {
        /* as above */
      }
    },
  };
}

/** Lowercase hex SHA-256 of an endpoint URL (what the broker lists as endpoint_sha256). */
export async function endpointHash(endpoint: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(endpoint)));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function bodyOf(sub: PushSubLike, label: string, replaces?: string): PushSubscribeBody {
  const j = sub.toJSON();
  const b: PushSubscribeBody = { endpoint: j.endpoint ?? sub.endpoint, keys: { p256dh: j.keys?.["p256dh"] ?? "", auth: j.keys?.["auth"] ?? "" }, label };
  if (replaces) b.replaces = replaces;
  return b;
}

/** The browser's permission prompt was answered with anything but Allow. */
class NotAllowed extends Error {}

/** Turn notifications on for this browser after the click that asked for permission (`asked`,
 * requested first thing in that click): the subscription, then the broker. */
async function enableHere(api: Api, env: PushEnv, vapidKey: string, asked: Promise<NotificationPermission>): Promise<void> {
  const perm = await asked;
  // Answered either way: the one-time offer is not made again.
  env.markOffered();
  if (perm !== "granted") throw new NotAllowed(perm === "denied" ? "Notifications are blocked for this site. Allow them in the browser's site settings, then try again." : "Notifications were not allowed.");
  const sub = await env.subscribe(fromB64url(vapidKey));
  await api.pushSubscribe!(bodyOf(sub, env.label()));
  env.remember(sub.endpoint);
}

/** Register the service worker (no prompt; it only handles pushes and clicks) and follow
 * the "open this card" message it posts after a notification click. */
export function startServiceWorker(): void {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return;
  try {
    navigator.serviceWorker.register("/sw.js", { scope: "/", updateViaCache: "none" }).catch(() => undefined);
    navigator.serviceWorker.addEventListener("message", (ev: MessageEvent) => openFromMessage(ev.data));
  } catch {
    /* no service worker here: notifications are off, the page works as before */
  }
}

/** Follow an "aqmas-open" message: only the fixed addresses, only as a hash change. */
export function openFromMessage(data: unknown): void {
  if (!data || typeof data !== "object") return;
  const d = data as { type?: unknown; url?: unknown };
  if (d.type !== "aqmas-open") return;
  const hash = safeHash(d.url);
  if (hash === null) return;
  if (location.hash !== hash) location.hash = hash;
}

/** The Approvals page shows everything a waiting-request notification announced: close them,
 * but only when the owner is looking at it (visible and focused, not a background window). */
export function closePendingNotifications(): void {
  if (typeof document === "undefined" || document.visibilityState !== "visible" || !document.hasFocus()) return;
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return;
  navigator.serviceWorker
    .getRegistration("/")
    .then((r) => r?.getNotifications({ tag: PENDING_TAG }))
    .then((ns) => ns?.forEach((n) => n.close()))
    .catch(() => undefined);
}

function explain(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message || e.name;
  return String(e);
}

/** Local state of this browser, as the panel last read it. */
interface Local {
  sub: PushSubLike | null;
  hash: string | null;
  permission: NotificationPermission;
}

/** What the ntfy reveal needs from the page: the passkey and, on a sealed broker, the
 * installation and epoch the signed text names. */
export interface RevealDeps {
  auth: Authenticator;
  seal(): { installation: string; epoch: string } | null;
  /** The relying party id (default location.hostname). */
  rp?: string;
}

/** The canonical the page expects for the ntfy reveal, before issued_at and nonce: the host
 * the card shows. Which topic the tap is for is held by the broker's challenge record, not
 * in this text (nothing about the topic but its host reaches the page before the tap). */
export function expectedNtfyReveal(host: string, seal: { installation: string; epoch: string } | null): Record<string, unknown> {
  const m: Record<string, unknown> = { v: 3, object: "notifications", action: "ntfy-reveal", id: "ntfy", host };
  if (seal) Object.assign(m, { installation: seal.installation, epoch: seal.epoch });
  return m;
}

export class NotificationsPanel {
  readonly el = h("div", { class: "notify-panel" });
  private view: NotificationsView | null = null;
  /** The topic URL after a passkey tap, with the host the page asked for; only in this
   * page's memory, and only until the next reload of the view (or Hide): the reload that
   * follows the reveal itself keeps it (`keepReveal`), any later one forgets it, so a topic
   * rotated on the same host (aqmasd notice-topic) is never shown from memory. */
  private revealed: (NtfySubscription & { shownFor: string }) | null = null;
  private keepReveal = false;
  /** The address phones subscribe at as being typed (null: the form is closed). */
  private editing: { value: string } | null = null;
  private local: Local = { sub: null, hash: null, permission: "default" };
  private status = h("p", { class: "notify-status", role: "status" });
  private busy = false;
  private loadError = "";

  constructor(
    private api: Api,
    private env: PushEnv = browserPushEnv(),
    private hooks: { signedOut?: () => void; reveal?: RevealDeps } = {},
  ) {}

  /** Read the broker's view and this browser's state, re-register if needed, draw. */
  async load(): Promise<void> {
    if (!this.keepReveal) this.revealed = null;
    this.keepReveal = false;
    try {
      this.view = await this.api.notifications!();
      this.loadError = "";
    } catch (e) {
      if (e instanceof ApiError && e.code === "unauthenticated") return this.hooks.signedOut?.();
      this.loadError = explain(e);
    }
    await this.readLocal();
    await this.resync();
    this.render();
  }

  private async readLocal(): Promise<void> {
    const env = this.env;
    this.local = { sub: null, hash: null, permission: env.supported() ? env.permission() : "denied" };
    if (!env.supported() || this.local.permission !== "granted") return;
    try {
      const sub = await env.subscription();
      this.local.sub = sub;
      this.local.hash = sub ? await endpointHash(sub.endpoint) : null;
    } catch {
      /* the service worker is not ready (yet): treated as "not enabled here" */
    }
  }

  /** Keep this browser's registration in step with the broker: a rotated endpoint is sent
   * again; one removed elsewhere is turned off here too. */
  private async resync(): Promise<void> {
    const v = this.view, l = this.local, env = this.env;
    if (!v?.push.available || !l.sub || !l.hash) return;
    const remembered = env.remembered();
    if (!remembered) return; // not enabled from this page: leave the browser's subscription alone
    const listed = v.push.subscriptions.some((s) => s.endpoint_sha256 === l.hash);
    if (remembered !== l.sub.endpoint) {
      // The browser rotated its endpoint: a re-registration, naming the old one.
      try {
        await this.api.pushSubscribe!(bodyOf(l.sub, env.label(), remembered));
        env.remember(l.sub.endpoint);
        this.view = await this.api.notifications!();
      } catch {
        /* shown as "not enabled" below; Enable tries again */
      }
    } else if (!listed) {
      await l.sub.unsubscribe().catch(() => false);
      env.remember(null);
      this.local.sub = null;
      this.local.hash = null;
    }
  }

  private enabledHere(): boolean {
    const l = this.local;
    return !!l.hash && !!this.view?.push.subscriptions.some((s) => s.endpoint_sha256 === l.hash);
  }

  private say(text: string, bad = false): void {
    this.status.textContent = vt(text);
    this.status.classList.toggle("error", bad);
  }

  private async act(what: () => Promise<string>): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    for (const b of this.el.querySelectorAll<HTMLButtonElement>("button")) b.disabled = true;
    let msg = "", bad = false;
    try {
      msg = await what();
    } catch (e) {
      if (e instanceof ApiError && e.code === "unauthenticated") {
        this.busy = false;
        return this.hooks.signedOut?.();
      }
      msg = explain(e);
      bad = true;
    }
    this.busy = false;
    await this.load();
    this.say(msg, bad);
  }

  /** The Enable click: the permission prompt, then the subscription, then the broker. */
  private enable(): Promise<void> {
    // requestPermission is the first call in the click (Safari wants it inside the gesture).
    const asked = this.env.requestPermission();
    return this.act(async () => {
      await enableHere(this.api, this.env, this.view!.push.vapid_public_key, asked);
      return "Notifications are on for this browser. Send a test to check.";
    });
  }

  private disable(): Promise<void> {
    return this.act(async () => {
      const l = this.local;
      const mine = this.view?.push.subscriptions.find((s) => s.endpoint_sha256 === l.hash);
      if (l.sub) await l.sub.unsubscribe().catch(() => false);
      this.env.remember(null);
      if (mine) await this.api.pushRemove!(mine.id);
      return "Notifications are off for this browser.";
    });
  }

  private test(id: string): Promise<void> {
    return this.act(async () => {
      await this.api.pushTest!(id);
      return "Test sent. It should arrive in a few seconds.";
    });
  }

  private remove(s: PushSubscriptionView): Promise<void> {
    return this.act(async () => {
      if (s.endpoint_sha256 === this.local.hash) {
        await this.local.sub?.unsubscribe().catch(() => false);
        this.env.remember(null);
      }
      await this.api.pushRemove!(s.id);
      return `Removed ${s.label}.`;
    });
  }

  /** Remove an iPhone or iPad: the same click as a browser's Remove (no tap, like adding one;
   * decision 261130-105500-02), audited and announced by the broker. */
  private removeApple(d: AppleDeviceView): Promise<void> {
    return this.act(async () => {
      await this.api.appleRemove!(d.id);
      return `Removed apple:${d.ref}. If the app on it turns alerts on again, that is announced as a new device.`;
    });
  }

  private ntfyTest(): Promise<void> {
    return this.act(async () => {
      await this.api.ntfyTest!();
      return "Test sent to ntfy.";
    });
  }

  private button(label: string, cls: string, fn: () => Promise<void>): HTMLButtonElement {
    return h("button", { class: `btn ${cls}`.trim(), type: "button", on: { click: () => void fn() } }, label);
  }

  /** "This browser": what it can do and the one button that fits. */
  private hereCard(): HTMLElement {
    const v = this.view!, env = this.env, out: Child[] = [h("h3", null, "This browser")];
    const mine = v.push.subscriptions.find((s) => s.endpoint_sha256 === this.local.hash);
    if (!v.push.available) {
      out.push(h("p", { class: "muted" }, "This broker is running in a mode without Web Push (setup or maintenance). ntfy, below, still works if it is set up."));
    } else if (!env.supported()) {
      out.push(h("p", { class: "muted" }, env.ios() ? "On iPhone and iPad, notifications work only when aqmas is opened from the Home Screen: Share → Add to Home Screen, open it from there, then enable." : "This browser cannot receive push notifications. Use another browser, or ntfy below."));
    } else if (env.ios() && !env.standalone()) {
      out.push(h("p", { class: "muted" }, "On iPhone and iPad, notifications work only when aqmas is opened from the Home Screen: Share → Add to Home Screen, open it from there, then enable."));
    } else if (this.local.permission === "denied") {
      out.push(h("p", { class: "warn" }, "Notifications are blocked for this site. Allow them in the browser's site settings, then reload this page."));
    } else if (mine) {
      out.push(
        h("p", null, "On: this browser shows a notification for every new request, even with this page minimised or closed (while the browser runs)."),
        h("div", { class: "actions start" }, this.button("Send a test notification", "", () => this.test(mine.id)), this.button("Turn off on this browser", "deny", () => this.disable())),
      );
    } else {
      const full = v.push.subscriptions.length >= v.push.max_subscriptions;
      const b = this.button("Enable notifications on this browser", "approve", () => this.enable());
      b.disabled = full;
      out.push(
        h("p", { class: "muted" }, "Get a notification for every new request, even with this page minimised or closed (while the browser runs). The browser asks for permission once."),
        h("div", { class: "actions start" }, b),
        full ? h("p", { class: "warn" }, `${v.push.max_subscriptions} browsers already get notifications: remove one first.`) : null,
      );
    }
    return h("article", { class: "card notify-here" }, out);
  }

  private row(s: PushSubscriptionView): HTMLElement {
    const here = s.endpoint_sha256 === this.local.hash;
    const when = (iso: string) => h("time", { datetime: iso, title: absoluteTime(iso) }, ago(iso));
    const failedLast = !!s.last_failure_at && (!s.last_success_at || Date.parse(s.last_failure_at) >= Date.parse(s.last_success_at));
    return h(
      "article",
      { class: `row notify-sub${here ? " current" : ""}`, "data-id": s.id, "aria-label": `Notifications on ${vt(s.label)}` },
      h("h4", null, h("bdi", null, vt(s.label)), here ? [" ", h("span", { class: "badge this" }, "This browser")] : null),
      h(
        "dl",
        { class: "facts" },
        h("dt", null, "Push service"),
        h("dd", { class: "mono" }, vt(s.service)),
        h("dt", null, "Added"),
        h("dd", null, h("time", { datetime: s.created_at, title: absoluteTime(s.created_at) }, shortDate(s.created_at))),
        h("dt", null, "Last delivered"),
        h("dd", null, s.last_success_at ? when(s.last_success_at) : h("span", { class: "muted" }, "not yet")),
        s.last_failure_at ? [h("dt", null, "Last failure"), h("dd", { class: failedLast ? "warn" : "muted" }, when(s.last_failure_at), s.last_error ? ` (${vt(s.last_error)})` : "")] : null,
      ),
      h("div", { class: "actions" }, this.button("Test", "", () => this.test(s.id)), this.button("Remove", "deny", () => this.remove(s))),
    );
  }

  /** An iPhone or iPad registered for Apple alerts. No "This device" badge: a browser cannot
   * know which installation, if any, is the device it runs on. */
  private appleRow(d: AppleDeviceView, channel: string): HTMLElement {
    const when = (iso?: string) => (iso ? h("time", { datetime: iso, title: absoluteTime(iso) }, shortDate(iso)) : h("span", { class: "muted" }, "not recorded"));
    const name = `apple:${vt(d.ref)}`;
    return h(
      "article",
      { class: `row notify-apple-device${d.active ? "" : " inactive"}`, "data-id": d.id, "aria-label": `Apple alerts on ${name}` },
      h("h4", null, "iPhone or iPad ", h("span", { class: "mono" }, name)),
      h(
        "dl",
        { class: "facts" },
        h("dt", null, "Environment"),
        h("dd", null, vt(d.environment), d.topic ? [" (", h("span", { class: "mono" }, vt(d.topic)), ")"] : null),
        d.active ? null : [h("dt", null, "Alerts"), h("dd", { class: "warn" }, "None: the broker now sends to ", h("span", { class: "mono" }, vt(channel)), ".")],
        h("dt", null, "Registered"),
        h("dd", null, when(d.created_at)),
        h("dt", null, "Updated"),
        h("dd", null, when(d.updated_at)),
        h("dt", null, "Registered from"),
        h("dd", null, d.from ? h("span", { class: "mono" }, vt(d.from)) : h("span", { class: "muted" }, "not recorded")),
      ),
      h("div", { class: "actions" }, this.button("Remove", "deny", () => this.removeApple(d))),
    );
  }

  /** "iPhones and iPads": the devices registered for Apple alerts, each with Remove, so a
   * device someone else registered need not be in hand to be removed. */
  private appleList(a: AppleView): HTMLElement {
    const on = a.devices.filter((d) => d.active).length;
    return h(
      "div",
      { class: "notify-list notify-apple" },
      h("h3", null, `iPhones and iPads that get Apple alerts (${on} of ${a.max_devices})`),
      h("p", { class: "muted" }, "Each one was registered from the aqmas app, and each registration was announced with its reference (apple:…). This page cannot tell which of them, if any, is the device you are holding. Remove one you do not recognise: its alerts stop at once."),
      a.devices.length ? a.devices.map((d) => this.appleRow(d, a.channel)) : h("p", { class: "empty" }, "None yet."),
    );
  }

  /** The topic URL, after a passkey tap of its own (docs/NOTIFICATIONS.md, "Subscribe on the
   * phone"): checked against the words on the card before the tap is offered. */
  private reveal(): Promise<void> {
    return this.act(async () => {
      const deps = this.hooks.reveal!, host = this.view!.ntfy.host;
      const b = await this.api.ntfyReveal!<Review>("challenge", { host });
      const tap = await checkTap(b, expectedNtfyReveal(host, deps.seal()), deps.rp ?? location.hostname, { allowOpen: false });
      const out = await this.api.ntfyReveal!<{ topic_url: string }>("finish", { challenge_id: b.challenge_id, ...(await tap.sign(deps.auth)) });
      const problem = typeof out.topic_url === "string" ? ntfyProblem(out.topic_url) : "The broker answered without a topic URL.";
      if (problem) return Promise.reject(Error(problem));
      // Keyed on the host this page sent, which the signed text named.
      this.revealed = { ...ntfySubscription(out.topic_url)!, shownFor: host };
      this.keepReveal = true; // the reload act() does next draws it
      return "The subscription is shown below. Hide it when you are done.";
    });
  }

  /** A change of the address phones subscribe at ("" clears it): its own passkey tap, over
   * the text checked first against what the card shows. */
  private changeSubscribeAt(next: string): Promise<void> {
    return this.act(async () => {
      const deps = this.hooks.reveal!, n = this.view!.ntfy;
      const old = n.subscribe_at ?? "", revision = n.subscribe_revision ?? 0;
      const b = await this.api.ntfySubscribeAt!<Review>("challenge", { old, new: next, revision });
      const tap = await checkTap(b, expectedNtfySubscribeAt(old, next, revision + 1, deps.seal()), deps.rp ?? location.hostname, { allowOpen: false });
      await this.api.ntfySubscribeAt!("finish", { challenge_id: b.challenge_id, ...(await tap.sign(deps.auth)) });
      this.editing = null;
      return next ? `Phones now subscribe at ${next}.` : "Cleared: phones subscribe at the server the broker publishes to.";
    });
  }

  private hide(): void {
    this.revealed = null;
    this.render();
    this.say("Hidden.");
  }

  /** A link out of the page: new tab, without this page as its opener or referrer. */
  private static link(text: Child, href: string, cls = ""): HTMLAnchorElement {
    const a = h("a", { class: cls || undefined }, text);
    a.href = href;
    if (!href.startsWith("ntfy:")) {
      a.target = "_blank";
      a.rel = "noopener noreferrer";
    }
    return a;
  }

  /** The ntfy apps, in the owner's words. */
  private static apps(): HTMLElement {
    const L = NotificationsPanel.link;
    return h("p", { class: "notify-apps" }, "The ntfy app: Android on ", L("Google Play", NTFY_LINKS.play), " or ", L("F-Droid", NTFY_LINKS.fdroid), "; iPhone and iPad on the ", L("App Store", NTFY_LINKS.appStore), ".");
  }

  private ntfyCard(): HTMLElement {
    const n = this.view!.ntfy, L = NotificationsPanel.link;
    if (!n.configured) {
      this.revealed = null;
      return h(
        "article",
        { class: "card notify-ntfy" },
        h("h3", null, "ntfy"),
        h("p", null, "Not set up. ntfy is a free notification app for your phone: the broker posts each notice to a ", h("em", null, "topic"), " on an ntfy server, and the app, subscribed to that topic, shows it. It is a second channel beside this browser, and works with this page closed."),
        NotificationsPanel.apps(),
        h(
          "ol",
          { class: "notify-steps" },
          h("li", null, "Choose a long random topic: whoever knows its name can read the notices (host names, paths, Refs) and send fake ones. For example ", h("code", null, "https://ntfy.sh/aqmas-"), " followed by 32 random hex characters (", h("code", null, "openssl rand -hex 16"), "). Never reuse it. On your own ntfy server, give the broker a user that may only publish."),
          h("li", null, "Give it to the broker. Unsealed: the bastion configuration, ", h("code", null, "[ntfy] topic_url"), ", then restart aqmasd. Sealed: on the bastion, ", h("code", null, "sudo -u aqmas aqmasd notice-topic"), " (reads the URL, does not echo it, no restart)."),
          h("li", null, "Subscribe to the topic in the app, then come back here and send a test."),
        ),
        h("p", { class: "muted" }, "Step by step: ", L("docs/NOTIFICATIONS.md", NTFY_LINKS.guide), " (ntfy), and ntfy's own ", L("guide to the phone app", NTFY_LINKS.docs), "."),
        n.subscribe_at ? this.storedSubscribeAt(n.subscribe_at) : null,
      );
    }
    const from = n.source === "database" ? "stored in the broker's database" : n.source === "config" ? "from the bastion configuration" : "";
    // Shown only for the host it was asked for (load() forgets it at the next reload anyway).
    const r = this.revealed && this.revealed.shownFor === n.host ? this.revealed : null;
    if (!r) this.revealed = null;
    const canReveal = !!this.hooks.reveal && !!this.api.ntfyReveal;
    const at = n.subscribe_at ?? "";
    // The app's "Use another server" wants the address phones subscribe at, when there is one.
    const server = at && !/^https:\/\/ntfy\.sh$/.test(at) ? ["tick “Use another server” and enter ", h("span", { class: "mono" }, vt(at)), "."] : ["For a server other than ntfy.sh, tick “Use another server” and enter it."];
    return h(
      "article",
      { class: "card notify-ntfy" },
      h("h3", null, "ntfy"),
      h("p", null, "Sends to ", h("span", { class: "mono" }, vt(n.host || "?")), from ? ` (${from})` : "", ". The rest of the topic URL is a secret and is not shown unless you ask below."),
      h("div", { class: "actions start" }, this.button("Send a test to ntfy", "", () => this.ntfyTest())),
      this.subscribeAtSection(),
      h(
        "section",
        { class: "notify-subscribe" },
        h("h4", null, "Subscribe on your phone"),
        NotificationsPanel.apps(),
        h("ol", { class: "notify-steps" }, h("li", null, "In the app, tap + (Subscribe to topic) and enter the topic name. ", at && server.length > 1 ? "Then " : "", ...server), h("li", null, "Send a test from here: the phone should show “aqmas: test notification”.")),
        r
          ? this.subscription(at ? ntfySubscription(r.url, at)! : r, !!at)
          : [
              h("p", { class: "muted" }, "The topic name is a secret: anyone who has it, or the link, can read every notice and send fake ones. Showing it takes a passkey tap, is logged, and is announced on ntfy and the other browsers."),
              canReveal ? h("div", { class: "actions start" }, this.button("Show the subscription…", "", () => this.reveal())) : null,
            ],
      ),
    );
  }

  /** "Phones subscribe at": the owner's address for phones, when the broker publishes to an
   * address phones cannot reach (docs/NOTIFICATIONS.md, "Phones subscribe at"). */
  private subscribeAtSection(): HTMLElement {
    const n = this.view!.ntfy, at = n.subscribe_at ?? "";
    const canChange = !!this.hooks.reveal && !!this.api.ntfySubscribeAt;
    const out: Child[] = [h("h4", null, "Phones subscribe at")];
    if (at) {
      const differs = hostOf(at) !== hostOf(n.host);
      out.push(
        h("p", null, "Phones subscribe at ", h("span", { class: "mono notify-subscribe-address" }, vt(at)), "."),
        differs ? h("p", { class: "notify-subscribe-differs" }, "The broker publishes to ", h("span", { class: "mono" }, vt(n.host || "?")), ", another address: it keeps publishing there, and phones are told this one. Both must reach the same ntfy server.") : null,
        at.startsWith("http:") ? h("p", { class: "warn notify-subscribe-plain" }, "This address is plain http: a phone away from your network normally needs https, and over http the topic name crosses the network unencrypted.") : null,
      );
    } else {
      out.push(
        h("p", null, "Phones subscribe at the server the broker publishes to (", h("span", { class: "mono" }, vt(n.host || "?")), ")."),
        h("p", { class: "muted" }, "If the broker publishes over your local network (such as http://192.0.2.7:8080), a phone away from home cannot reach that address. Set the public address of the same ntfy server (such as https://ntfy.example.com): the subscription below then uses it, and the broker keeps publishing where it does."),
      );
    }
    if (canChange) {
      if (this.editing) out.push(this.subscribeForm(at));
      else
        out.push(
          h(
            "div",
            { class: "actions start" },
            at
              ? [
                  this.button("Change…", "", async () => this.openForm(at)),
                  this.button("Clear", "deny", () => this.changeSubscribeAt("")),
                ]
              : this.button("Set the address phones subscribe at…", "", async () => this.openForm("")),
          ),
        );
      out.push(h("p", { class: "muted" }, "Changing it takes a passkey tap, is logged, and is announced on ntfy and the other browsers: an address you did not set could have you type the topic name into someone else's server."));
    }
    return h("section", { class: "notify-subscribe-at" }, out);
  }

  /** Without a topic, an address phones subscribe at that is still stored: shown, and Clear. */
  private storedSubscribeAt(at: string): HTMLElement {
    const canChange = !!this.hooks.reveal && !!this.api.ntfySubscribeAt;
    return h(
      "section",
      { class: "notify-subscribe-at" },
      h("h4", null, "Phones subscribe at"),
      h("p", null, "An address phones subscribe at is still stored: ", h("span", { class: "mono notify-subscribe-address" }, vt(at)), ". It applies again once ntfy is set up; clear it if it is no longer right."),
      canChange ? h("div", { class: "actions start" }, this.button("Clear", "deny", () => this.changeSubscribeAt(""))) : null,
    );
  }

  private openForm(value: string): void {
    this.editing = { value };
    this.render();
    this.el.querySelector<HTMLInputElement>("#notify-subscribe-input")?.focus();
  }

  /** The address being typed, checked as the broker checks it at every keystroke. */
  private subscribeForm(current: string): HTMLElement {
    const input = h("input", { type: "text", class: "text mono", id: "notify-subscribe-input", inputmode: "url", autocomplete: "off", spellcheck: "false", placeholder: "https://ntfy.example.com", maxlength: "256" });
    input.value = this.editing!.value;
    const hint = h("p", { class: "hint notify-subscribe-hint", "aria-live": "polite" });
    const save = this.button("Save with a passkey", "approve", () => {
      const a = subscribeAddress(input.value);
      return a.problem || !a.value ? Promise.resolve(this.say(a.problem || "Enter an address, or Cancel.", true)) : this.changeSubscribeAt(a.value);
    });
    const check = () => {
      if (this.editing) this.editing.value = input.value;
      const a = subscribeAddress(input.value);
      const same = !!a.value && a.value === current;
      hint.textContent = vt(a.problem || (same ? "That is the address already set." : a.plain ? "Plain http: a phone away from your network normally needs https, and over http the topic name crosses the network unencrypted." : a.value && a.value !== input.value.trim() ? `Saved as ${a.value}.` : "The ntfy server's address, without the topic: an origin and, if the server sits under a path, that path."));
      hint.classList.toggle("error", !!a.problem);
      hint.classList.toggle("warn", !a.problem && a.plain);
      save.disabled = this.busy || !!a.problem || !a.value || same;
    };
    input.addEventListener("input", check);
    input.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !save.disabled) save.click();
    });
    check();
    return h(
      "div",
      { class: "notify-subscribe-form" },
      h("div", { class: "field" }, h("label", { for: input.id }, "Address phones subscribe at"), input, hint),
      h(
        "div",
        { class: "actions start" },
        save,
        this.button("Cancel", "", async () => {
          this.editing = null;
          this.render();
        }),
      ),
    );
  }

  /** The revealed subscription: what to type, what to tap, and the warnings that go with it.
   * With an address phones subscribe at (`atSet`), the publish URL is labelled as that. */
  private subscription(r: NtfySubscription, atSet = false): Child {
    const L = NotificationsPanel.link;
    return [
      h("p", { class: "warn" }, "Anyone with this topic name or these links can read every notice and send fake ones. Do not paste them into a chat, a ticket or a screenshot."),
      h(
        "dl",
        { class: "facts notify-topic" },
        h("dt", null, "Topic name"),
        h("dd", { class: "mono" }, vt(r.topic)),
        h("dt", null, "Server"),
        h("dd", { class: "mono" }, r.server ? vt(r.server) : "ntfy.sh (the app's default)"),
        h("dt", null, atSet ? "Broker publishes to" : "Topic URL"),
        h("dd", { class: "mono notify-url" }, vt(r.url)),
      ),
      h(
        "p",
        { class: "notify-links" },
        r.deepLink ? [L("Open in the ntfy app", r.deepLink, "btn"), " (Android; on iPhone type the topic name in the app) "] : null,
        L("Open in the browser", r.web, "btn"),
      ),
      r.credentials
        ? h("p", { class: "warn notify-credentials" }, "This topic URL carries the broker's credentials for publishing (ntfy's auth parameter or a user name and password). The topic name and the links above leave them out. Subscribe in the app with a user that may read the topic (app Settings → Users), ideally a read-only one, rather than the broker's.")
        : null,
      h("div", { class: "actions start" }, this.button("Hide", "", async () => this.hide())),
    ];
  }

  render(): void {
    const v = this.view;
    if (!v) {
      replace(this.el, h("p", { class: "error" }, vt(this.loadError || "Loading…")), this.status);
      return;
    }
    const subs = v.push.subscriptions;
    replace(
      this.el,
      this.hereCard(),
      this.status,
      v.push.available
        ? h(
            "div",
            { class: "notify-list" },
            h("h3", null, `Browsers that get notifications (${subs.length} of ${v.push.max_subscriptions})`),
            subs.length ? subs.map((s) => this.row(s)) : h("p", { class: "empty" }, "None yet."),
          )
        : null,
      v.apple?.available ? this.appleList(v.apple) : null,
      this.ntfyCard(),
    );
  }
}

/** The one-time offer on the Approvals page: once per browser (this site's storage in this
 * browser profile, or a Home Screen app on iPhone and iPad), a card asks whether this browser
 * should get notifications. "Turn on" is the click the browser's own permission prompt needs;
 * either answer, or turning them on under Settings, ends the offer for good. It is not made
 * where it could not work (no Web Push, an iPhone tab outside the Home Screen, notifications
 * blocked for the site, the list full) or where this browser is on already. */
export class NotificationOffer {
  readonly el = h("div", { class: "notify-offer-slot" });
  private busy = false;

  constructor(
    private api: Api,
    private env: PushEnv = browserPushEnv(),
    private hooks: { done?: (text: string, bad: boolean) => void; signedOut?: () => void } = {},
  ) {}

  /** Decide, and draw the card when it is wanted (nothing otherwise). */
  async load(): Promise<void> {
    const vapid = await this.wanted();
    if (vapid !== null && this.el.isConnected && !this.env.offered()) this.render(vapid);
  }

  /** The broker's push key when the offer should be made, else null. */
  private async wanted(): Promise<string | null> {
    const env = this.env;
    if (env.offered() || !this.api.notifications || !this.api.pushSubscribe) return null;
    // Turned on from this page before (its endpoint may since have rotated; Settings registers
    // the new one): on already.
    if (env.remembered() !== null) {
      env.markOffered();
      return null;
    }
    if (!env.supported() || (env.ios() && !env.standalone()) || env.permission() === "denied") return null;
    let v: NotificationsView;
    try {
      v = await this.api.notifications();
    } catch (e) {
      // Only while the card's page is still shown (the owner may have moved on, or signed out).
      if (e instanceof ApiError && e.code === "unauthenticated" && this.el.isConnected) this.hooks.signedOut?.();
      return null;
    }
    if (!v.push.available || !v.push.vapid_public_key || v.push.subscriptions.length >= v.push.max_subscriptions) return null;
    if (env.permission() === "granted") {
      try {
        const sub = await env.subscription();
        const hash = sub ? await endpointHash(sub.endpoint) : null;
        if (hash && v.push.subscriptions.some((s) => s.endpoint_sha256 === hash)) {
          env.markOffered(); // on already (turned on before the offer existed)
          return null;
        }
      } catch {
        /* the service worker is not ready: offer it; the click finds out */
      }
    }
    return v.push.vapid_public_key;
  }

  private render(vapid: string): void {
    const on = h("button", { class: "btn approve", type: "button", on: { click: () => void this.turnOn(vapid) } }, "Turn on notifications");
    const later = h("button", { class: "btn", type: "button", on: { click: () => this.notNow() } }, "Not now");
    replace(
      this.el,
      h(
        "article",
        { class: "card notify-offer", "aria-label": "Notifications on this browser" },
        h("h2", null, "Get a notification for each new request?"),
        h("p", null, "This browser can show one even with this page minimised or closed (while the browser runs). It asks for permission once; this is the only time aqmas offers it here."),
        h("div", { class: "actions start" }, on, later),
        h("p", { class: "muted" }, "You can turn them on or off at any time under Settings → Notifications."),
      ),
    );
    on.disabled = later.disabled = true;
    setTimeout(() => {
      if (!this.busy) on.disabled = later.disabled = false;
    }, OFFER_ARM_MS);
  }

  /** Remove the card; focus that was on it goes to the page's main region (never <body>). */
  private close(): void {
    const had = this.el.contains(document.activeElement);
    replace(this.el);
    const main = had ? this.el.closest<HTMLElement>("main") : null;
    if (main) {
      main.setAttribute("tabindex", "-1");
      main.focus({ preventScroll: true });
    }
  }

  private finish(text: string, bad = false): void {
    this.close();
    this.hooks.done?.(text, bad);
  }

  private notNow(): void {
    if (this.busy) return;
    // Answered meanwhile (in another tab, or by a prompt this page left open): just go.
    if (this.env.offered()) return this.close();
    this.env.markOffered();
    this.finish("Not now: Settings → Notifications turns them on whenever you want.");
  }

  private async turnOn(vapid: string): Promise<void> {
    if (this.busy) return;
    // requestPermission is the first call in the click (Safari wants it inside the gesture).
    const asked = this.env.requestPermission();
    this.busy = true;
    for (const b of this.el.querySelectorAll<HTMLButtonElement>("button")) b.disabled = true;
    try {
      await enableHere(this.api, this.env, vapid, asked);
      this.finish("Notifications are on for this browser. Settings → Notifications sends a test.");
    } catch (e) {
      if (e instanceof ApiError && e.code === "unauthenticated") {
        this.close();
        this.hooks.signedOut?.();
      } else if (e instanceof NotAllowed) this.finish(`${e.message} Settings → Notifications can turn them on later.`);
      else this.finish(`${explain(e)} Settings → Notifications can try again.`, true);
    } finally {
      this.busy = false;
    }
  }
}
