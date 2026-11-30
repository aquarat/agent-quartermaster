// Settings → Notifications (docs/NOTIFICATIONS.md): Web Push on this browser, the list of
// browsers that get notifications, and the ntfy channel. Also the page's side of the service
// worker: registering it, following a notification click, closing notifications once the
// Approvals page shows what they announced.
//
// The permission prompt comes only from the "Enable" button: nothing here asks on load.
import { ApiError, type Api } from "./api";
import { h, replace, type Child } from "./dom";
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
  ntfy: { configured: boolean; host: string; source: "config" | "database" | "" };
  push: { available: boolean; vapid_public_key: string; max_subscriptions: number; subscriptions: PushSubscriptionView[] };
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
}

const STORE_KEY = "aqmas.push.endpoint-url";

/** The real browser. Every call tolerates a missing API (it is "unsupported" then). */
export function browserPushEnv(): PushEnv {
  const nav = () => (typeof navigator === "undefined" ? undefined : navigator);
  const touchMac = () => /Macintosh/.test(nav()?.userAgent ?? "") && (nav()?.maxTouchPoints ?? 0) > 1;
  const reg = async () => {
    const r = await nav()!.serviceWorker.ready;
    return r;
  };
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

export class NotificationsPanel {
  readonly el = h("div", { class: "notify-panel" });
  private view: NotificationsView | null = null;
  private local: Local = { sub: null, hash: null, permission: "default" };
  private status = h("p", { class: "notify-status", role: "status" });
  private busy = false;
  private loadError = "";

  constructor(
    private api: Api,
    private env: PushEnv = browserPushEnv(),
    private hooks: { signedOut?: () => void } = {},
  ) {}

  /** Read the broker's view and this browser's state, re-register if needed, draw. */
  async load(): Promise<void> {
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
      const perm = await asked;
      if (perm !== "granted") return Promise.reject(Error(perm === "denied" ? "Notifications are blocked for this site. Allow them in the browser's site settings, then try again." : "Notifications were not allowed."));
      const v = this.view!;
      const sub = await this.env.subscribe(fromB64url(v.push.vapid_public_key));
      await this.api.pushSubscribe!(bodyOf(sub, this.env.label()));
      this.env.remember(sub.endpoint);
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

  private ntfyCard(): HTMLElement {
    const n = this.view!.ntfy;
    if (!n.configured)
      return h(
        "article",
        { class: "card notify-ntfy" },
        h("h3", null, "ntfy"),
        h("p", null, "Not set up. ntfy is a second channel, for example on a phone without this page: the broker publishes to a topic URL and the ntfy app subscribed to that topic shows the alert."),
        h("p", { class: "muted" }, "On an unsealed broker the topic URL goes in the bastion configuration under ", h("code", null, "[ntfy] topic_url"), "; a sealed broker keeps it in its database, set with ", h("code", null, "aqmasd notice-topic"), ". See docs/NOTIFICATIONS.md."),
      );
    const from = n.source === "database" ? "stored in the broker's database" : n.source === "config" ? "from the bastion configuration" : "";
    return h(
      "article",
      { class: "card notify-ntfy" },
      h("h3", null, "ntfy"),
      h("p", null, "Sends to ", h("span", { class: "mono" }, vt(n.host || "?")), from ? ` (${from})` : "", ". The rest of the topic URL is a secret and is not shown."),
      h("div", { class: "actions start" }, this.button("Send a test to ntfy", "", () => this.ntfyTest())),
    );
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
      this.ntfyCard(),
    );
  }
}
