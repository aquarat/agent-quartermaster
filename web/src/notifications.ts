// Settings → Notifications (docs/NOTIFICATIONS.md): Web Push on this browser, the list of
// browsers that get notifications, and the ntfy channel. Also the page's side of the service
// worker: registering it, following a notification click, closing notifications once the
// Approvals page shows what they announced.
//
// The permission prompt comes only from the "Enable" button: nothing here asks on load.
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

/** The ntfy apps and docs (from docs.ntfy.sh, "Subscribe from your phone"). */
export const NTFY_LINKS = {
  play: "https://play.google.com/store/apps/details?id=io.heckel.ntfy",
  fdroid: "https://f-droid.org/en/packages/io.heckel.ntfy/",
  appStore: "https://apps.apple.com/us/app/ntfy/id1625396347",
  docs: "https://docs.ntfy.sh/subscribe/phone/",
  /** aqmas's own page on it (the public repository's copy). */
  guide: "https://github.com/aquarat/agent-quartermaster/blob/main/docs/NOTIFICATIONS.md#ntfy",
} as const;

/** What subscribing to a topic URL takes, from the URL the broker revealed. */
export interface NtfySubscription {
  /** The URL exactly as the broker publishes to it. */
  url: string;
  /** host[:port] */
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

/** Splits a topic URL for subscribing (null when ntfyProblem says why not). */
export function ntfySubscription(raw: string): NtfySubscription | null {
  if (ntfyProblem(raw)) return null;
  const u = new URL(raw);
  const parts = u.pathname.split("/").filter((p) => p !== "");
  const topic = decodeURIComponent(parts.pop()!);
  const base = parts.length ? "/" + parts.join("/") : "";
  const origin = `${u.protocol}//${u.host}`;
  const credentials = u.username !== "" || u.password !== "" || u.searchParams.has("auth");
  const server = u.host === "ntfy.sh" && u.protocol === "https:" && !base ? "" : origin + base;
  return {
    url: raw,
    host: u.host,
    topic,
    server,
    web: `${origin}${base}/${topic}`,
    deepLink: base ? "" : `ntfy://${u.host}/${topic}${u.protocol === "http:" ? "?secure=false" : ""}`,
    credentials,
  };
}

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

/** Lowercase hex SHA-256 of a URL (the broker's endpoint_sha256 and topic_sha256). */
async function sha256Hex(s: string): Promise<string> {
  return endpointHash(s);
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

/** What the ntfy reveal needs from the page: the passkey and, on a sealed broker, the
 * installation and epoch the signed text names. */
export interface RevealDeps {
  auth: Authenticator;
  seal(): { installation: string; epoch: string } | null;
  /** The relying party id (default location.hostname). */
  rp?: string;
}

/** The canonical the page expects for the ntfy reveal, before issued_at and nonce.
 * `topicSha256` is the broker's SHA-256 of the whole topic URL: the page cannot know it
 * beforehand, so it takes the broker's (64 lowercase hex characters only) and checks the
 * revealed URL against it afterwards. */
export function expectedNtfyReveal(host: string, seal: { installation: string; epoch: string } | null, topicSha256: unknown): Record<string, unknown> {
  if (typeof topicSha256 !== "string" || !/^[0-9a-f]{64}$/.test(topicSha256)) throw Error("Canonical differs from the reviewed action");
  const m: Record<string, unknown> = { v: 3, object: "notifications", action: "ntfy-reveal", id: "ntfy", host, topic_sha256: topicSha256 };
  if (seal) Object.assign(m, { installation: seal.installation, epoch: seal.epoch });
  return m;
}

export class NotificationsPanel {
  readonly el = h("div", { class: "notify-panel" });
  private view: NotificationsView | null = null;
  /** The topic URL after a passkey tap, with the host the broker answered it for; only in
   * this page's memory, until Hide or reload, and only while the view shows that host. */
  private revealed: (NtfySubscription & { shownFor: string }) | null = null;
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

  /** The topic URL, after a passkey tap of its own (docs/NOTIFICATIONS.md, "Subscribe on the
   * phone"): checked against the words on the card before the tap is offered. */
  private reveal(): Promise<void> {
    return this.act(async () => {
      const deps = this.hooks.reveal!, host = this.view!.ntfy.host;
      const b = await this.api.ntfyReveal!<Review>("challenge", { host });
      let signed: unknown;
      try {
        signed = (JSON.parse(b.canonical) as Record<string, unknown>)["topic_sha256"];
      } catch {
        signed = undefined;
      }
      const tap = await checkTap(b, expectedNtfyReveal(host, deps.seal(), signed), deps.rp ?? location.hostname, { allowOpen: false });
      const out = await this.api.ntfyReveal!<{ topic_url: string; host: string }>("finish", { challenge_id: b.challenge_id, ...(await tap.sign(deps.auth)) });
      if (typeof out.topic_url !== "string" || (await sha256Hex(out.topic_url)) !== signed) return Promise.reject(Error("The broker answered with another topic than the one you signed for: reload and try again."));
      const problem = ntfyProblem(out.topic_url);
      if (problem) return Promise.reject(Error(problem));
      this.revealed = { ...ntfySubscription(out.topic_url)!, shownFor: String(out.host) };
      return "The subscription is shown below. Hide it when you are done.";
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
      );
    }
    const from = n.source === "database" ? "stored in the broker's database" : n.source === "config" ? "from the bastion configuration" : "";
    // Keyed on the host the broker answered for, which is the view's host (one string on the
    // broker): another topic host, and the shown topic is forgotten.
    const r = this.revealed && this.revealed.shownFor === n.host ? this.revealed : null;
    if (!r) this.revealed = null;
    const canReveal = !!this.hooks.reveal && !!this.api.ntfyReveal;
    return h(
      "article",
      { class: "card notify-ntfy" },
      h("h3", null, "ntfy"),
      h("p", null, "Sends to ", h("span", { class: "mono" }, vt(n.host || "?")), from ? ` (${from})` : "", ". The rest of the topic URL is a secret and is not shown unless you ask below."),
      h("div", { class: "actions start" }, this.button("Send a test to ntfy", "", () => this.ntfyTest())),
      h(
        "section",
        { class: "notify-subscribe" },
        h("h4", null, "Subscribe on your phone"),
        NotificationsPanel.apps(),
        h("ol", { class: "notify-steps" }, h("li", null, "In the app, tap + (Subscribe to topic) and enter the topic name. For a server other than ntfy.sh, tick “Use another server” and enter it."), h("li", null, "Send a test from here: the phone should show “aqmas: test notification”.")),
        r
          ? this.subscription(r)
          : [
              h("p", { class: "muted" }, "The topic name is a secret: anyone who has it, or the link, can read every notice and send fake ones. Showing it takes a passkey tap, is logged, and is announced on ntfy and the other browsers."),
              canReveal ? h("div", { class: "actions start" }, this.button("Show the subscription…", "", () => this.reveal())) : null,
            ],
      ),
    );
  }

  /** The revealed subscription: what to type, what to tap, and the warnings that go with it. */
  private subscription(r: NtfySubscription): Child {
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
        h("dt", null, "Topic URL"),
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
      this.ntfyCard(),
    );
  }
}
