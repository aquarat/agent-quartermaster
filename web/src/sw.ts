// The service worker (built by build.ts as dist/sw.js, scope "/"): shows the broker's Web Push
// messages as notifications and opens the page on a click (docs/NOTIFICATIONS.md).
//
// It has no fetch handler and caches nothing: the page always comes from the broker. What it
// shows is plain text from parsePayload; what it opens is one of the fixed addresses of
// safeUrl, on this origin.
import { PENDING_TAG, clickUrl, fallbackNote, noteFor, parsePayload, uaLabel, type NoteSpec } from "./pushPayload";

// The DOM lib types the page; these are the few service worker types this file needs.
interface WindowClientLike {
  url: string;
  focus(): Promise<unknown>;
  postMessage(m: unknown): void;
}
interface PushSubLike {
  endpoint: string;
  options?: { applicationServerKey?: ArrayBuffer | null };
  toJSON(): { endpoint?: string; keys?: Record<string, string> };
}
interface RegistrationLike {
  showNotification(title: string, options: NotificationOptions & { renotify?: boolean }): Promise<void>;
  getNotifications(filter?: { tag?: string }): Promise<{ data: unknown; close(): void }[]>;
  pushManager: { subscribe(o: { userVisibleOnly: boolean; applicationServerKey: ArrayBuffer }): Promise<PushSubLike> };
}
interface ExtendableEventLike extends Event {
  waitUntil(p: Promise<unknown>): void;
}
interface SWGlobal {
  registration: RegistrationLike;
  location: Location;
  navigator: Navigator;
  clients: { matchAll(o: { type: "window"; includeUncontrolled: boolean }): Promise<WindowClientLike[]>; openWindow(url: string): Promise<unknown>; claim(): Promise<void> };
  skipWaiting(): Promise<void>;
  addEventListener(type: string, fn: (ev: ExtendableEventLike & Record<string, unknown>) => void): void;
  fetch: typeof fetch;
}

const sw = self as unknown as SWGlobal;

sw.addEventListener("install", () => void sw.skipWaiting());
sw.addEventListener("activate", (ev) => ev.waitUntil(sw.clients.claim()));

async function show(text: string | null): Promise<void> {
  const p = parsePayload(text);
  let spec: NoteSpec;
  if (!p) spec = fallbackNote();
  else if (p.test || p.notice) spec = noteFor(p);
  else {
    const old = await sw.registration.getNotifications({ tag: PENDING_TAG }).catch(() => []);
    spec = noteFor(p, old.map((n) => n.data));
    for (const n of old) n.close();
  }
  await sw.registration.showNotification(spec.title, { body: spec.body, tag: spec.tag, data: spec.data, renotify: true, lang: "en-GB" });
}

sw.addEventListener("push", (ev) => {
  const data = ev["data"] as { text(): string } | null | undefined;
  let text: string | null = null;
  try {
    text = data ? data.text() : null;
  } catch {
    text = null;
  }
  // Always show something: browsers require a notification for every push.
  ev.waitUntil(show(text).catch(() => sw.registration.showNotification(fallbackNote().title, { body: fallbackNote().body, tag: PENDING_TAG })));
});

sw.addEventListener("notificationclick", (ev) => {
  const n = ev["notification"] as { data: unknown; close(): void };
  n.close();
  const path = clickUrl(n.data);
  const url = new URL(path, sw.location.origin).href;
  ev.waitUntil(
    (async () => {
      const wins = await sw.clients.matchAll({ type: "window", includeUncontrolled: true });
      const mine = wins.find((c) => {
        try {
          return new URL(c.url).origin === sw.location.origin;
        } catch {
          return false;
        }
      });
      if (mine) {
        await mine.focus();
        mine.postMessage({ type: "aqmas-open", url: path });
        return;
      }
      await sw.clients.openWindow(url);
    })(),
  );
});

/** The browser replaced the subscription: tell the broker the new one. Without a session
 * (it lasts hours) this fails, and the page re-registers on its next visit to Settings. */
sw.addEventListener("pushsubscriptionchange", (ev) => {
  ev.waitUntil(
    (async () => {
      let sub = ev["newSubscription"] as PushSubLike | null | undefined;
      const old = ev["oldSubscription"] as PushSubLike | null | undefined;
      const key = old?.options?.applicationServerKey;
      if (!sub && key) sub = await sw.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
      if (!sub) return;
      const j = sub.toJSON();
      await sw.fetch("/api/ui/notifications/push/subscribe", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-Aqmas": "1", Accept: "application/json" },
        // `replaces`: this browser's previous endpoint, so the broker keeps its entry (and its
        // label) instead of announcing a new browser.
        body: JSON.stringify({ endpoint: j.endpoint, keys: j.keys, label: uaLabel(sw.navigator.userAgent), ...(old?.endpoint ? { replaces: old.endpoint } : {}) }),
      });
    })().catch(() => undefined),
  );
});
