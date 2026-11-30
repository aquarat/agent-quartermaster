// The service worker's own event handlers (src/sw.ts), driven through a fake worker global:
// what a click opens, what a push shows, what a rotated subscription sends.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";

type Handler = (ev: Record<string, unknown>) => void;
const ORIGIN = "https://aqmas.example.com";

const handlers: Record<string, Handler> = {};
const log = {
  focused: [] as string[],
  posted: [] as unknown[],
  opened: [] as string[],
  shown: [] as { title: string; options: Record<string, unknown> }[],
  closed: 0,
  fetched: [] as { url: string; init: RequestInit }[],
  asked: [] as (string | undefined)[],
};
let clients: { url: string }[] = [];
let existing: { data: unknown; close(): void }[] = [];

const fakeSelf = {
  location: new URL(ORIGIN + "/sw.js"),
  navigator: { userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0" },
  addEventListener: (type: string, fn: Handler) => void (handlers[type] = fn),
  skipWaiting: async () => undefined,
  clients: {
    claim: async () => undefined,
    matchAll: async () =>
      clients.map((c) => ({
        url: c.url,
        focus: async () => void log.focused.push(c.url),
        postMessage: (m: unknown) => void log.posted.push(m),
      })),
    openWindow: async (u: string) => void log.opened.push(u),
  },
  registration: {
    showNotification: async (title: string, options: Record<string, unknown>) => void log.shown.push({ title, options }),
    getNotifications: async (f?: { tag?: string }) => {
      log.asked.push(f?.tag);
      return existing;
    },
    pushManager: { subscribe: async () => ({ endpoint: "https://push.example.net/fresh", toJSON: () => ({ endpoint: "https://push.example.net/fresh", keys: { p256dh: "P", auth: "A" } }) }) },
  },
  fetch: async (url: string, init: RequestInit) => {
    log.fetched.push({ url, init });
    return new Response("{}");
  },
};

let saved: PropertyDescriptor | undefined;
beforeAll(async () => {
  saved = Object.getOwnPropertyDescriptor(globalThis, "self");
  Object.defineProperty(globalThis, "self", { value: fakeSelf, configurable: true, writable: true });
  await import("../src/sw");
});
afterAll(() => {
  if (saved) Object.defineProperty(globalThis, "self", saved);
});

function reset(): void {
  for (const k of Object.keys(log) as (keyof typeof log)[]) {
    if (Array.isArray(log[k])) (log[k] as unknown[]).length = 0;
  }
  log.closed = 0;
  clients = [];
  existing = [];
}

async function fire(type: string, ev: Record<string, unknown>): Promise<void> {
  const waits: Promise<unknown>[] = [];
  handlers[type]!({ ...ev, waitUntil: (p: Promise<unknown>) => void waits.push(p) });
  await Promise.all(waits);
}

const note = (data: unknown) => ({ data, close: () => void log.closed++ });

describe("notificationclick", () => {
  test("focuses an open aqmas tab and tells it which card to show", async () => {
    reset();
    clients = [{ url: "https://elsewhere.example/" }, { url: ORIGIN + "/#/vault" }];
    await fire("notificationclick", { notification: note({ url: "/#r=ID1", items: [{ id: "ID1", host: "h", kind: "ssh" }], test: false, total: 1 }) });
    expect(log.closed).toBe(1);
    expect(log.focused).toEqual([ORIGIN + "/#/vault"]);
    expect(log.posted).toEqual([{ type: "aqmas-open", url: "/#r=ID1" }]);
    expect(log.opened).toEqual([]);
  });
  test("without an aqmas tab it opens one, on its own origin only", async () => {
    reset();
    clients = [{ url: "https://elsewhere.example/" }];
    await fire("notificationclick", { notification: note({ url: "https://evil.example/", items: [], test: false }) });
    expect(log.opened).toEqual([ORIGIN + "/"]);
    expect(log.posted).toEqual([]);
  });
  test("several waiting: the Approvals page; a notice or test: Settings", async () => {
    reset();
    const items = [{ id: "A1", host: "h", kind: "ssh" }, { id: "A2", host: "h", kind: "sign" }];
    await fire("notificationclick", { notification: note({ url: "/#r=A1", items, test: false, total: 2 }) });
    await fire("notificationclick", { notification: note({ url: "/#/settings", items: [], test: true }) });
    expect(log.opened).toEqual([ORIGIN + "/", ORIGIN + "/#/settings"]);
  });
});

const pushOf = (o: unknown) => ({ data: { text: () => JSON.stringify(o) } });

describe("push", () => {
  test("a snapshot replaces the shown notification with the broker's count", async () => {
    reset();
    existing = [note({ url: "/#r=OLD", items: [{ id: "OLD", host: "h", kind: "ssh" }], test: false })];
    const items = [{ id: "N1", ref: "N1", host: "hosta", kind: "sign" }];
    await fire("push", pushOf({ v: 1, title: "aqmas: 3 requests waiting", body: "hosta: signatures; …", url: "/", total: 3, items, test: false }));
    expect(log.closed).toBe(1);
    expect(log.shown.length).toBe(1);
    expect(log.shown[0]!.title).toBe("aqmas: 3 requests waiting");
    expect(log.shown[0]!.options["tag"]).toBe("aqmas-pending");
  });
  test("a notice about the channels leaves the request notification alone", async () => {
    reset();
    existing = [note({ url: "/", items: [], test: false })];
    await fire("push", pushOf({ v: 1, title: "aqmas: notifications changed", body: "enabled on a new browser", url: "/#/settings", items: [], notice: true }));
    expect(log.asked).toEqual([]);
    expect(log.closed).toBe(0);
    expect(log.shown[0]!.options["tag"]).toBe("aqmas-notice");
  });
  test("an unreadable push still shows a generic notification", async () => {
    reset();
    await fire("push", { data: { text: () => "garbage" } });
    expect(log.shown[0]!.title).toBe("aqmas: something is waiting");
  });
});

test("pushsubscriptionchange re-registers, naming the old endpoint", async () => {
  reset();
  const key = new ArrayBuffer(65);
  await fire("pushsubscriptionchange", { oldSubscription: { endpoint: "https://push.example.net/old", options: { applicationServerKey: key } } });
  expect(log.fetched.length).toBe(1);
  const f = log.fetched[0]!;
  expect(f.url).toBe("/api/ui/notifications/push/subscribe");
  expect((f.init.headers as Record<string, string>)["X-Aqmas"]).toBe("1");
  const body = JSON.parse(f.init.body as string);
  expect(body).toEqual({ endpoint: "https://push.example.net/fresh", keys: { p256dh: "P", auth: "A" }, label: "Firefox on Linux", replaces: "https://push.example.net/old" });
});
