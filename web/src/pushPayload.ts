// Web Push: what the broker's push messages carry and how they become notifications
// (docs/NOTIFICATIONS.md). Pure functions, shared by the service worker (sw.ts) and the page
// (notifications.ts) and tested without a browser.
//
// A push payload is untrusted input as far as the notification goes: it comes from the
// broker through the browser vendor's push service, end-to-end encrypted, but the service
// worker still shows only plain text and opens only a fixed set of same-origin addresses.

/** Notification tags: waiting requests merge into one notification, tests stay apart. */
export const PENDING_TAG = "aqmas-pending";
export const TEST_TAG = "aqmas-test";
/** Changes to the notification channels themselves (a browser added, removed or gone). */
export const NOTICE_TAG = "aqmas-notice";
/** At most this many items are remembered in a merged notification. */
export const MAX_ITEMS = 20;
/** The body of a merged notification lists this many items, then "…". */
export const LISTED = 4;

export interface PushItem {
  id: string;
  ref: string;
  host: string;
  kind: string;
}

export interface PushPayload {
  title: string;
  body: string;
  url: string;
  items: PushItem[];
  test: boolean;
  /** A change to the channels (not a request); opens Settings. */
  notice: boolean;
  /** Everything waiting when the broker sent it (a snapshot: items are the newest few);
   * absent in a payload that only names new items. */
  total?: number;
}

/** What a shown notification keeps in its `data`, for merging and for the click. */
export interface NoteData {
  url: string;
  items: PushItem[];
  test: boolean;
  /** The snapshot's count, when the notification shows one. */
  total?: number;
}

export interface NoteSpec {
  title: string;
  body: string;
  tag: string;
  data: NoteData;
}

/** The kinds the broker sends (internal/server push.go), in the owner's words. */
const KINDS: Record<string, string> = {
  ssh: "SSH access",
  "ssh-unbound": "SSH access NOT bound to its address",
  cloudflare: "Cloudflare access",
  "bastion-inspect": "bastion logs (inspect)",
  "bastion-root": "ROOT on the bastion",
  setup: "a maintenance task",
  enrollment: "to enrol",
  "env-release": "env values",
  "env-proposal": "to store env values",
  "describe-proposal": "to describe an item",
  sign: "signatures",
  "ssh-key": "SSH logins with a key",
  "ssh-handout": "a PRIVATE SSH key hand-out",
  exec: "to run a command",
  github: "GitHub access",
  forgejo: "Forgejo access",
  "forgejo-issue": "to file a Forgejo issue",
  linear: "Linear access",
  "org-request": "to join or create an organisation",
  "target-proposal": "to add an SSH target",
  "item-delete": "to DELETE a Vault item",
  "workload-principal": "a workload launcher or resource",
  "workload-grant": "a workload grant",
  "tree-read": "to read aqmas's own data",
  "tree-write": "to CHANGE aqmas settings",
};

export function kindWords(kind: string): string {
  return Object.hasOwn(KINDS, kind) ? KINDS[kind]! : kind;
}

const ID = /^[A-Za-z0-9_-]{1,64}$/;

/** The only addresses a notification may open: the Approvals page, one card on it, or
 * Settings. Anything else becomes "/". The result is a path, to resolve against the
 * service worker's own origin. */
export function safeUrl(u: unknown): string {
  if (typeof u !== "string") return "/";
  if (u === "/" || u === "/#/settings") return u;
  const m = /^\/#r=([A-Za-z0-9_-]{1,64})$/.exec(u);
  return m ? u : "/";
}

/** The hash part of an allowed address ("" for "/"), for a page told to show it. */
export function safeHash(u: unknown): string | null {
  if (typeof u !== "string") return null;
  const s = safeUrl(u);
  if (s !== u) return null;
  return s === "/" ? "" : s.slice(1);
}

/** Printable, single-line, bounded text: control and format characters become spaces. */
export function cleanText(s: unknown, max: number): string {
  if (typeof s !== "string") return "";
  const t = s.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ").replace(/\s+/g, " ").trim();
  return [...t].length > max ? [...t].slice(0, max - 1).join("") + "…" : t;
}

function item(x: unknown): PushItem | null {
  if (!x || typeof x !== "object" || Array.isArray(x)) return null;
  const o = x as Record<string, unknown>;
  if (typeof o["id"] !== "string" || !ID.test(o["id"])) return null;
  return { id: o["id"], ref: cleanText(o["ref"], 12), host: cleanText(o["host"], 64) || "a host", kind: cleanText(o["kind"], 32) };
}

/** A push message as the service worker received it (text), or null when it is not one
 * this page understands. */
export function parsePayload(text: unknown): PushPayload | null {
  if (typeof text !== "string" || text.length > 8192) return null;
  let o: unknown;
  try {
    o = JSON.parse(text);
  } catch {
    return null;
  }
  if (!o || typeof o !== "object" || Array.isArray(o)) return null;
  const r = o as Record<string, unknown>;
  if (r["v"] !== 1) return null;
  const items: PushItem[] = [];
  if (Array.isArray(r["items"])) {
    for (const x of r["items"].slice(0, MAX_ITEMS)) {
      const i = item(x);
      if (i && !items.some((y) => y.id === i.id)) items.push(i);
    }
  }
  const test = r["test"] === true;
  const notice = !test && r["notice"] === true;
  const t = r["total"];
  const total = typeof t === "number" && Number.isInteger(t) && t >= 0 && t <= 10000 ? t : undefined;
  const out: PushPayload = {
    title: cleanText(r["title"], 80) || "aqmas",
    body: cleanText(r["body"], 300),
    url: test || notice ? "/#/settings" : safeUrl(r["url"]),
    items: test || notice ? [] : items,
    test,
    notice,
  };
  if (total !== undefined && !test && !notice) out.total = total;
  return out;
}

/** The generic notification for a push this page cannot read: browsers expect every push
 * to show something, and an unreadable one is still worth a look. */
export function fallbackNote(): NoteSpec {
  return { title: "aqmas: something is waiting", body: "Open aqmas to see what is waiting for you.", tag: PENDING_TAG, data: { url: "/", items: [], test: false } };
}

function plural(n: number): string {
  return `aqmas: ${n} request${n === 1 ? "" : "s"} waiting`;
}

/** Old notification data, when it is ours and readable. */
export function noteData(d: unknown): NoteData | null {
  if (!d || typeof d !== "object" || Array.isArray(d)) return null;
  const o = d as Record<string, unknown>;
  const items = Array.isArray(o["items"]) ? o["items"].map(item).filter((x): x is PushItem => !!x) : [];
  const out: NoteData = { url: safeUrl(o["url"]), items, test: o["test"] === true };
  const t = o["total"];
  if (typeof t === "number" && Number.isInteger(t) && t >= 0) out.total = t;
  return out;
}

/** The notification to show for payload p. A snapshot (with `total`) replaces what was shown:
 * it already counts everything waiting, also what an earlier notification announced that was
 * swiped away or never arrived. An older payload without a count is merged with the existing
 * notification of the same tag (its data). */
export function noteFor(p: PushPayload, existing: unknown[] = []): NoteSpec {
  if (p.test) return { title: p.title, body: p.body || "Notifications work on this browser.", tag: TEST_TAG, data: { url: "/#/settings", items: [], test: true } };
  if (p.notice) return { title: p.title, body: p.body, tag: NOTICE_TAG, data: { url: "/#/settings", items: [], test: false } };
  if (p.total !== undefined) {
    const items = p.items.slice(0, MAX_ITEMS);
    const url = p.total === 1 && items.length === 1 ? `/#r=${items[0]!.id}` : "/";
    return { title: plural(p.total), body: p.body || (items[0] ? line(items[0]) : "Open aqmas to see what is waiting for you."), tag: PENDING_TAG, data: { url, items, test: false, total: p.total } };
  }
  const items: PushItem[] = [];
  for (const d of existing) {
    const old = noteData(d);
    for (const i of old?.items ?? []) if (!items.some((y) => y.id === i.id)) items.push(i);
  }
  for (const i of p.items) if (!items.some((y) => y.id === i.id)) items.push(i);
  // Newest last; keep the most recent MAX_ITEMS.
  const kept = items.slice(-MAX_ITEMS);
  if (kept.length <= 1) {
    const only = kept[0];
    const body = p.body || (only ? line(only) : "Open aqmas to see what is waiting for you.");
    return { title: only ? plural(1) : p.title, body, tag: PENDING_TAG, data: { url: only ? `/#r=${only.id}` : p.url, items: kept, test: false } };
  }
  const listed = kept.slice(-LISTED).reverse().map((i) => `${i.host}: ${kindWords(i.kind)}`);
  const body = listed.join("; ") + (kept.length > LISTED ? "; …" : "");
  return { title: plural(kept.length), body, tag: PENDING_TAG, data: { url: "/", items: kept, test: false } };
}

function line(i: PushItem): string {
  return `${i.host}: ${kindWords(i.kind)}${i.ref ? ` · Ref ${i.ref}` : ""}`;
}

/** Where a click on a notification goes (a path; resolve against the origin). */
export function clickUrl(data: unknown): string {
  const d = noteData(data);
  if (!d) return "/";
  if (d.test) return "/#/settings";
  if (d.total !== undefined && d.total !== 1) return "/";
  if (d.items.length === 1) return `/#r=${d.items[0]!.id}`;
  return d.items.length > 1 ? "/" : d.url;
}

/** A short name for this browser and device, from its user agent ("Firefox on Linux"). */
export function uaLabel(ua: string, touchMac = false): string {
  const os = /iPhone|iPod/.test(ua)
    ? "iPhone"
    : /iPad/.test(ua) || (touchMac && /Macintosh/.test(ua))
      ? "iPad"
      : /Android/.test(ua)
        ? "Android"
        : /Windows/.test(ua)
          ? "Windows"
          : /CrOS/.test(ua)
            ? "ChromeOS"
            : /Macintosh|Mac OS X/.test(ua)
              ? "macOS"
              : /Linux|X11/.test(ua)
                ? "Linux"
                : "";
  const browser = /Edg(e|A|iOS)?\//.test(ua)
    ? "Edge"
    : /Firefox\/|FxiOS\//.test(ua)
      ? "Firefox"
      : /OPR\/|Opera/.test(ua)
        ? "Opera"
        : /SamsungBrowser\//.test(ua)
          ? "Samsung Internet"
          : /Chrome\/|CriOS\/|Chromium\//.test(ua)
            ? "Chrome"
            : /Safari\//.test(ua)
              ? "Safari"
              : "";
  if (browser && os) return `${browser} on ${os}`;
  return browser || (os ? `Browser on ${os}` : "This browser");
}

/** base64url (no padding) to bytes, for applicationServerKey. Throws on bad input. */
export function fromB64url(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw Error("not base64url");
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}
