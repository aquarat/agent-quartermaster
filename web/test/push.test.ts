// Web Push without a browser: what a push payload may say and open, how notifications merge,
// the browser label, and the mock's notification endpoints (docs/NOTIFICATIONS.md).
import { describe, expect, test } from "bun:test";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { ApiError, createApi } from "../src/api";
import { endpointHash } from "../src/notifications";
import { MAX_ITEMS, NOTICE_TAG, PENDING_TAG, TEST_TAG, clickUrl, cleanText, fallbackNote, fromB64url, kindWords, noteFor, parsePayload, safeHash, safeUrl, uaLabel, type PushPayload } from "../src/pushPayload";
import { startMock } from "../mock/server";
import { jarFetch } from "./helpers";

const payload = (o: Record<string, unknown>) => JSON.stringify({ v: 1, title: "aqmas: 1 request waiting", body: "hosta: SSH access · Ref ABC123", url: "/#r=ID1", items: [{ id: "ID1", ref: "ABC123", host: "hosta", kind: "ssh" }], test: false, ...o });
const parsed = (o: Record<string, unknown> = {}) => parsePayload(payload(o))!;

describe("addresses a notification may open", () => {
  test("only the Approvals page, one card or Settings", () => {
    expect(safeUrl("/")).toBe("/");
    expect(safeUrl("/#r=01HX_ab-9")).toBe("/#r=01HX_ab-9");
    expect(safeUrl("/#/settings")).toBe("/#/settings");
    for (const bad of ["https://evil.example/", "//evil.example/", "javascript:alert(1)", "/#r=", "/#r=" + "a".repeat(65), "/#r=a b", "/#/vault", "/x", "#r=abc", " /", 7, null, undefined])
      expect(safeUrl(bad)).toBe("/");
  });
  test("a page told to open something sets only those hashes", () => {
    expect(safeHash("/#r=abc")).toBe("#r=abc");
    expect(safeHash("/")).toBe("");
    expect(safeHash("/#/settings")).toBe("#/settings");
    expect(safeHash("https://evil.example/#r=abc")).toBeNull();
    expect(safeHash("/#/vault")).toBeNull();
    expect(safeHash({})).toBeNull();
  });
});

describe("payloads", () => {
  test("a well-formed request push", () => {
    const p = parsed();
    expect(p).toEqual({ title: "aqmas: 1 request waiting", body: "hosta: SSH access · Ref ABC123", url: "/#r=ID1", items: [{ id: "ID1", ref: "ABC123", host: "hosta", kind: "ssh" }], test: false, notice: false });
  });
  test("a snapshot carries the count of everything waiting; a notice opens Settings", () => {
    expect(parsed({ total: 3 }).total).toBe(3);
    for (const bad of [-1, 1.5, "3", 1e9]) expect(parsed({ total: bad }).total).toBeUndefined();
    const n = parsed({ notice: true, url: "/#r=ID1" });
    expect([n.notice, n.url, n.items, n.total]).toEqual([true, "/#/settings", [], undefined]);
  });
  test("anything else is not one", () => {
    for (const bad of ["", "not json", "[]", "null", "1", JSON.stringify({ v: 2 }), JSON.stringify({ title: "x" }), "x".repeat(9000)]) expect(parsePayload(bad)).toBeNull();
    expect(parsePayload(undefined)).toBeNull();
  });
  test("text is single-line and bounded; control, bidi and invisible characters go", () => {
    const p = parsed({ title: "aqmas:‮ evil\nline", body: "a\u0000b​c" + "x".repeat(400), items: [{ id: "ID1", ref: "ABC123", host: "h⁦ost\r\n", kind: "ssh" }] });
    expect(p.title).toBe("aqmas: evil line");
    expect(p.body.startsWith("a b c")).toBe(true);
    expect([...p.body].length).toBe(300);
    expect(p.items[0]!.host).toBe("h ost");
    expect(cleanText(42, 10)).toBe("");
  });
  test("items with bad ids are dropped, duplicates merged, at most MAX_ITEMS", () => {
    const items = [{ id: "bad id" }, { id: "A", host: "h", kind: "ssh" }, { id: "A", host: "h2" }, "x", null, ...Array.from({ length: 30 }, (_, i) => ({ id: `I${i}`, host: "h", kind: "sign" }))];
    const p = parsed({ items });
    // The first MAX_ITEMS entries are read: four of them are dropped (bad id, duplicate, "x", null).
    expect(p.items.length).toBe(MAX_ITEMS - 4);
    expect(p.items[0]).toEqual({ id: "A", ref: "", host: "h", kind: "ssh" });
    expect(parsed({ items: [{ id: "B" }] }).items[0]!.host).toBe("a host");
  });
  test("a foreign URL in the payload is replaced; a test always opens Settings", () => {
    expect(parsed({ url: "https://evil.example/" }).url).toBe("/");
    const t = parsed({ test: true, url: "/#r=ID1" });
    expect(t.test).toBe(true);
    expect(t.url).toBe("/#/settings");
    expect(t.items).toEqual([]);
  });
});

describe("notifications", () => {
  const one = (id: string, host = "hosta", kind = "ssh"): PushPayload => ({ title: "aqmas: 1 request waiting", body: `${host}: ${kindWords(kind)} · Ref ${id}`, url: `/#r=${id}`, items: [{ id, ref: id, host, kind }], test: false, notice: false });
  test("a single request keeps the broker's words and opens its card", () => {
    const n = noteFor(one("ID1"));
    expect(n).toEqual({ title: "aqmas: 1 request waiting", body: "hosta: SSH access · Ref ID1", tag: PENDING_TAG, data: { url: "/#r=ID1", items: [{ id: "ID1", ref: "ID1", host: "hosta", kind: "ssh" }], test: false } });
    expect(clickUrl(n.data)).toBe("/#r=ID1");
  });
  test("a second request merges into the notification already shown", () => {
    const first = noteFor(one("ID1"));
    const second = noteFor(one("ID2", "hostb", "sign"), [first.data]);
    expect(second.title).toBe("aqmas: 2 requests waiting");
    expect(second.body).toBe("hostb: signatures; hosta: SSH access");
    expect(second.tag).toBe(PENDING_TAG);
    expect(clickUrl(second.data)).toBe("/");
    // The same request again does not count twice.
    expect(noteFor(one("ID2", "hostb", "sign"), [second.data]).title).toBe("aqmas: 2 requests waiting");
  });
  test("many requests: four listed, then an ellipsis, at most MAX_ITEMS kept", () => {
    let data: unknown[] = [];
    for (let i = 0; i < 25; i++) data = [noteFor(one(`ID${i}`, `h${i}`, "env-release"), data).data];
    const n = noteFor(one("LAST", "hz", "bastion-root"), data);
    expect(n.title).toBe(`aqmas: ${MAX_ITEMS} requests waiting`);
    expect(n.body).toBe("hz: ROOT on the bastion; h24: env values; h23: env values; h22: env values; …");
  });
  test("old data that is not ours is ignored", () => {
    const n = noteFor(one("ID1"), [null, "x", { items: [{ id: "no good" }], url: "https://evil.example/" }]);
    expect(n.title).toBe("aqmas: 1 request waiting");
    expect(clickUrl({ url: "https://evil.example/", items: [] })).toBe("/");
    expect(clickUrl(undefined)).toBe("/");
  });
  test("a test push stands alone and opens Settings", () => {
    const n = noteFor({ title: "aqmas: test notification", body: "", url: "/#/settings", items: [], test: true, notice: false });
    expect(n.tag).toBe(TEST_TAG);
    expect(n.body).toBe("Notifications work on this browser.");
    expect(clickUrl(n.data)).toBe("/#/settings");
  });
  test("a snapshot replaces what was shown: the count never falls behind", () => {
    // Shown before: two items. The owner swiped one away, another arrived while offline: the
    // broker's snapshot says 5 and names the newest four; nothing is added on top.
    const old = noteFor(one("ID1")).data;
    const items = ["N1", "N2", "N3", "N4"].map((id) => ({ id, ref: id, host: "h", kind: "sign" }));
    const n = noteFor({ title: "aqmas: 5 requests waiting", body: "h: signatures; …", url: "/", items, test: false, notice: false, total: 5 }, [old]);
    expect([n.title, n.body, n.tag, clickUrl(n.data)]).toEqual(["aqmas: 5 requests waiting", "h: signatures; …", PENDING_TAG, "/"]);
    expect(n.data.items.map((i) => i.id)).toEqual(["N1", "N2", "N3", "N4"]);
    const single = noteFor({ title: "x", body: "h: signatures · Ref N1", url: "/#r=N1", items: [items[0]!], test: false, notice: false, total: 1 }, [old]);
    expect([single.title, clickUrl(single.data)]).toEqual(["aqmas: 1 request waiting", "/#r=N1"]);
  });
  test("a notice about the channels has its own tag and opens Settings", () => {
    const n = noteFor({ title: "aqmas: notifications changed", body: "enabled on a new browser", url: "/#/settings", items: [], test: false, notice: true });
    expect([n.tag, clickUrl(n.data)]).toEqual([NOTICE_TAG, "/#/settings"]);
  });
  test("an unreadable push still shows something generic", () => {
    expect(fallbackNote().title).toBe("aqmas: something is waiting");
    expect(clickUrl(fallbackNote().data)).toBe("/");
  });
  test("every kind the broker sends has words; an unknown one is shown as sent", () => {
    for (const k of ["ssh", "cloudflare", "bastion-inspect", "bastion-root", "setup", "enrollment", "env-release", "env-proposal", "sign", "ssh-key", "ssh-handout", "exec", "github", "ssh-unbound", "org-request", "target-proposal"]) expect(kindWords(k)).not.toBe(k);
    expect(kindWords("new-kind")).toBe("new-kind");
    expect(kindWords("constructor")).toBe("constructor");
  });
});

describe("browser label", () => {
  const cases: [string, string, boolean?][] = [
    ["Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox on Linux"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari on iPhone"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", "Safari on iPad", true],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", "Safari on macOS"],
    ["Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36", "Chrome on Android"],
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0", "Edge on Windows"],
    ["Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36", "Samsung Internet on Android"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/141.0 Mobile/15E148 Safari/604.1", "Chrome on iPhone"],
    ["curl/8.0", "This browser"],
  ];
  for (const [ua, want, touch] of cases) test(want, () => expect(uaLabel(ua, touch)).toBe(want));
});

test("base64url keys decode exactly, and refuse anything else", () => {
  expect([...fromB64url("AQID")]).toEqual([1, 2, 3]);
  expect([...fromB64url("_-8")]).toEqual([255, 239]);
  expect(fromB64url("").length).toBe(0);
  expect(() => fromB64url("a+b/")).toThrow();
  expect(() => fromB64url("abcde")).toThrow();
});

test("endpoint hash is lowercase hex SHA-256 of the URL", async () => {
  expect(await endpointHash("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

describe("the mock's notification endpoints", () => {
  const m = startMock({ port: 0, distDir: null, seed: false });
  const f = jarFetch();
  const api = createApi({ base: m.url, fetch: f });
  const p256dh = () => {
    const jwk = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
    return Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]).toString("base64url");
  };
  const sub = (endpoint: string) => ({ endpoint, keys: { p256dh: p256dh(), auth: randomBytes(16).toString("base64url") }, label: "Firefox on Linux" });
  const code = async (p: Promise<unknown>) => p.then(() => "ok", (e: ApiError) => `${e.status} ${e.code}`);

  test("needs a session", async () => {
    expect(await code(api.notifications!())).toBe("401 unauthenticated");
  });
  test("subscribe, upsert, list, test, remove", async () => {
    await f(m.url + "/mock/login", { redirect: "manual" });
    m.store.notifications.rateLimit = false;
    const v0 = await api.notifications!();
    expect(fromB64url(v0.push.vapid_public_key).length).toBe(65);
    expect(v0.ntfy).toEqual({ configured: true, host: "ntfy.example.com", source: "config", subscribe_at: "", subscribe_revision: 0 });
    const a = await api.pushSubscribe!(sub("https://push.example.net/a"));
    expect(a.created).toBe(true);
    const again = await api.pushSubscribe!({ ...sub("https://push.example.net/a"), label: "Renamed" });
    expect(again).toEqual({ id: a.id, created: false });
    const v1 = await api.notifications!();
    expect(v1.push.subscriptions.map((s) => [s.label, s.service, s.endpoint_sha256])).toEqual([["Renamed", "push.example.net", await endpointHash("https://push.example.net/a")]]);
    expect(await api.pushTest!(a.id)).toEqual({ ok: true, status: 201 });
    m.store.notifications.nextTestStatus = 403;
    expect(await code(api.pushTest!(a.id))).toBe("502 push_failed");
    expect((await api.notifications!()).push.subscriptions[0]!.last_error).toBe("HTTP 403");
    m.store.notifications.nextTestStatus = 410;
    expect(await code(api.pushTest!(a.id))).toBe("410 expired");
    expect((await api.notifications!()).push.subscriptions).toEqual([]);
    const b = await api.pushSubscribe!(sub("https://push.example.net/b"));
    expect(await api.pushRemove!(b.id)).toEqual({ ok: true });
    expect(await code(api.pushRemove!(b.id))).toBe("404 not_found");
    expect(await api.ntfyTest!()).toEqual({ ok: true });
    expect(m.store.notifications.sent).toEqual([a.id, a.id, a.id, "ntfy"]);
  });
  test("refuses what the broker refuses", async () => {
    for (const bad of [
      sub("http://push.example.net/x"),
      sub("https://push.example.net:8443/x"),
      sub("not a url"),
      { ...sub("https://push.example.net/x"), keys: { p256dh: "AAAA", auth: randomBytes(16).toString("base64url") } },
      { ...sub("https://push.example.net/x"), keys: { p256dh: p256dh(), auth: "AAAA" } },
      { ...sub("https://push.example.net/x"), label: "bad\u0000label" },
      { ...sub("https://push.example.net/x"), label: "x".repeat(65) },
    ])
      expect(await code(api.pushSubscribe!(bad))).toBe("400 bad_request");
    m.store.notifications.max = 1;
    await api.pushSubscribe!(sub("https://push.example.net/one"));
    expect(await code(api.pushSubscribe!(sub("https://push.example.net/two")))).toBe("409 conflict");
    m.store.notifications.ntfy.configured = false;
    expect(await code(api.ntfyTest!())).toBe("409 conflict");
    expect((await api.notifications!()).ntfy).toEqual({ configured: false, host: "", source: "", subscribe_at: "", subscribe_revision: 0 });
    m.store.notifications.available = false;
    expect(await code(api.pushSubscribe!(sub("https://push.example.net/x")))).toBe("404 not_found");
    expect((await api.notifications!()).push.vapid_public_key).toBe("");
    m.stop();
  });
});
