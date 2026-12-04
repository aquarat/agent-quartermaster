// What `aqmas checkout --file` can do, on the env cards (docs/API.md "Checkout files"): the
// words, that the names are only ever text, and which card says what (Forgejo #6).
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth } from "./helpers";
import type { SealView } from "../src/sealPanel";
import { fileDeliveryWords, type FileDelivery } from "../src/envsets";

const none: FileDelivery = { quote: [], process: [], unknown: [] };

describe("fileDeliveryWords", () => {
  test("a proposal or draft: process-only values warn, quoted ones are a hint", () => {
    const w = fileDeliveryWords({ quote: ["APP_NAME"], process: ["APP_PEM", "APP_PW"], unknown: [] }, "sent");
    expect(w).toEqual([
      ["aqmas checkout --file cannot deliver APP_PEM, APP_PW; aqmas run can (and so can aqmas checkout-shell): their values hold a line break, a single quote, a backslash, a $ or a control character, which programs that read .env files do not agree on. A file checkout of this set will be refused before you are asked.", true],
      ["aqmas checkout --file writes APP_NAME only single-quoted, when the host adds --quote: dotenv libraries and docker compose read that, docker run --env-file does not.", false],
    ]);
    expect(fileDeliveryWords({ ...none, process: ["APP_PEM"] }, "sent")[0]![0]).toContain("its value holds");
    expect(fileDeliveryWords(none, "sent")).toEqual([]);
    expect(fileDeliveryWords(undefined, "sent")).toEqual([]);
  });
  test("a release: only a file checkout has something to say", () => {
    const d: FileDelivery = { quote: ["APP_NAME"], process: [], unknown: ["APP_OLD"] };
    for (const mode of ["process", "shell", "get"]) expect(fileDeliveryWords(d, mode)).toEqual([]);
    expect(fileDeliveryWords(d, "file")).toEqual([
      ["Written single-quoted (NAME='value'): APP_NAME. Dotenv libraries and docker compose read that; docker run --env-file does not.", false],
      ["Not checked before your approval: APP_OLD (stored before aqmas recorded which values a file can carry). If one of them cannot be written to a file, the checkout fails after you approve; aqmas run can deliver it.", true],
    ]);
    expect(fileDeliveryWords({ ...none, process: ["APP_PEM"] }, "file")[0]).toEqual(["aqmas checkout --file cannot deliver APP_PEM: if you approve, the checkout fails after collecting the values; aqmas run can deliver them.", true]);
  });
  test("a broker that sends something else is not trusted for its shape", () => {
    expect(fileDeliveryWords({ quote: "APP_X" as unknown as string[], process: [1 as unknown as string], unknown: null as unknown as string[] }, "file")).toEqual([]);
  });
});

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];
const HOSTILE = "EVIL<b onmouseover=alert(3)>KEY</b>";

describe("checkout files on the env cards", () => {
  const vault = m.store.vault;
  const api = createApi({ base: m.url, fetch: jarFetch() });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  let seal: SealView;
  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    await completeLogin(api, auth, await prepareLogin(api));
    seal = await api.sealStatus!();
  });
  afterAll(async () => {
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("a proposal card says what checkout --file cannot deliver, before the tap", async () => {
    const { envPanel } = await import("../src/envsets");
    const id = vault.addProposal("client-a/billing/dev", "import", { APP_ID: "1", APP_NAME: "my app", APP_PEM: "-----BEGIN-----\nmock\n-----END-----" }, { create: true, title: "Dev env" });
    const env = await api.envState!();
    expect(env.file_delivery?.[id]).toEqual({ quote: ["APP_NAME"], process: ["APP_PEM"], unknown: [] });
    const panel = envPanel(api, auth, seal, env, null, () => undefined);
    (win.document.body as unknown as HTMLElement).append(panel);
    const card = panel.querySelector<HTMLElement>(`[data-proposal="${id}"]`)!;
    const lines = [...card.querySelectorAll(".env-file")];
    expect(lines.map((l) => l.classList.contains("warn"))).toEqual([true, false]);
    expect(lines[0]!.textContent).toStartWith("aqmas checkout --file cannot deliver APP_PEM; aqmas run can");
    expect(lines[1]!.textContent).toStartWith("aqmas checkout --file writes APP_NAME only single-quoted");
    expect(card.textContent).not.toContain("my app"); // names only, never a value
    panel.remove();
    vault.cancelProposal(id);
  });

  test("what hosts ask for is one list, newest first, whatever its kind", async () => {
    const { envPanel } = await import("../src/envsets");
    const prop = vault.addProposal("client-a/billing/dev", "import", { APP_ID: "1" }, { create: true, title: "Dev env" });
    const older = vault.addRelease("client-a/paas/staging", "process");
    const newer = vault.addRelease("client-a/paas/staging", "process");
    const env = await api.envState!();
    // IDs that sort by time, as the broker's ULIDs do: the proposal between the two releases.
    const ids = { [older]: prop.slice(0, -1) + "0", [newer]: prop + "Z" };
    for (const r of env.releases) r.id = ids[r.id] ?? r.id;
    const panel = envPanel(api, auth, seal, env, null, () => undefined);
    const order = [...panel.querySelectorAll<HTMLElement>("[data-release], [data-proposal]")].map((e) => e.dataset["release"] ?? e.dataset["proposal"]);
    expect(order.filter((id) => [ids[older], prop, ids[newer]].includes(id!))).toEqual([ids[newer], prop, ids[older]]);
    // An approved release (listed to revoke until it ends) goes below what still waits.
    for (const r of env.releases) if (r.id === ids[newer]) r.status = "approved";
    const again = envPanel(api, auth, seal, env, null, () => undefined);
    const order2 = [...again.querySelectorAll<HTMLElement>("[data-release], [data-proposal]")].map((e) => e.dataset["release"] ?? e.dataset["proposal"]);
    expect(order2.filter((id) => [ids[older], prop, ids[newer]].includes(id!))).toEqual([prop, ids[older], ids[newer]]);
    vault.cancelProposal(prop);
    vault.releases = vault.releases.filter((r) => r["id"] !== older && r["id"] !== newer);
  });

  test("a file release says what is quoted and what was not checked; names stay text", async () => {
    const { envPanel } = await import("../src/envsets");
    const rel = vault.addRelease("client-a/paas/staging", "file");
    const run = vault.addRelease("client-a/paas/staging", "process");
    const env = await api.envState!();
    // As a broker would say it for a revision stored before 0.15.0 (the mock records all).
    env.file_delivery = { ...env.file_delivery, [rel]: { quote: [HOSTILE], process: [], unknown: ["APP_OLD"] }, [run]: { quote: [], process: ["APP_PEM"], unknown: [] } };
    const panel = envPanel(api, auth, seal, env, null, () => undefined);
    (win.document.body as unknown as HTMLElement).append(panel);
    const card = panel.querySelector<HTMLElement>(`[data-release="${rel}"]`)!;
    const lines = [...card.querySelectorAll(".env-file")].map((l) => l.textContent);
    expect(lines).toEqual([`Written single-quoted (NAME='value'): ${HOSTILE}. Dotenv libraries and docker compose read that; docker run --env-file does not.`, "Not checked before your approval: APP_OLD (stored before aqmas recorded which values a file can carry). If one of them cannot be written to a file, the checkout fails after you approve; aqmas run can deliver it."]);
    expect(card.querySelector("b")).toBeNull(); // the name is text, not markup
    // A run release has nothing to say about files.
    expect(panel.querySelector(`[data-release="${run}"] .env-file`)).toBeNull();
    panel.remove();
  });
});
