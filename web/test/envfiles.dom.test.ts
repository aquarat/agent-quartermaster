// File entries and partial releases on the page (decision 261208-130000-01): the release card's
// `only` and `files` (shown, signed in Go's order, refused anywhere else), a proposal that sends a
// file, the Vault editor's "Add file", and reveal of a file as a download, never as text.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth, type Sent, prepared } from "./helpers";
import type { SealView } from "../src/sealPanel";
import { envPanel, envProposalReview, envReview, envStandingRevoke, proposalReadable, releaseMetadata, releaseReadable, type EnvProposal, type Release } from "../src/envsets";
import { checkEnvItem, envOrdinary } from "../src/approvals";
import { canonicalJSON, editCommitment, entryFromWire, type VaultState } from "../src/vault";
import type { VaultHost } from "../src/vaultPage";
import type { VaultView as Page } from "../src/vaultView";
import type { Catalogue } from "../src/catalogue";

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
// Reloads the page starts after a change; teardown waits for them before the mock stops.
const bg: Promise<unknown>[] = [];
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];
const TLS = "client-a/certs/tls";
const KEY_BYTES = [0x30, 0x82, 0x01, 0x00, 0x00, 0xff, 0xfe, 0x0a, ...new TextEncoder().encode("mock key material, not a real key")];

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out: " + [...(win.document as unknown as Document).querySelectorAll(".error, [role=status]")].map((e) => e.textContent).join(" | "));
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("only, files and file entries on the page", () => {
  const vault = m.store.vault;
  const log: Sent[] = [];
  const api = createApi({ base: m.url, fetch: jarFetch(log) });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  const rp = new URL(m.url).hostname;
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
    await Promise.allSettled(bg);
    await win.happyDOM.abort();
    win.close();
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });
  const click = (root: ParentNode, text: string) => {
    const b = [...root.querySelectorAll("button")].find((x) => x.textContent === text);
    if (!b) throw new Error("no button " + text);
    b.click();
  };

  /** envset.Release as Go encodes it: the binding, the release fields, then `only` and `files`
   * (omitempty) last. Written out here field by field, in the struct's order. */
  const goRelease = (r: Release) =>
    JSON.stringify({
      path: r.path, title: r.title, org: r.org, service: r.service, set: r.set, revision: r.revision, service_revision: r.service_revision, policy_revision: r.policy_revision, admission_generation: r.admission_generation,
      enrollment: r.enrollment, host: r.host, class: r.class, names: r.names, default_seconds: r.default_seconds, soft_cap_seconds: r.soft_cap_seconds, offers_indefinite: r.offers_indefinite,
      id: r.id, grant_id: r.grant_id, mode: r.mode, address: r.address, reason: "", ttl_seconds: r.ttl_seconds, deadline: r.deadline, not_after: r.not_after, status: r.status, consumed: r.consumed,
      ...(r.only ? { only: r.only } : {}),
      ...(r.files ? { files: r.files } : {}),
    });

  test("a release with only and files: the card says so, and signs Go's text", async () => {
    const id = vault.addRelease(TLS, "process", "build-1", "deploy the renewed certificate", ["TLS_KEY", "TLS_CERT"]);
    const env = await api.envState!();
    const r = env.releases.find((x) => x.id === id)!;
    expect(Object.keys(r).slice(-3)).toEqual(["consumed", "only", "files"]);
    expect(r.only).toEqual(["TLS_CERT", "TLS_KEY"]);
    expect(releaseReadable(r)).toBe(true);
    expect(releaseMetadata(r)).toBe(goRelease(r));
    expect(releaseMetadata(r)).toEndWith(`"consumed":false,"only":["TLS_CERT","TLS_KEY"],"files":["TLS_CERT","TLS_KEY"]}`);
    // The broker's key order of the other fields does not matter: the page rebuilds Go's.
    const shuffled = Object.fromEntries([...Object.entries(r).slice(0, -2).reverse(), ["only", r.only], ["files", r.files]]) as unknown as Release;
    expect(releaseMetadata(shuffled)).toBe(goRelease(r));

    const panel = envPanel(api, auth, seal, env, null, () => undefined);
    (win.document.body as unknown as HTMLElement).append(panel);
    const card = panel.querySelector<HTMLElement>(`[data-release="${id}"]`)!;
    expect(card.querySelector(".env-keys")!.textContent).toBe("TLS_CERT, TLS_KEY");
    expect(card.querySelector(".env-only")!.textContent).toBe("Only these 2 of the set's 3 keys; not released: APP_URL.");
    expect(card.querySelector(".env-files")!.textContent).toBe("TLS_CERT, TLS_KEY (written as private files, paths in their variables)");
    expect(card.querySelector(".env-mode")!.textContent).toContain("Run: 2 values go into the environment");
    // The broker's challenge carries the same metadata: the review is offered, and the tap applies.
    // Ready on the card (decision 261210-140000-01): the text is prepared and shown first.
    const go = await prepared(card);
    expect(card.querySelector(".ready-signed")!.textContent).toContain("Only these 2 of the set's 3 keys");
    expect(card.querySelector(".ready-signed")!.textContent).toContain("Files: TLS_CERT, TLS_KEY");
    go.click();
    await until(() => vault.releases.find((x) => x["id"] === id)!["status"] === "approved");
    panel.remove();
  });

  test("anything else about only or files, or any other extra key, is refused", async () => {
    const id = vault.addRelease(TLS, "process", "build-1", "deploy", ["APP_URL", "TLS_CERT"]);
    const env = await api.envState!();
    const r = env.releases.find((x) => x.id === id)!;
    expect(r.files).toEqual(["TLS_CERT"]);
    expect(releaseReadable(r)).toBe(true);
    const { consumed, only, files, ...rest } = r;
    const bad: Record<string, unknown>[] = [
      { ...r, extra: 1 },
      { ...rest, consumed, only, files, extra: 1 },
      { ...r, only: ["TLS_CERT", "APP_URL"] }, // not sorted
      { ...r, only: ["APP_URL", "APP_URL"], files: undefined },
      { ...r, only: ["APP_URL", "NOPE"] },
      { ...r, only: [] },
      { ...r, only: "APP_URL" },
      { ...r, files: ["TLS_KEY"] }, // not released
      { ...r, files: [] },
      { ...r, files: [1] },
      { ...rest, only, consumed, files }, // only before consumed
      { ...rest, consumed, files, only }, // files before only
      { ...rest, consumed, only, files: null },
    ];
    for (const b of bad) {
      for (const k of Object.keys(b)) if (b[k] === undefined) delete b[k];
      expect({ b, readable: releaseReadable(b as unknown as Release) }).toEqual({ b, readable: false });
      expect(() => releaseMetadata(b as unknown as Release)).toThrow();
      await expect(envReview(api, seal, b as unknown as Release, "approve", 300, rp)).rejects.toThrow("Unknown or incomplete env profile");
    }
    // On the card: nothing to tap.
    const env2 = { ...env, releases: [{ ...r, extra: 1 } as unknown as Release] };
    const panel = envPanel(api, auth, seal, env2, null, () => undefined);
    (win.document.body as unknown as HTMLElement).append(panel);
    const card = panel.querySelector<HTMLElement>(`[data-release="${id}"]`)!;
    await expect(prepared(card, 1000)).rejects.toThrow("Not ready: Unknown or incomplete env profile");
    expect(card.querySelector(".ready-note")!.textContent).toBe("Not ready: Unknown or incomplete env profile");
    expect([...card.querySelectorAll("button")].some((b) => b.textContent === "Approve with passkey" && !b.disabled)).toBe(false);
    panel.remove();
    // In a Batch, the same release is the text its own card signs.
    expect(envOrdinary(r)).toBe(true);
    const item = canonicalJSON({ v: 3, object: "env", action: "approve", id: r.id, installation: seal.installation, epoch: seal.epoch, issued_at: "2026-12-08T10:00:00Z", nonce: "eF7Z5L1MoLqoPME89_ZWb0B7oxVojEHlFqUgjiNAtzY", metadata: goRelease(r), ttl_seconds: 300 });
    const shown = checkEnvItem(item, { release: r, action: "approve", ttl_seconds: 300 }, seal);
    expect(shown.head).toContain("Only these 2 of the set's 3 keys; not released: TLS_KEY.");
    expect(shown.head).toContain("Files: TLS_CERT");
    // The requester's reason and the signed text are parts of their own, never in the words.
    expect(shown.reason).toBe(r.reason);
    expect(shown.text).toBe(item);
    expect(shown.head).not.toContain(r.reason);
    const without = JSON.parse(goRelease(r)) as Record<string, unknown>;
    delete without["only"];
    expect(() => checkEnvItem(canonicalJSON({ ...JSON.parse(item), metadata: JSON.stringify(without) }), { release: r, action: "approve", ttl_seconds: 300 }, seal)).toThrow();
    expect(envOrdinary({ ...r, extra: 1 } as unknown as Release)).toBe(false);
  });

  test("a don't-ask-again rule keeps its only list and is revoked with it", async () => {
    const id = vault.addRelease(TLS, "file", "build-1", "deploy", ["TLS_CERT"]);
    const r = (await api.envState!()).releases.find((x) => x.id === id)!;
    await (await envReview(api, seal, r, "approve", 300, rp, 3600)).tap(auth);
    const st = (await api.envState!()).standing!.find((x) => x.id === id)!;
    expect(Object.keys(st).at(-1)).toBe("only");
    const panel = envPanel(api, auth, seal, await api.envState!(), null, () => undefined);
    expect(panel.querySelector(`[data-rule="${id}"]`)!.textContent).toContain("Only this key of the set's 3 keys");
    await (await envStandingRevoke(api, seal, st, rp)).tap(auth);
    expect((await api.envState!()).standing!.some((x) => x.id === id)).toBe(false);
    await expect(envStandingRevoke(api, seal, { ...st, only: ["TLS_KEY", "TLS_CERT"] }, rp)).rejects.toThrow("Unknown or incomplete rule");
  });

  test("a proposal that sends a file: shown on the card, signed with its files list", async () => {
    const id = vault.fileProposal();
    const env = await api.envState!();
    const p = env.proposals!.find((x) => x.id === id)!;
    expect(Object.keys(p).at(-1)).toBe("files");
    expect(proposalReadable(p)).toBe(true);
    for (const bad of [{ ...p, files: ["APP_URL"] }, { ...p, files: [] }, { ...p, files: "TLS_CERT" }, { ...p, extra: 1 }]) expect(proposalReadable(bad as unknown as EnvProposal)).toBe(false);
    const panel = envPanel(api, auth, seal, env, null, () => undefined);
    (win.document.body as unknown as HTMLElement).append(panel);
    const card = panel.querySelector<HTMLElement>(`[data-proposal="${id}"]`)!;
    expect(card.querySelector(".env-files")!.textContent).toBe("TLS_CERT (stored as files: hosts get them only as private files, with --files)");
    panel.remove();
    const review = await envProposalReview(api, seal, p, "proposal-commit", rp);
    expect(review.detail).toContain(`"files": [\n    "TLS_CERT"\n  ]`);
    expect(review.detail).toContain("Files: TLS_CERT (stored as files");
    await review.tap(auth);
    const tls = (await api.vaultState!()).sets.find((s) => `${s.org_slug}/${s.service_slug}/${s.set_slug}` === TLS)!;
    expect(tls.files!.find((f) => f.name === "TLS_CERT")).toMatchObject({ file: "cert.pem" });
  });

  describe("the Vault page", () => {
    let page: Page;
    let state: VaultState;
    let catalogue: Catalogue | null = null;
    let sel: string | undefined;
    const reload = async () => {
      state = await api.vaultState!();
      seal = await api.sealStatus!();
      catalogue = (await api.catalogue!()) ?? null;
      page.update(state, seal, catalogue, sel);
    };
    const select = (path: string) => {
      sel = state.sets.find((s) => `${s.org_slug}/${s.service_slug}/${s.set_slug}` === path)!.set_id;
      page.update(state, seal, catalogue, sel);
    };
    const choose = (input: HTMLInputElement, file: File) => {
      Object.defineProperty(input, "files", { value: [file], configurable: true });
      input.dispatchEvent(new win.Event("change") as unknown as Event);
    };
    beforeAll(async () => {
      const host: VaultHost = { api, auth, changed: () => void bg.push(reload()) };
      page = new (await import("../src/vaultView")).VaultView(host);
      (win.document.body as unknown as HTMLElement).append(page.el);
      await reload();
    });

    test("a set's file entries are listed by file name and size, never as a value", () => {
      select(TLS);
      const li = page.el.querySelector<HTMLElement>('.vault-keys li[data-name="TLS_KEY"]')!;
      expect(li.querySelector(".key-file")!.textContent).toBe(`file key.der, ${KEY_BYTES.length} bytes`);
      expect(li.querySelector(".key-dots")).toBeNull();
      expect([...li.querySelectorAll(".key-actions > button")].map((b) => b.textContent)).toEqual(["Download…", "Replace…", "Rename…", "Remove"]);
      expect(page.el.querySelector('.vault-keys li[data-name="APP_URL"] .key-dots')).not.toBeNull();
    });

    test("Add file: a key name and file name proposed, the limits kept, the packet in wire form", async () => {
      select(TLS);
      const set = state.sets.find((s) => s.set_id === sel)!;
      const editor = page.el.querySelector<HTMLElement>(".vault-editor")!;
      const input = editor.querySelector<HTMLInputElement>(`#vault-add-file-${set.set_id}`)!;
      // Too large: refused before anything is read into the form.
      choose(input, new File([new Uint8Array(64 * 1024 + 1)], "big.bin"));
      await until(() => editor.querySelector(".error")!.textContent !== "");
      expect(editor.querySelector(".error")!.textContent).toContain("64 KiB at most");
      expect(editor.querySelector(".kv-file")).toBeNull();
      const bytes = new Uint8Array([0, 1, 2, 255, 254, 10, 0, 0x7b, 0x7d]);
      choose(input, new File([bytes], "service-account.json"));
      await until(() => !!editor.querySelector(".kv-file"));
      const row = editor.querySelector<HTMLElement>(".kv-file")!;
      const [name, fileName] = [...row.querySelectorAll<HTMLInputElement>("input")];
      expect(name!.value).toBe("SERVICE_ACCOUNT_JSON");
      expect(fileName!.value).toBe("service-account.json");
      expect(row.querySelector(".kv-file-size")!.textContent).toBe("9 bytes");
      expect(row.querySelector("textarea")).toBeNull(); // a file is never a text box
      expect(editor.querySelector(".vault-changes")!.textContent).toContain("SERVICE_ACCOUNT_JSON added");
      // A file name the broker would refuse stops the save; so does one already used.
      fileName!.value = "../x";
      fileName!.dispatchEvent(new win.Event("input") as unknown as Event);
      expect(editor.querySelector(".error")!.textContent).toContain("File name:");
      expect([...editor.querySelectorAll("button")].find((b) => b.textContent === "Review and save…")!.disabled).toBe(true);
      // Replacing a stored file keeps its file name; the two may not share one.
      choose(editor.querySelector<HTMLInputElement>(`#vault-replace-${set.set_id}-TLS_CERT`)!, new File([new TextEncoder().encode("renewed")], "new.pem"));
      await until(() => editor.querySelectorAll(".kv-file").length === 2);
      const replacing = editor.querySelectorAll<HTMLElement>(".kv-file")[1]!;
      expect([...replacing.querySelectorAll("input")].map((x) => x.value)).toEqual(["TLS_CERT", "cert.pem"]);
      fileName!.value = "cert.pem";
      fileName!.dispatchEvent(new win.Event("input") as unknown as Event);
      expect(editor.querySelector(".error")!.textContent).toContain("each file name can appear once");
      click(replacing, "✕");
      fileName!.value = "sa.json";
      fileName!.dispatchEvent(new win.Event("input") as unknown as Event);
      expect(editor.querySelector(".error")!.textContent).toBe("");

      click(editor, "Review and save…");
      await until(() => !!editor.querySelector(".vault-confirm .confirm"));
      click(editor, "Save with passkey");
      await until(() => !!state.sets.find((s) => s.set_id === set.set_id)?.files?.some((f) => f.name === "SERVICE_ACCOUNT_JSON"));
      // The sealed packet carries the file as {"name","file","data"}, standard base64, no value.
      const packet = vault.lastEditPacket as { operation: string; salt: string; entries: Record<string, unknown>[] };
      expect(packet.entries).toEqual([{ name: "SERVICE_ACCOUNT_JSON", file: "sa.json", data: "AAEC//4KAHt9" }]);
      expect(Object.keys(packet.entries[0]!)).toEqual(["name", "file", "data"]);
      // The commitment the page sent is envset.Edit.Commit over that packet.
      const sent = log.filter((x) => x.url.endsWith("/vault/challenge") && (x.body as Record<string, unknown>).action === "commit").at(-1)!.body as Record<string, unknown>;
      const salt = Uint8Array.from(atob(packet.salt), (c) => c.charCodeAt(0));
      expect(sent.commitment).toBe(await editCommitment({ operation: "merge", entries: packet.entries.map(entryFromWire), remove: [], salt }, { org: set.org_id, service: set.service_id, set: set.set_id, revision: set.revision }));
      expect(state.sets.find((s) => s.set_id === set.set_id)!.files!.find((f) => f.name === "SERVICE_ACCOUNT_JSON")).toEqual({ name: "SERVICE_ACCOUNT_JSON", file: "sa.json", size: 9 });
      expect(page.el.querySelector(".kv-file")).toBeNull(); // the form was cleared
    });

    test("reveal of a file offers a download (a Blob, revoked after), never the bytes as text", async () => {
      select(TLS);
      const created: { url: string; blob: Blob }[] = [];
      const revoked: string[] = [];
      const clicked: { href: string; download: string }[] = [];
      const orig = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
      URL.createObjectURL = (b: Blob) => (created.push({ url: `blob:mock/${created.length}`, blob: b }), `blob:mock/${created.length - 1}`);
      URL.revokeObjectURL = (u: string) => void revoked.push(u);
      const onClick = (ev: Event) => {
        const a = ev.target as HTMLAnchorElement;
        if (a.tagName === "A") {
          ev.preventDefault();
          clicked.push({ href: a.href, download: a.download });
        }
      };
      win.document.addEventListener("click", onClick as never);
      try {
        click(page.el.querySelector(".vault-editor")!, "Reveal all…");
        await until(() => !!page.el.querySelector(".vault-confirm .confirm"));
        expect(page.el.querySelector(".vault-confirm")!.textContent).toContain("a file is offered as a download, not shown");
        click(page.el, "Reveal with passkey");
        await until(() => !!page.el.querySelector(".revealed-download"));
        const box = page.el.querySelector<HTMLElement>(".vault-revealed")!;
        // The text value as before; the files as buttons, their bytes nowhere in the page.
        expect([...box.querySelectorAll(".revealed-value")].map((p) => p.textContent)).toEqual(["https://staging.example.com"]);
        expect([...box.querySelectorAll(".revealed-download")].map((b) => b.textContent)).toEqual(["Download sa.json", "Download cert.pem", "Download key.der"]);
        expect(box.textContent).not.toContain("mock key material");
        expect(box.textContent).not.toContain("BEGIN CERTIFICATE");
        click(box, "Download key.der");
        expect(clicked).toEqual([{ href: "blob:mock/0", download: "key.der" }]);
        expect(created[0]!.blob.type).toBe("application/octet-stream");
        expect([...new Uint8Array(await created[0]!.blob.arrayBuffer())]).toEqual(KEY_BYTES);
        // Revoked later (10 s), not in the same turn: some browsers cancel the download then.
        await new Promise((r) => setTimeout(r, 50));
        expect(revoked).not.toContain("blob:mock/0");
        expect(win.document.querySelector("a[download]")).toBeNull(); // the link went with the click
        // Hiding drops the buttons with the rest.
        page.clearSecrets();
        expect(page.el.querySelector(".revealed-download")).toBeNull();
      } finally {
        URL.createObjectURL = orig.create;
        URL.revokeObjectURL = orig.revoke;
        win.document.removeEventListener("click", onClick as never);
      }
    });
  });
});
