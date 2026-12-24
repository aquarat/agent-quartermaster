// Descriptions in a DOM against the mock (docs/API.md "Descriptions on Vault items"): the
// item's Description card and its one-tap edit, a host's proposal card (old → new, edit then
// accept, discard), the description as unsigned context on approval cards, and hostile text.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import { createApi } from "../src/api";
import { completeLogin, prepareLogin } from "../src/flows";
import { startMock } from "../mock/server";
import { jarFetch, prfAuth, prepared } from "./helpers";
import type { VaultHost } from "../src/vaultPage";
import type { VaultView as Page } from "../src/vaultView";
import type { Catalogue } from "../src/catalogue";
import type { VaultState } from "../src/vault";
import type { SealView } from "../src/sealPanel";
import type { DescribeProposal } from "../src/describe";

const m = startMock({ port: 0, distDir: null, vault: true });
const win = new Window({ url: m.url + "/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];
const EVIL = '<img src=x onerror="window.pwned=1"><script>window.pwned=1</script>';

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const t0 = Date.now();
  while (!cond()) {
    if (Date.now() - t0 > ms) throw new Error("timed out: " + [...(win.document as unknown as Document).querySelectorAll(".error, [role=status], [role=alert]")].map((e) => e.textContent).join(" | "));
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("Descriptions in a DOM", () => {
  const api = createApi({ base: m.url, fetch: jarFetch() });
  const auth = prfAuth(m.url);
  m.store.addPasskey("apple", "PRF test passkey", Date.now(), undefined, auth.id);
  m.store.buckets.enableAll(auth.id);
  let page: Page;
  let state: VaultState;
  let seal: SealView;
  let host: VaultHost;
  let catalogue: Catalogue | null = null;
  let sel: string | undefined;
  let changed = 0;
  const vault = () => (m.store as unknown as { vault: import("../mock/vault").MockVault }).vault;
  const click = (root: ParentNode, text: string) => {
    const b = [...root.querySelectorAll("button")].find((x) => x.textContent === text);
    if (!b) throw new Error("no button " + text);
    b.click();
  };
  const reload = async () => {
    state = await api.vaultState!();
    seal = await api.sealStatus!();
    catalogue = (await api.catalogue!()) ?? null;
    page.update(state, seal, catalogue, sel);
  };
  const select = (path: string) => {
    sel = state.descriptions!.find((d) => d.path === path)!.set_id;
    page.update(state, seal, catalogue, sel);
  };
  const box = () => {
    const b = win.document.createElement("div") as unknown as HTMLElement;
    (win.document.body as unknown as HTMLElement).append(b);
    return b;
  };

  beforeAll(async () => {
    for (const k of GLOBALS) {
      saved[k] = G[k];
      G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
    }
    await completeLogin(api, auth, await prepareLogin(api));
    host = { api, auth, changed: () => (changed++, void reload()) };
    page = new (await import("../src/vaultView")).VaultView(host);
    (win.document.body as unknown as HTMLElement).append(page.el);
    await reload();
    (await import("../src/describe")).setDescriptions(state.descriptions);
  });
  afterAll(() => {
    m.stop();
    for (const k of GLOBALS) G[k] = saved[k];
  });

  test("the state lists every item, also SSH targets and the Cloudflare item", () => {
    const kinds = new Set(state.descriptions!.map((d) => d.kind));
    for (const k of ["env-set", "signer", "ssh-target", "cloudflare-proxy"]) expect(kinds.has(k)).toBe(true);
    const cf = state.descriptions!.find((d) => d.path === "personal/dns-cdn/proxy")!;
    expect(cf.description!.host).toBe("build-1");
    expect(cf.description!.edited).toBe(true);
  });

  test("the item page shows the description, its link as a real link, and who wrote it", () => {
    select("personal/firmware/release-key");
    const card = page.el.querySelector(".vault-describe")!;
    expect(card).not.toBeNull();
    // Line breaks are kept as <br>, the text stays text.
    expect(card.querySelector(".describe-text br")).not.toBeNull();
    expect(card.querySelector(".describe-text")!.textContent).toBe("Signs the firmware release manifests.The public half is pinned in the bootloader.");
    const a = card.querySelector("a.describe-link") as HTMLAnchorElement;
    expect(a.getAttribute("href")).toBe("https://example.com/firmware/keys");
    expect(a.getAttribute("target")).toBe("_blank");
    expect(a.getAttribute("rel")).toBe("noopener noreferrer");
    expect(card.querySelector(".describe-by")!.textContent).toBe("Written by you · revision 1");
    expect([...card.querySelectorAll(".describe-facts dt")].map((x) => x.textContent)).toEqual(["Used for"]);
  });

  test("Description… edits with one tap over the describe text", async () => {
    select("personal/firmware/release-key");
    const card = page.el.querySelector(".vault-describe")!;
    click(card, "Description…");
    const text = card.querySelector("textarea.describe-text-input") as HTMLTextAreaElement;
    const save = [...card.querySelectorAll("button")].find((b) => b.textContent === "Review…")!;
    expect(save.disabled).toBe(true); // nothing changed yet
    text.value = "Signs release manifests only.";
    text.dispatchEvent(new win.Event("input") as unknown as Event);
    expect(save.disabled).toBe(false);
    // A bad link is refused in the broker's words before anything is asked.
    const url = card.querySelector("input.describe-url-input") as HTMLInputElement;
    url.value = "ftp://example.com/";
    url.dispatchEvent(new win.Event("input") as unknown as Event);
    expect(save.disabled).toBe(true);
    expect(card.querySelector(".describe-problem")!.textContent).toContain("link:");
    url.value = "";
    url.dispatchEvent(new win.Event("input") as unknown as Event);
    // A suggested label adds a fact row.
    click(card, "Add a fact");
    const rows = card.querySelectorAll(".describe-fact-row");
    expect(rows.length).toBe(2);
    (rows[1]!.querySelector(".describe-fact-label") as HTMLInputElement).value = "Rotated";
    const val = rows[1]!.querySelector(".describe-fact-value") as HTMLInputElement;
    val.value = "yearly";
    val.dispatchEvent(new win.Event("input") as unknown as Event);
    const before = auth.gets.length, seen = changed;
    save.click();
    await until(() => !!page.el.querySelector(".vault-describe .vault-confirm .confirm"));
    click(page.el.querySelector(".vault-describe")!, "Save with passkey");
    await until(() => changed > seen);
    expect(auth.gets.length).toBe(before + 1);
    await reload();
    const d = state.descriptions!.find((x) => x.path === "personal/firmware/release-key")!.description!;
    expect(d).toMatchObject({ text: "Signs release manifests only.", url: "", facts: [{ label: "Used for", value: "release manifests" }, { label: "Rotated", value: "yearly" }], revision: 2, host: "", edited: false });
  });

  test("a proposal card: old → new, written by the host, edit then accept signs the edited text", async () => {
    const p = state.describe_proposals!.find((x) => x.path === "client-a/paas/staging")!;
    const { describeProposalCard } = await import("../src/describePage");
    const b = box();
    b.append(describeProposalCard(host, seal, state.descriptions, p));
    const card = b.querySelector(".describe-proposal")!;
    expect(card.querySelector(".describe-proposal-who")!.textContent).toBe("build-1 proposes a description for Staging env (env set, Client A)");
    expect(card.querySelector(".describe-proposal-untrusted")!.textContent).toContain("Written by build-1, not checked by aqmas");
    expect(card.querySelector(".describe-change-text .describe-old")!.textContent).toBe("Now: none");
    expect(card.querySelector(".describe-change-text .describe-new")!.textContent).toBe("Proposed: Staging stack for Client A's web shop.Rotated by the deploy job every month.");
    expect(card.querySelector(".describe-change-url")!.classList.contains("same")).toBe(true);
    expect(card.querySelector(".agent .reason")!.textContent).toBe("record what this set is for after a deploy");
    expect(card.querySelector(".agent-label")!.textContent).toContain("unverified");
    click(card, "Edit before accepting…");
    const text = card.querySelector("textarea.describe-text-input") as HTMLTextAreaElement;
    text.value = "Staging stack for Client A.";
    text.dispatchEvent(new win.Event("input") as unknown as Event);
    const before = auth.gets.length, seen = changed;
    // Ready on the card (decision 261210-140000-01): the edit prepared the edited text again.
    const go = await prepared(card as HTMLElement);
    expect(card.querySelector(".ready-signed pre.signed-detail")!.textContent).toContain("Accept, as you edited it, the description build-1 proposed");
    go.click();
    await until(() => changed > seen);
    expect(auth.gets.length).toBe(before + 1);
    await reload();
    const d = state.descriptions!.find((x) => x.path === "client-a/paas/staging")!.description!;
    expect(d).toMatchObject({ text: "Staging stack for Client A.", host: "build-1", edited: true, revision: 1 });
    expect(vault().describeProposals.find((x) => x.id === p.id)!.status).toBe("accepted");
    b.remove();
  });

  test("discard, and accepting one ends the others", async () => {
    const v = vault();
    const a = v.exampleDescribeProposal("client-a/paas/production", "build-1");
    const c = v.exampleDescribeProposal("client-a/paas/production", "laptop");
    await reload();
    const pa = state.describe_proposals!.find((x) => x.id === a)!, pc = state.describe_proposals!.find((x) => x.id === c)!;
    // Newest first, as the Approvals page lists them.
    const ids = state.describe_proposals!.map((x) => x.id);
    expect(ids).toEqual([...ids].sort().reverse());
    const { describeProposalCard } = await import("../src/describePage");
    const b = box();
    b.append(describeProposalCard(host, seal, state.descriptions, pa));
    let seen = changed;
    click(b, "Discard…");
    await until(() => !!b.querySelector(".vault-confirm .confirm"));
    click(b, "Discard with passkey");
    await until(() => changed > seen);
    expect(v.describeProposals.find((x) => x.id === a)!.status).toBe("discarded");
    b.replaceChildren(describeProposalCard(host, seal, state.descriptions, pc));
    // A third host's proposal waits side by side; accepting pc ends it.
    const d = v.exampleDescribeProposal("client-a/paas/production", "web-1");
    seen = changed;
    (await prepared(b.querySelector<HTMLElement>(".describe-proposal")!)).click();
    await until(() => changed > seen);
    expect(v.describeProposals.find((x) => x.id === c)!.status).toBe("accepted");
    expect(v.describeProposals.find((x) => x.id === d)).toMatchObject({ status: "expired", end_note: "the description changed meanwhile" });
    b.remove();
  });

  test("approval cards show the description as context, the link as text only", async () => {
    await reload();
    const { setDescriptions } = await import("../src/describe");
    setDescriptions(state.descriptions);
    const { signCards } = await import("../src/vaultPage");
    const b = box();
    b.append(...signCards(host, seal, state));
    const ctx = b.querySelector("[data-id] .describe-context")!;
    expect(ctx).not.toBeNull();
    expect(ctx.querySelector(".agent-label")!.textContent).toContain("context only, not signed · written by you");
    // Context sits before the host's own words.
    const card = ctx.closest("article")!;
    expect(card.querySelector(".describe-context ~ .agent")).not.toBeNull();
    // An env release card too (env set described above, by build-1, edited).
    const { envPanel } = await import("../src/envsets");
    const rel = vault().addRelease("client-a/paas/staging", "process");
    const e = await api.envState!();
    const b2 = box();
    b2.append(envPanel(api, auth, seal, e, null, () => {}));
    const rc = b2.querySelector(`[data-release="${rel}"]`)!;
    expect(rc.querySelector(".describe-context .describe-text")!.textContent).toBe("Staging stack for Client A.");
    expect(rc.querySelector(".describe-context .agent-label")!.textContent).toContain("build-1, edited and accepted by you");
    // Cloudflare's link is text on a card: no anchor anywhere in the context.
    const cf = state.descriptions!.find((x) => x.path === "personal/dns-cdn/proxy")!;
    const { describedContext } = await import("../src/describe");
    const el = describedContext(cf.set_id)!;
    expect(el.querySelector("a")).toBeNull();
    expect(el.querySelector(".describe-link-text")!.textContent).toBe("https://dash.example.com/");
    b.remove();
    b2.remove();
  });

  test("hostile text in a proposal stays inert and bidi controls show", async () => {
    const base = state.describe_proposals?.[0] ?? (await (async () => (vault().exampleDescribeProposal("club/website/deploy"), await reload(), state.describe_proposals![0]!))());
    const evil: DescribeProposal = { ...base, host: EVIL, title: EVIL, reason: EVIL, proposed: { text: EVIL + "‮evil", url: "javascript:alert(1)", facts: [{ label: EVIL, value: EVIL }] } };
    const { describeProposalCard } = await import("../src/describePage");
    const b = box();
    b.append(describeProposalCard(host, seal, state.descriptions, evil));
    expect(b.querySelector("img")).toBeNull();
    expect(b.querySelector("script")).toBeNull();
    expect(b.querySelector("a")).toBeNull();
    expect(b.textContent).toContain("⟨U+202E⟩");
    expect((win as unknown as { pwned?: number }).pwned).toBeUndefined();
    b.remove();
  });

  test("a Batch item is exactly the unedited accept text", async () => {
    const v = vault();
    v.exampleDescribeProposal("club/website/deploy", "laptop");
    await reload();
    const p = state.describe_proposals!.find((x) => x.path === "club/website/deploy")!;
    const { batchExpectation, describeMetadata, itemOf } = await import("../src/describe");
    const { checkDescribeItem } = await import("../src/approvals");
    const { canonicalJSON } = await import("../src/vault");
    const exp = batchExpectation(state.descriptions, p, seal);
    const text = canonicalJSON({ ...exp, issued_at: "2026-12-05T10:00:00Z", nonce: "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ" });
    const shown = checkDescribeItem(text, { proposal: p, items: state.descriptions }, seal);
    expect(shown.head).toContain("accept the description laptop proposed for club/website/deploy");
    expect(shown).toMatchObject({ reason: p.reason, text });
    // An edited accept is not a batch item.
    const it = itemOf(state.descriptions, p.set_id)!;
    const edited = describeMetadata({ action: "describe-accept", target: it, path: p.path, old: p.old, old_revision: p.old_revision, proposed: p.proposed, new: { ...p.proposed, text: "other" }, host: p.host, enrollment: p.enrollment, address: p.address });
    expect(() => checkDescribeItem(canonicalJSON({ ...exp, metadata: edited, issued_at: "2026-12-05T10:00:00Z", nonce: "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ" }), { proposal: p, items: state.descriptions }, seal)).toThrow();
  });

  test("the Batch panel takes one proposal per item, none that needs an edit, and isolates names", async () => {
    const v = vault();
    const a = v.exampleDescribeProposal("club/website/deploy", "build-1");
    const b2 = v.exampleDescribeProposal("club/website/deploy", "web-1");
    await reload();
    const { multiPanel, TabWindow } = await import("../src/approvals");
    const props = state.describe_proposals!;
    const stale = { ...props.find((x) => x.id === a)!, id: "01MOCKSTALE0000000000000000", problem: "link: one http:// or https:// address of at most 300 characters, without spaces or a password" };
    const panel = multiPanel(api, auth, seal, new TabWindow(), [], () => {}, [], { items: state.descriptions, proposals: [...props, stale] });
    const one = panel.querySelector(`[data-describe-proposal="${a}"] input`) as HTMLInputElement;
    const two = panel.querySelector(`[data-describe-proposal="${b2}"] input`) as HTMLInputElement;
    expect(panel.querySelector(`[data-describe-proposal="${stale.id}"]`)).toBeNull();
    one.checked = true;
    one.dispatchEvent(new win.Event("change") as unknown as Event);
    one.onchange?.(new win.Event("change") as unknown as Event);
    expect(two.disabled).toBe(true);
    one.checked = false;
    one.onchange?.(new win.Event("change") as unknown as Event);
    expect(two.disabled).toBe(false);
    expect(panel.querySelector(`[data-describe-proposal="${a}"] bdi`)!.textContent).toBe("build-1");
  });

  test("opening the editor and accepting signs it unedited; a stored part that fails is named", async () => {
    const v = vault();
    // A label ending in a no-break space: valid for the broker, and not trimmed by the form.
    const id = v.addDescribeProposal("club/website/deploy", { facts: [{ label: "Owner\u00a0", value: "web\u00a0team" }] }, { host: "laptop" });
    await reload();
    const p = state.describe_proposals!.find((x) => x.id === id)!;
    const { describeProposalCard, descriptionCard } = await import("../src/describePage");
    const b = box();
    b.append(describeProposalCard(host, seal, state.descriptions, p));
    click(b, "Edit before accepting…");
    const seen = changed;
    const go = await prepared(b.querySelector<HTMLElement>(".describe-proposal")!);
    expect(go.textContent).toBe("Accept with passkey");
    expect(b.querySelector(".ready-signed pre.signed-detail")!.textContent).toContain("Accept the description laptop proposed");
    go.click();
    await until(() => changed > seen);
    expect(v.describeProposals.find((x) => x.id === id)).toMatchObject({ status: "accepted", edited: false });
    b.remove();
    // The card names a proposal's stale part, and the item page a stored one.
    const b3 = box();
    b3.append(describeProposalCard(host, seal, state.descriptions, { ...p, problem: "link: bad" }));
    expect(b3.querySelector(".describe-proposal-stale")!.textContent).toContain("link: bad");
    expect(b3.querySelector(".describe-proposal-who bdi:last-of-type")).not.toBeNull();
    await reload();
    const item = state.descriptions!.find((x) => x.path === "club/website/deploy")!;
    b3.replaceChildren(descriptionCard(host, seal, { ...item, description: { ...item.description!, url: "https://example.com/caf\u00e9" } }));
    expect(b3.querySelector(".describe-stale")!.textContent).toContain("link:");
    b3.remove();
  });
});
