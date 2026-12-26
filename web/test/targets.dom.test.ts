// SSH target proposals (docs/API.md "SSH target proposals"): the page rebuilds the broker's
// signed text byte for byte from the preview's own strings (vectors written by the Go test
// TestTargetVectors), and the card shows the host's reason only as text.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Window } from "happy-dom";
import type { Api } from "../src/api";
import { expectedTargetText, targetProposalCard, webTargetsPanel, type OwnerTargets, type TargetPreview, type TargetProposal } from "../src/targetProposals";
import vectors from "./fixtures/target-vectors.json";

const GLOBALS = ["window", "document", "location", "HTMLElement", "Node", "Event", "navigator"];
const win = new Window({ url: "https://aqmas.example.net/" });
const G = globalThis as Record<string, unknown>;
const saved: Record<string, unknown> = {};
beforeAll(() => {
  for (const k of GLOBALS) {
    saved[k] = G[k];
    G[k] = k === "window" ? win : (win as unknown as Record<string, unknown>)[k];
  }
});
afterAll(() => {
  for (const k of GLOBALS) G[k] = saved[k];
});

const sorted = (m: Record<string, unknown>) => JSON.stringify(m, Object.keys(m).sort());

describe("signed text", () => {
  for (const v of vectors) {
    test(v.name, () => {
      const m = { ...expectedTargetText(v.change as never, v.preview as TargetPreview, v.seal), issued_at: v.issued_at, nonce: v.nonce };
      expect(sorted(m)).toBe(v.canonical);
    });
  }
  test("a changed preview string changes the text", () => {
    const v = vectors[0]!;
    const pv = { ...(v.preview as TargetPreview), proposal_text: (v.preview as TargetPreview).proposal_text!.replace("192.0.2.98", "192.0.2.99") };
    const m = { ...expectedTargetText(v.change as never, pv, v.seal), issued_at: v.issued_at, nonce: v.nonce };
    expect(sorted(m)).not.toBe(v.canonical);
  });
});

const HOSTILE = 'frame <img src=x onerror="alert(1)"> ‮gnp.exe';
const prop: TargetProposal = {
  id: "01KBTARGET0000000000000001",
  ref: "000001",
  host: "build-1",
  address: "192.0.2.21",
  target: { name: "frame-2", address: "192.0.2.98", port: 22, users: ["root"], host_key: "ssh-ed25519 AAAA" },
  reason: HOSTILE,
  status: "pending",
  created: Date.now(),
  expires: Date.now() + 600_000,
};

describe("card", () => {
  const calls: [string, unknown][] = [];
  const preview: TargetPreview = { action: "add", key: { match: "mismatch", scanned_fingerprint: "SHA256:aaa", supplied_fingerprint: "SHA256:bbb" }, pinned_sha256: "aa", problems: ["the host key the broker read differs"], warnings: [] };
  const api = { targetPost: async (path: string, body: unknown) => (calls.push([path, body]), preview) } as unknown as Api;
  const deps = { api, auth: {} as never, seal: null, pinned: "aa", refresh: () => {} };

  test("the reason is text, root is marked, and a mismatch cannot be approved", async () => {
    const el = targetProposalCard(prop, deps);
    expect(el.querySelector("img")).toBeNull();
    expect(el.textContent).toContain("frame <img");
    expect(el.classList.contains("high")).toBe(true);
    expect(el.textContent).toContain("root@frame-2");
    const review = [...el.querySelectorAll("button")].find((b) => b.textContent === "Review…")!;
    review.click();
    await new Promise((r) => setTimeout(r, 0));
    expect(calls[0]).toEqual(["preview", { action: "add", id: prop.id, pinned_sha256: "aa" }]);
    expect(el.querySelector("[data-key-check=mismatch]")).not.toBeNull();
    const approve = [...el.querySelectorAll("button")].find((b) => b.textContent === "Approve with passkey") as HTMLButtonElement;
    expect(approve.disabled).toBe(true);
  });

  test("the key box says why the broker read no key", async () => {
    const show = async (key: TargetPreview["key"], problems: string[]) => {
      const pv: TargetPreview = { action: "add", key, pinned_sha256: "aa", problems, warnings: [] };
      const el = targetProposalCard(prop, { ...deps, api: { targetPost: async () => pv } as unknown as Api });
      [...el.querySelectorAll("button")].find((b) => b.textContent === "Review…")!.click();
      await new Promise((r) => setTimeout(r, 0));
      return el.querySelector("[data-key-check]") as HTMLElement;
    };
    const fixed = "the machine answered, but not with an SSH host key the broker could read";
    const answered = await show({ match: "supplied", scan_result: "answered", scan_error: fixed, supplied_fingerprint: "SHA256:bbb", pinned_fingerprint: "SHA256:bbb" }, []);
    expect(answered.textContent).toContain("A machine answered at the address");
    expect(answered.textContent).not.toContain("could not reach");
    expect(answered.textContent).toContain(fixed);
    expect(answered.classList.contains("warn")).toBe(true);
    const silent = await show({ match: "supplied", scan_result: "no_answer", scan_error: "connection refused", supplied_fingerprint: "SHA256:bbb", pinned_fingerprint: "SHA256:bbb" }, []);
    expect(silent.textContent).toContain("could not reach the machine");
    // An earlier broker sends no scan_result: the words are as before.
    expect((await show({ match: "supplied", scan_error: "x", supplied_fingerprint: "SHA256:bbb" }, [])).textContent).toContain("could not reach the machine");
    const refused = await show({ match: "supplied", scan_result: "address", scan_error: "the address resolves to loopback", supplied_fingerprint: "SHA256:bbb" }, ["the address is not one the broker connects to"]);
    expect(refused.textContent).toContain("does not connect to this address");
    expect(refused.textContent).not.toContain("approving pins");
    expect(refused.classList.contains("error")).toBe(true);
  });

  test("the Settings list offers Remove only when nothing blocks it", () => {
    const v: OwnerTargets = { proposals: [], web: [{ ...prop.target, host_key_fingerprint: "SHA256:ccc" }], pinned_sha256: "aa" };
    const el = webTargetsPanel(v, deps)!;
    expect(el.textContent).toContain("SHA256:ccc");
    expect((el.querySelector("button") as HTMLButtonElement).disabled).toBe(false);
    const blocked = webTargetsPanel({ ...v, reason: "a configuration change waits for your review" }, deps)!;
    expect((blocked.querySelector("button") as HTMLButtonElement).disabled).toBe(true);
    expect(webTargetsPanel({ ...v, web: [] }, deps)).toBeNull();
  });
});
