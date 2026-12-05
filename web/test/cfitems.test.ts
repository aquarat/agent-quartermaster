// Cloudflare items (decision 261205-093808-01): the text the page expects before a tap is the
// one aqmasd signs, byte for byte (vectors shared with internal/server/cfitems_vector_test.go).
import { describe, expect, test } from "bun:test";
import { expectedItemEnds, expectedItemText, type CFItemChange, type CFItemPreview, type ItemPasted } from "../src/cfitems";
import { canonicalJSON } from "../src/vault";
import vectors from "./fixtures/cf-item-vectors.json";

describe("Cloudflare item texts: the page encodes exactly what aqmasd signs", () => {
  test("shared vectors", () => {
    expect(vectors.length).toBeGreaterThanOrEqual(6);
    for (const v of vectors) {
      const ch = v.change as unknown as CFItemChange;
      const p = v.preview as unknown as CFItemPreview;
      const pasted = (v as { pasted?: unknown }).pasted as ItemPasted | undefined;
      const want = JSON.parse(v.text) as Record<string, unknown>;
      const got = { ...expectedItemText({ installation: v.installation, epoch: v.epoch }, ch, p, pasted, v.old), issued_at: v.issued_at, nonce: v.nonce };
      expect(canonicalJSON(got)).toBe(v.text);
      if (ch.action !== "lookup") expect(expectedItemEnds(ch, p)).toBe(want.ends as string);
    }
  });
  test("another item, account or chain head is another text", () => {
    const v = vectors.find((x) => x.change.action === "configure")!;
    const ch = v.change as unknown as CFItemChange;
    const p = v.preview as unknown as CFItemPreview;
    const base = canonicalJSON(expectedItemText(v, ch, p, undefined, v.old));
    expect(canonicalJSON(expectedItemText(v, ch, { ...p, path: "client-b/cloudflare/main" }, undefined, v.old))).not.toBe(base);
    expect(canonicalJSON(expectedItemText(v, ch, { ...p, chain_sha256: "0".repeat(64) }, undefined, v.old))).not.toBe(base);
    expect(canonicalJSON(expectedItemText(v, ch, { ...p, shared: [] }, undefined, v.old))).not.toBe(base);
    const s = vectors.find((x) => x.change.action === "setup")!;
    expect(() => expectedItemText(s, { ...(s.change as unknown as CFItemChange), account_id: "f".repeat(32) }, s.preview as unknown as CFItemPreview, (s as { pasted?: unknown }).pasted as ItemPasted, s.old)).toThrow();
  });
});
