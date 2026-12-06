// Configuration proposals: the line difference shown on the card, and the one encoding of the
// task's parameters (what the passkey signs is what the card shows).
import { describe, expect, test } from "bun:test";
import { lineDiff } from "../src/configProposal";
import { canonicalParams, queuedParams } from "../src/setup";

describe("lineDiff", () => {
  test("adds, removes and keeps lines in order", () => {
    const d = lineDiff("a\nb\nc\n", "a\nc\nd\n");
    expect(d.map((l) => l.op + l.text)).toEqual([" a", "-b", " c", "+d", " "]);
  });
  test("identical files differ nowhere", () => {
    expect(lineDiff("x\ny", "x\ny").every((l) => l.op === " ")).toBe(true);
  });
  test("a file of hundreds of lines is quick", () => {
    const a = Array.from({ length: 800 }, (_, i) => `line ${i}`).join("\n");
    const b = a.replace("line 400", "line four hundred");
    const d = lineDiff(a, b);
    expect(d.filter((l) => l.op !== " ").map((l) => l.op + l.text)).toEqual(["-line 400", "+line four hundred"]);
  });
});

describe("config-apply parameters", () => {
  const p = { old_sha256: "a".repeat(64), config: 'public_base_url = "https://approvals.example.com"\n\n[[targets]]\nname = "x"\t# tab\n' };
  test("Go's encoding", () => {
    expect(canonicalParams("config-apply", p)).toBe(`{"old_sha256":"${"a".repeat(64)}","config":"public_base_url = \\"https://approvals.example.com\\"\\n\\n[[targets]]\\nname = \\"x\\"\\t# tab\\n"}`);
  });
  test("round trip and refusal of other keys", () => {
    const text = canonicalParams("config-apply", p);
    expect(queuedParams("config-apply", text)).toEqual(p);
    expect(() => canonicalParams("config-apply", { ...p, extra: 1 })).toThrow();
  });
});
